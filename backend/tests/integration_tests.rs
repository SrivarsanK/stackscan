#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Method, Request, StatusCode, header};
use chrono::Utc;
use http_body_util::BodyExt as _;
use serde_json::Value;
use tower::ServiceExt as _;

use stackscan_server::cache::{CacheScope, CacheStore};
use stackscan_server::config::AppConfig;
use stackscan_server::error::AppError;
use stackscan_server::github::{GitHubClient, OAuthTokenExchange, OAuthUserInfo};
use stackscan_server::models::{GitHubProfile, GitHubRepoSummary, ProfileScanResult, ScanOptions};
use stackscan_server::routes::{AppState, build_router};
use stackscan_server::session::{SESSION_COOKIE_NAME, sign_session_token};

#[derive(Default)]
struct MockGitHub {
    repo_count: usize,
    delay_ms: u64,
    in_flight: AtomicUsize,
    peak_in_flight: AtomicUsize,
    last_requested_limit: AtomicUsize,
    oauth_login: String,
    oauth_has_private_scope: bool,
    fail_tree_fetch: AtomicBool,
    unknown_user: AtomicBool,
}

impl MockGitHub {
    fn new(repo_count: usize, delay_ms: u64) -> Self {
        Self {
            repo_count,
            delay_ms,
            in_flight: AtomicUsize::new(0),
            peak_in_flight: AtomicUsize::new(0),
            last_requested_limit: AtomicUsize::new(0),
            oauth_login: "alice".to_string(),
            oauth_has_private_scope: true,
            fail_tree_fetch: AtomicBool::new(false),
            unknown_user: AtomicBool::new(false),
        }
    }
}

#[async_trait]
impl GitHubClient for MockGitHub {
    async fn get_user_profile(
        &self,
        username: &str,
        _token: Option<&str>,
    ) -> Result<GitHubProfile, AppError> {
        if self.unknown_user.load(Ordering::SeqCst) {
            return Err(AppError::NotFound(format!(
                "GitHub user '{username}' was not found."
            )));
        }
        Ok(GitHubProfile {
            login: username.to_string(),
            name: Some(format!("{username} Dev")),
            avatar_url: "https://avatars.githubusercontent.com/u/1?v=4".to_string(),
            bio: Some("Mock bio".to_string()),
            public_repos: self.repo_count as u64,
            html_url: format!("https://github.com/{username}"),
        })
    }

    async fn get_user_repos(
        &self,
        username: &str,
        options: ScanOptions,
        is_self_private: bool,
        _token: Option<&str>,
    ) -> Result<Vec<GitHubRepoSummary>, AppError> {
        self.last_requested_limit
            .store(options.limit, Ordering::SeqCst);
        let count = self.repo_count.min(options.limit);
        let mut repos = Vec::with_capacity(count);
        for i in 0..count {
            let is_private = is_self_private && i == 0;
            let name = if is_private {
                "top-secret-private-repo".to_string()
            } else {
                format!("public-repo-{i}")
            };
            repos.push(GitHubRepoSummary {
                full_name: format!("{username}/{name}"),
                name,
                default_branch: "main".to_string(),
                fork: false,
                private: is_private,
                archived: false,
                updated_at: "2026-12-24T12:00:00Z".to_string(),
                pushed_at: Some(format!("sha-commit-{i}")),
                stargazers_count: (i as u64) * 3,
                html_url: format!("https://github.com/{username}/repo-{i}"),
                language: Some("Rust".to_string()),
            });
        }
        Ok(repos)
    }

    async fn get_repo_languages(
        &self,
        _owner: &str,
        _repo: &str,
        _token: Option<&str>,
    ) -> Result<BTreeMap<String, u64>, AppError> {
        let current = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        let _ = self.peak_in_flight.fetch_max(current, Ordering::SeqCst);
        if self.delay_ms > 0 {
            tokio::time::sleep(Duration::from_millis(self.delay_ms)).await;
        }
        self.in_flight.fetch_sub(1, Ordering::SeqCst);
        Ok(BTreeMap::from([("Rust".to_string(), 12_000)]))
    }

    async fn get_repo_tree_paths(
        &self,
        _owner: &str,
        _repo: &str,
        _default_branch: &str,
        _token: Option<&str>,
    ) -> Result<Vec<String>, AppError> {
        if self.fail_tree_fetch.load(Ordering::SeqCst) {
            return Err(AppError::Upstream(
                "simulated tree fetch timeout".to_string(),
            ));
        }
        Ok(vec![
            "Cargo.toml".to_string(),
            "Dockerfile".to_string(),
            ".github/workflows/ci.yml".to_string(),
        ])
    }

    async fn get_manifest_text(
        &self,
        _owner: &str,
        _repo: &str,
        path: &str,
        _token: Option<&str>,
    ) -> Result<Option<String>, AppError> {
        if path == "Cargo.toml" {
            return Ok(Some(
                "[dependencies]\naxum = \"0.8\"\ntokio = \"1\"\n".to_string(),
            ));
        }
        Ok(None)
    }

    async fn exchange_oauth_code(
        &self,
        _client_id: &str,
        _client_secret: &str,
        _code: &str,
        _redirect_uri: &str,
    ) -> Result<OAuthTokenExchange, AppError> {
        Ok(OAuthTokenExchange {
            access_token: "gho_test_token_12345".to_string(),
            scope: if self.oauth_has_private_scope {
                "read:user repo".to_string()
            } else {
                "read:user".to_string()
            },
        })
    }

    async fn get_authenticated_user(&self, _access_token: &str) -> Result<OAuthUserInfo, AppError> {
        Ok(OAuthUserInfo {
            login: self.oauth_login.clone(),
            avatar_url: "https://avatars.githubusercontent.com/u/42?v=4".to_string(),
            has_private_scope: self.oauth_has_private_scope,
        })
    }
}

fn test_config(max_concurrency: usize, rate_limit: u32) -> AppConfig {
    AppConfig {
        host: "127.0.0.1".to_string(),
        port: 8080,
        public_base_url: "http://localhost:8080".to_string(),
        database_path: ":memory:".to_string(),
        static_dir: PathBuf::from("nonexistent-dist-for-test"),
        session_secret: b"0123456789abcdef0123456789abcdef".to_vec(),
        cookie_secure: None,
        trust_proxy: false,
        trusted_proxies: Vec::new(),
        github_client_id: Some("test_client_id".to_string()),
        github_client_secret: Some("test_client_secret".to_string()),
        github_redirect_uri: "http://localhost:8080/api/auth/callback".to_string(),
        github_pat: None,
        github_api_base: "https://api.github.com".to_string(),
        github_oauth_base: "https://github.com".to_string(),
        max_concurrency,
        cache_ttl_secs: 86_400,
        rate_limit_per_min: rate_limit,
        scan_rate_limit_per_min: rate_limit,
    }
}

fn build_test_app(config: AppConfig, mock: Arc<MockGitHub>) -> (axum::Router, Arc<AppState>) {
    let cache = Arc::new(CacheStore::open(":memory:", config.cache_ttl_secs).unwrap());
    let github: Arc<dyn GitHubClient> = mock;
    let state = AppState::new(config, cache, github);
    let router = build_router(Arc::clone(&state));
    (router, state)
}

async fn body_text(resp: axum::response::Response) -> String {
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(bytes.to_vec()).unwrap()
}

fn extract_cookie_pair(set_cookie: &str) -> String {
    set_cookie
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_string()
}

#[tokio::test]
async fn health_endpoint_reports_ok() {
    let (app, _) = build_test_app(test_config(4, 100), Arc::new(MockGitHub::new(2, 0)));
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let json: Value = serde_json::from_str(&body_text(resp).await).unwrap();
    assert_eq!(json["status"], "ok");
    assert_eq!(json["database"], "ok");
    assert_eq!(json["oauth_enabled"], true);
}

#[tokio::test]
async fn oauth_login_never_requests_follow_scope_and_uses_minimal_scope() {
    let (app, _) = build_test_app(test_config(4, 100), Arc::new(MockGitHub::new(1, 0)));

    // Default login: minimal read:user, NO repo, NO follow
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/auth/login?return_to=%2Foctocat")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::TEMPORARY_REDIRECT);
    let location = resp
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(location.contains("scope=read%3Auser"));
    assert!(!location.contains("repo"));
    assert!(!location.to_ascii_lowercase().contains("follow"));
    assert!(location.contains("&state="));

    let set_cookie = resp
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Lax"));
    // HTTP localhost should NOT force Secure so dev works cleanly
    assert!(!set_cookie.contains("; Secure"));

    // Explicit private opt-in requests read:user + repo, STILL never follow
    let resp_priv = app
        .oneshot(
            Request::builder()
                .uri("/api/auth/login?private=true&return_to=%2Falice")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let loc_priv = resp_priv
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(loc_priv.contains("scope=read%3Auser%20repo"));
    assert!(!loc_priv.to_ascii_lowercase().contains("follow"));
}

#[tokio::test]
async fn oauth_login_rejects_open_redirects_and_callback_rejects_csrf_state() {
    let (app, _) = build_test_app(test_config(4, 100), Arc::new(MockGitHub::new(1, 0)));

    for evil_uri in [
        "/api/auth/login?return_to=https://evil.com",
        "/api/auth/login?return_to=//evil.com/phish",
        "/api/auth/login?redirect=javascript:alert(1)",
        "/api/auth/login?return_to=/\\evil.com",
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(evil_uri)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "open redirect was not blocked for {evil_uri}"
        );
    }

    // Callback without state or with mismatched state MUST fail with 400
    let missing_state = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/auth/callback?code=abc")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(missing_state.status(), StatusCode::BAD_REQUEST);

    // Start real login to get a real signed state cookie, then send wrong query state
    let login_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/auth/login?return_to=%2Falice")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let state_cookie = extract_cookie_pair(
        login_resp
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap(),
    );

    let bad_state_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/auth/callback?code=abc&state=forged_wrong_state")
                .header(header::COOKIE, &state_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_state_resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn private_cache_blocked_without_signed_session_and_forged_github_user_cookie_rejected() {
    let mock = Arc::new(MockGitHub::new(3, 0));
    let (app, state) = build_test_app(test_config(4, 100), mock);

    // Seed alice's private scan directly in SQLite under PrivateOwner("alice")
    let opts = ScanOptions {
        include_private: true,
        include_forks: false,
        include_archived: false,
        limit: 30,
    };
    let secret_result = ProfileScanResult {
        profile: GitHubProfile {
            login: "alice".to_string(),
            name: Some("Alice".to_string()),
            avatar_url: String::new(),
            bio: None,
            public_repos: 1,
            html_url: "https://github.com/alice".to_string(),
        },
        languages: BTreeMap::from([("Rust".to_string(), 9999)]),
        technologies: BTreeMap::from([("secret-internal-framework".to_string(), 1)]),
        repos: vec![],
        scanned_at: Utc::now().timestamp_millis(),
        scope: "private".to_string(),
        demo: false,
    };
    state
        .cache
        .set_profile(
            "alice",
            &CacheScope::PrivateOwner("alice".to_string()),
            opts,
            &secret_result,
            Utc::now().timestamp(),
        )
        .unwrap();

    // 1. Unauthenticated private profile request -> 401
    let unauth = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/profile/alice?private=true")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    // 2. Forged legacy github_user cookie -> MUST STILL BE 401!
    let forged_legacy = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/profile/alice?private=true")
                .header(
                    header::COOKIE,
                    r#"github_user={"login":"alice","hasPrivateScope":true}"#,
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(forged_legacy.status(), StatusCode::UNAUTHORIZED);

    // 3. Forged / tampered signed session cookie -> 401
    let forged_signed = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/scan?username=alice&private=true")
                .header(header::COOKIE, "stackscan_session=ZmFrZQ.invalidsig")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(forged_signed.status(), StatusCode::UNAUTHORIZED);

    // 4. Public profile and public SVG badge MUST NEVER expose alice's private scan!
    let public_profile = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/profile/alice")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(public_profile.status(), StatusCode::NOT_FOUND);

    let public_badge = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/badge/alice.svg")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(public_badge.status(), StatusCode::OK);
    let badge_body = body_text(public_badge).await;
    assert!(!badge_body.contains("secret-internal-framework"));

    // 5. Authenticated bob trying to read alice's private cache -> 403 Forbidden!
    let bob_sess_id = "bob_session_id_12345";
    let exp = Utc::now().timestamp() + 3600;
    state
        .cache
        .save_session(
            &stackscan_server::models::StoredSession {
                session_id: bob_sess_id.to_string(),
                login: "bob".to_string(),
                avatar_url: String::new(),
                has_private_scope: true,
                access_token: "tok_bob".to_string(),
                expires_at: exp,
            },
            Utc::now().timestamp(),
        )
        .unwrap();
    let bob_cookie = sign_session_token(&state.config.session_secret, bob_sess_id, exp).unwrap();
    let bob_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/profile/alice?private=true")
                .header(
                    header::COOKIE,
                    format!("{SESSION_COOKIE_NAME}={bob_cookie}"),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bob_resp.status(), StatusCode::FORBIDDEN);

    // 6. Authenticated alice WITH valid signed session + repo scope -> 200 OK!
    let alice_sess_id = "alice_session_id_67890";
    state
        .cache
        .save_session(
            &stackscan_server::models::StoredSession {
                session_id: alice_sess_id.to_string(),
                login: "alice".to_string(),
                avatar_url: String::new(),
                has_private_scope: true,
                access_token: "tok_alice".to_string(),
                expires_at: exp,
            },
            Utc::now().timestamp(),
        )
        .unwrap();
    let alice_cookie =
        sign_session_token(&state.config.session_secret, alice_sess_id, exp).unwrap();
    let alice_resp = app
        .oneshot(
            Request::builder()
                .uri("/api/profile/alice?private=true")
                .header(
                    header::COOKIE,
                    format!("{SESSION_COOKIE_NAME}={alice_cookie}"),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(alice_resp.status(), StatusCode::OK);
    let body: Value = serde_json::from_str(&body_text(alice_resp).await).unwrap();
    assert_eq!(body["technologies"]["secret-internal-framework"], 1);
}

#[tokio::test]
async fn full_oauth_roundtrip_and_csrf_protected_post_logout() {
    let (app, _) = build_test_app(test_config(4, 100), Arc::new(MockGitHub::new(1, 0)));

    // 1. Login
    let login_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/auth/login?private=true&return_to=%2Falice")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let location = login_resp
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let state_param = location
        .split("&state=")
        .nth(1)
        .unwrap()
        .split('&')
        .next()
        .unwrap();
    let state_cookie = extract_cookie_pair(
        login_resp
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap(),
    );

    // 2. Callback with matching state + cookie
    let cb_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/api/auth/callback?code=valid_code&state={state_param}"
                ))
                .header(header::COOKIE, &state_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cb_resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(cb_resp.headers().get(header::LOCATION).unwrap(), "/alice");

    let session_cookie = cb_resp
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|c| c.starts_with(&format!("{SESSION_COOKIE_NAME}=")))
        .map(extract_cookie_pair)
        .unwrap();

    // 3. /api/auth/me confirms signed session
    let me_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/auth/me")
                .header(header::COOKIE, &session_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let me_json: Value = serde_json::from_str(&body_text(me_resp).await).unwrap();
    assert_eq!(me_json["authenticated"], true);
    assert_eq!(me_json["user"]["login"], "alice");
    assert_eq!(me_json["user"]["has_private_scope"], true);

    // 4. GET logout rejected (405); cross-site POST logout rejected (403)
    let get_logout = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/auth/logout")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(get_logout.status(), StatusCode::METHOD_NOT_ALLOWED);

    let cross_site_logout = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/auth/logout")
                .header(header::COOKIE, &session_cookie)
                .header("sec-fetch-site", "cross-site")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cross_site_logout.status(), StatusCode::FORBIDDEN);

    // 5. Same-origin POST logout revokes SQLite session
    let ok_logout = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/auth/logout")
                .header(header::COOKIE, &session_cookie)
                .header("sec-fetch-site", "same-origin")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_logout.status(), StatusCode::OK);

    // Replaying revoked session cookie is now unauthenticated
    let me_after = app
        .oneshot(
            Request::builder()
                .uri("/api/auth/me")
                .header(header::COOKIE, &session_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let me_after_json: Value = serde_json::from_str(&body_text(me_after).await).unwrap();
    assert_eq!(me_after_json["authenticated"], false);
}

#[tokio::test]
async fn scan_clamps_limit_and_enforces_bounded_semaphore_concurrency() {
    let mock = Arc::new(MockGitHub::new(14, 25));
    let (app, _) = build_test_app(test_config(3, 100), Arc::clone(&mock));

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/scan?username=octocat&limit=9999")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::OK);
    let sse_text = body_text(resp).await;
    assert!(sse_text.contains("event: start"));
    assert!(sse_text.contains("event: progress"));
    assert!(sse_text.contains("event: done"));

    // Limit 9999 MUST be clamped to 50
    assert_eq!(mock.last_requested_limit.load(Ordering::SeqCst), 50);

    // Concurrency MUST NEVER exceed semaphore permit count (3)
    let peak = mock.peak_in_flight.load(Ordering::SeqCst);
    assert!(
        (2..=3).contains(&peak),
        "expected bounded concurrency in 2..=3, observed peak={peak}"
    );

    // Subsequent profile JSON lookup MUST hit SQLite cache immediately
    let cached_resp = app
        .oneshot(
            Request::builder()
                .uri("/api/profile/octocat?limit=50")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cached_resp.status(), StatusCode::OK);
    let json: Value = serde_json::from_str(&body_text(cached_resp).await).unwrap();
    assert_eq!(json["technologies"]["axum"], 14);
    assert_eq!(json["technologies"]["docker"], 14);
}

#[tokio::test]
async fn invalid_username_rejected_and_demo_badge_supports_etag_and_security_headers() {
    let (app, _) = build_test_app(test_config(4, 100), Arc::new(MockGitHub::new(1, 0)));

    for bad_uri in [
        "/api/profile/-bad",
        "/api/scan?username=bad%3Cscript%3E",
        "/api/badge/invalid_underscore.svg",
    ] {
        let resp = app
            .clone()
            .oneshot(Request::builder().uri(bad_uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "uri={bad_uri}");
    }

    let badge_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/badge/demo.svg")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(badge_resp.status(), StatusCode::OK);
    assert_eq!(
        badge_resp.headers().get(header::CONTENT_TYPE).unwrap(),
        "image/svg+xml; charset=utf-8"
    );
    assert_eq!(
        badge_resp
            .headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .unwrap(),
        "default-src 'none'; style-src 'unsafe-inline'"
    );
    let etag = badge_resp
        .headers()
        .get(header::ETAG)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let svg = body_text(badge_resp).await;
    assert!(svg.starts_with("<svg "));
    assert!(svg.contains("@demo"));
    assert!(svg.contains("RUST"));

    // Conditional request with ETag -> 304 Not Modified
    let not_mod = app
        .oneshot(
            Request::builder()
                .uri("/api/badge/demo.svg")
                .header(header::IF_NONE_MATCH, etag)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(not_mod.status(), StatusCode::NOT_MODIFIED);
}

#[tokio::test]
async fn ip_rate_limiter_returns_429_with_retry_after() {
    let (app, _) = build_test_app(test_config(4, 2), Arc::new(MockGitHub::new(1, 0)));

    for _ in 0..2 {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/badge/demo.svg")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    let limited = app
        .oneshot(
            Request::builder()
                .uri("/api/badge/demo.svg")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(limited.headers().contains_key(header::RETRY_AFTER));
}

#[tokio::test]
async fn https_config_sets_secure_cookie_flag_and_static_profile_fallback_works() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join("index.html"), "<html>landing</html>").unwrap();
    std::fs::create_dir_all(tmp.path().join("profile")).unwrap();
    std::fs::write(
        tmp.path().join("profile").join("index.html"),
        "<html>profile-spa</html>",
    )
    .unwrap();

    let mut cfg = test_config(4, 100);
    cfg.public_base_url = "https://stackscan.example.com".to_string();
    cfg.static_dir = tmp.path().to_path_buf();

    let (app, _) = build_test_app(cfg, Arc::new(MockGitHub::new(1, 0)));

    let login_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/auth/login")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let set_cookie = login_resp
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(set_cookie.contains("; Secure"));

    let profile_page = app
        .clone()
        .oneshot(Request::builder().uri("/demo").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(profile_page.status(), StatusCode::OK);
    assert!(body_text(profile_page).await.contains("profile-spa"));

    let bad_route = app
        .oneshot(
            Request::builder()
                .uri("/not/a/valid/route")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_route.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn incomplete_tree_fetch_is_not_cached_and_recovery_refresh_succeeds() {
    let mock = Arc::new(MockGitHub::new(2, 0));
    mock.fail_tree_fetch.store(true, Ordering::SeqCst);
    let (app, _) = build_test_app(test_config(2, 100), Arc::clone(&mock));

    // First scan hits transient tree failure -> must NOT cache incomplete profile/repo!
    let failed_scan = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/scan?username=octocat")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(failed_scan.status(), StatusCode::OK);
    let _ = body_text(failed_scan).await;

    let cached_after_fail = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/profile/octocat")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cached_after_fail.status(), StatusCode::NOT_FOUND);

    // GitHub recovers -> refresh scan succeeds and populates full technologies
    mock.fail_tree_fetch.store(false, Ordering::SeqCst);
    let recovered = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/scan?username=octocat&refresh=true")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(recovered.status(), StatusCode::OK);
    let _ = body_text(recovered).await;

    let cached_ok = app
        .oneshot(
            Request::builder()
                .uri("/api/profile/octocat")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cached_ok.status(), StatusCode::OK);
    let json: Value = serde_json::from_str(&body_text(cached_ok).await).unwrap();
    assert_eq!(json["technologies"]["axum"], 2);
}

#[tokio::test]
async fn spoofed_xff_cannot_bypass_rate_limit_in_direct_or_proxied_mode() {
    // 1. Direct exposure (trust_proxy = false): rotating X-Forwarded-For still hits 429 on 3rd req
    let (direct_app, _) = build_test_app(test_config(2, 2), Arc::new(MockGitHub::new(1, 0)));
    for i in 1..=2 {
        let r = direct_app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/badge/demo.svg")
                    .header("x-forwarded-for", format!("198.51.100.{i}"))
                    .extension(ConnectInfo(SocketAddr::new(
                        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)),
                        40000,
                    )))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
    }
    let blocked_direct = direct_app
        .oneshot(
            Request::builder()
                .uri("/api/badge/demo.svg")
                .header("x-forwarded-for", "198.51.100.99")
                .extension(ConnectInfo(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)),
                    40000,
                )))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(blocked_direct.status(), StatusCode::TOO_MANY_REQUESTS);

    // 2. Trusted proxy mode: client spoofing leftmost XFF behind trusted 10.0.0.1 proxy
    // cannot evade rate limiting because rightmost untrusted hop (203.0.113.55) is selected.
    let mut proxy_cfg = test_config(2, 2);
    proxy_cfg.trust_proxy = true;
    let (proxy_app, _) = build_test_app(proxy_cfg, Arc::new(MockGitHub::new(1, 0)));
    for i in 1..=2 {
        let r = proxy_app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/badge/demo.svg")
                    .header("x-forwarded-for", format!("198.51.100.{i}, 203.0.113.55"))
                    .extension(ConnectInfo(SocketAddr::new(
                        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
                        443,
                    )))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
    }
    let blocked_proxy = proxy_app
        .oneshot(
            Request::builder()
                .uri("/api/badge/demo.svg")
                .header("x-forwarded-for", "198.51.100.250, 203.0.113.55")
                .extension(ConnectInfo(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
                    443,
                )))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(blocked_proxy.status(), StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn badge_if_none_match_supports_weak_etag_list_and_wildcard() {
    let (app, _) = build_test_app(test_config(2, 100), Arc::new(MockGitHub::new(1, 0)));
    let first = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/badge/demo.svg")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let etag = first
        .headers()
        .get(header::ETAG)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();

    for header_val in [
        format!("W/{etag}"),
        format!("\"nope\", W/{etag}"),
        "*".to_string(),
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/badge/demo.svg")
                    .header(header::IF_NONE_MATCH, header_val)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_MODIFIED);
    }
}

#[tokio::test]
async fn public_refresh_preserves_unrelated_variants_and_owner_invalidate_withdraws_all() {
    let mock = Arc::new(MockGitHub::new(2, 0));
    let (app, state) = build_test_app(test_config(2, 100), Arc::clone(&mock));

    // 1. Seed TWO distinct public option variants for alice: default and forks=true
    for uri in [
        "/api/scan?username=alice",
        "/api/scan?username=alice&forks=true",
    ] {
        let resp = app
            .clone()
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let _ = body_text(resp).await;
    }
    assert_eq!(state.cache.active_fence_entries(), 0);

    // 2. Unauthenticated failing refresh on forks=true MUST NOT evict default OR forks=true!
    mock.fail_tree_fetch.store(true, Ordering::SeqCst);
    let failing_refresh = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/scan?username=alice&forks=true&refresh=true")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(failing_refresh.status(), StatusCode::OK);
    let _ = body_text(failing_refresh).await;

    for check_uri in ["/api/profile/alice", "/api/profile/alice?forks=true"] {
        let cached = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(check_uri)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            cached.status(),
            StatusCode::OK,
            "public refresh failure must not evict cached {check_uri}"
        );
    }

    // 3. Unrecognized handle on public refresh allocates zero lingering fence entries
    mock.fail_tree_fetch.store(false, Ordering::SeqCst);
    mock.unknown_user.store(true, Ordering::SeqCst);
    let unknown_scan = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/scan?username=does-not-exist-404&refresh=true")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unknown_scan.status(), StatusCode::OK);
    let unknown_sse = body_text(unknown_scan).await;
    assert!(unknown_sse.contains("event: error"));
    assert_eq!(state.cache.active_fence_entries(), 0);
    mock.unknown_user.store(false, Ordering::SeqCst);

    // 4. Owner withdrawal endpoint security gates: GET=405, cross-site=403, unauth=401, wrong user=403
    let get_inv = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/profile/alice/invalidate")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(get_inv.status(), StatusCode::METHOD_NOT_ALLOWED);

    let csrf_inv = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/profile/alice/invalidate")
                .header("sec-fetch-site", "cross-site")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(csrf_inv.status(), StatusCode::FORBIDDEN);

    let unauth_inv = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/profile/alice/invalidate")
                .header("sec-fetch-site", "same-origin")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth_inv.status(), StatusCode::UNAUTHORIZED);

    let exp = Utc::now().timestamp() + 3600;
    state
        .cache
        .save_session(
            &stackscan_server::models::StoredSession {
                session_id: "bob_inv_sess".to_string(),
                login: "bob".to_string(),
                avatar_url: String::new(),
                has_private_scope: false,
                access_token: "gho_bob".to_string(),
                expires_at: exp,
            },
            Utc::now().timestamp(),
        )
        .unwrap();
    let bob_cookie = sign_session_token(&state.config.session_secret, "bob_inv_sess", exp).unwrap();
    let wrong_owner_inv = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/profile/alice/invalidate")
                .header("sec-fetch-site", "same-origin")
                .header(
                    header::COOKIE,
                    format!("{SESSION_COOKIE_NAME}={bob_cookie}"),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wrong_owner_inv.status(), StatusCode::FORBIDDEN);

    // 5. Authenticated owner (minimal read:user scope) withdraws ALL public variants atomically
    state
        .cache
        .save_session(
            &stackscan_server::models::StoredSession {
                session_id: "alice_inv_sess".to_string(),
                login: "alice".to_string(),
                avatar_url: String::new(),
                has_private_scope: false,
                access_token: "gho_alice_read_user".to_string(),
                expires_at: exp,
            },
            Utc::now().timestamp(),
        )
        .unwrap();
    let alice_cookie =
        sign_session_token(&state.config.session_secret, "alice_inv_sess", exp).unwrap();
    let ok_inv = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/profile/alice/invalidate")
                .header("sec-fetch-site", "same-origin")
                .header(
                    header::COOKIE,
                    format!("{SESSION_COOKIE_NAME}={alice_cookie}"),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_inv.status(), StatusCode::OK);
    let inv_json: Value = serde_json::from_str(&body_text(ok_inv).await).unwrap();
    assert_eq!(inv_json["invalidated"], true);
    assert_eq!(inv_json["deleted_profiles"], 2);
    assert_eq!(state.cache.active_fence_entries(), 0);

    for check_uri in ["/api/profile/alice", "/api/profile/alice?forks=true"] {
        let cleared = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(check_uri)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(cleared.status(), StatusCode::NOT_FOUND);
    }

    // 6. Repo-scoped session token is never attached to public-scope publication
    state
        .cache
        .save_session(
            &stackscan_server::models::StoredSession {
                session_id: "priv_tok_sess".to_string(),
                login: "alice".to_string(),
                avatar_url: String::new(),
                has_private_scope: true,
                access_token: "gho_private_scope_tok".to_string(),
                expires_at: exp,
            },
            Utc::now().timestamp(),
        )
        .unwrap();
    let priv_cookie =
        sign_session_token(&state.config.session_secret, "priv_tok_sess", exp).unwrap();
    let mut headers = axum::http::HeaderMap::new();
    headers.insert(
        header::COOKIE,
        axum::http::HeaderValue::from_str(&format!("{SESSION_COOKIE_NAME}={priv_cookie}")).unwrap(),
    );
    let (scope, pub_tok) = state
        .authorize_scan_scope("alice", false, &headers)
        .unwrap();
    assert_eq!(scope, CacheScope::Public);
    assert!(pub_tok.is_none());
}

#[tokio::test]
async fn owner_invalidate_fences_concurrent_inflight_public_scan_over_http() {
    let mock = Arc::new(MockGitHub::new(2, 150));
    let (app, state) = build_test_app(test_config(2, 100), Arc::clone(&mock));

    let exp = Utc::now().timestamp() + 3600;
    state
        .cache
        .save_session(
            &stackscan_server::models::StoredSession {
                session_id: "alice_concurrent_inv".to_string(),
                login: "alice".to_string(),
                avatar_url: String::new(),
                has_private_scope: false,
                access_token: "gho_alice_min".to_string(),
                expires_at: exp,
            },
            Utc::now().timestamp(),
        )
        .unwrap();
    let alice_cookie =
        sign_session_token(&state.config.session_secret, "alice_concurrent_inv", exp).unwrap();

    // Start a public scan in the background
    let app_scan = app.clone();
    let scan_task = tokio::spawn(async move {
        let resp = app_scan
            .oneshot(
                Request::builder()
                    .uri("/api/scan?username=alice")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        body_text(resp).await
    });

    // Wait deterministically until the background scan has acquired its lease
    for _ in 0..200 {
        if state.cache.active_fence_entries() > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(state.cache.active_fence_entries(), 1);

    // Owner triggers public cache withdrawal while the scan is in flight
    let inv_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/profile/alice/invalidate")
                .header("sec-fetch-site", "same-origin")
                .header(
                    header::COOKIE,
                    format!("{SESSION_COOKIE_NAME}={alice_cookie}"),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(inv_resp.status(), StatusCode::OK);

    // Background scan finishes streaming `done`, but MUST NOT have republished to SQLite cache
    let sse = scan_task.await.unwrap();
    assert!(sse.contains("event: done"));
    assert_eq!(state.cache.active_fence_entries(), 0);

    let after = app
        .oneshot(
            Request::builder()
                .uri("/api/profile/alice")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(after.status(), StatusCode::NOT_FOUND);
}
