#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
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
use stackscan_server::models::{
    GitHubProfile, GitHubRateLimit, GitHubRepoSummary, ProfileScanResult, ScanOptions,
};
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
    forbidden_tree_fetch: AtomicBool,
    rate_limit_tree_fetch: AtomicBool,
    rate_limit_profile_fetch: AtomicBool,
    unknown_user: AtomicBool,
    anon_rate_limit_remaining: AtomicU32,
    tree_fetch_calls: AtomicUsize,
    topics_override: std::sync::Mutex<Option<Vec<String>>>,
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
            forbidden_tree_fetch: AtomicBool::new(false),
            rate_limit_tree_fetch: AtomicBool::new(false),
            rate_limit_profile_fetch: AtomicBool::new(false),
            unknown_user: AtomicBool::new(false),
            anon_rate_limit_remaining: AtomicU32::new(4950),
            tree_fetch_calls: AtomicUsize::new(0),
            topics_override: std::sync::Mutex::new(None),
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
        if self.rate_limit_profile_fetch.load(Ordering::SeqCst) {
            return Err(AppError::rate_limited(
                "GitHub API rate limit reached. Sign in with GitHub or configure GITHUB_PAT for higher limits.",
                None,
            ));
        }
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
            let topics = self
                .topics_override
                .lock()
                .unwrap()
                .clone()
                .unwrap_or_else(|| vec!["docker".to_string(), "tailwindcss".to_string()]);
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
                topics,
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
        self.tree_fetch_calls.fetch_add(1, Ordering::SeqCst);
        if self.forbidden_tree_fetch.load(Ordering::SeqCst) {
            return Err(AppError::Forbidden(
                "GitHub API denied access (403) while fetching repo tree.".to_string(),
            ));
        }
        if self.rate_limit_tree_fetch.load(Ordering::SeqCst) {
            return Err(AppError::rate_limited(
                "GitHub API rate limit reached.",
                None,
            ));
        }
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

    async fn get_authenticated_user(&self, access_token: &str) -> Result<OAuthUserInfo, AppError> {
        if access_token.contains("invalid") {
            return Err(AppError::Unauthorized(
                "GitHub authentication token is invalid or expired.".to_string(),
            ));
        }
        if access_token.starts_with("ghp_repo") {
            return Ok(OAuthUserInfo {
                login: self.oauth_login.clone(),
                avatar_url: "https://avatars.githubusercontent.com/u/42?v=4".to_string(),
                has_private_scope: true,
                scopes: Some(vec!["repo".to_string()]),
            });
        }
        if access_token.starts_with("ghp_write") {
            return Ok(OAuthUserInfo {
                login: self.oauth_login.clone(),
                avatar_url: "https://avatars.githubusercontent.com/u/42?v=4".to_string(),
                has_private_scope: false,
                scopes: Some(vec!["public_repo".to_string()]),
            });
        }
        if access_token.starts_with("ghp_follow") {
            return Ok(OAuthUserInfo {
                login: self.oauth_login.clone(),
                avatar_url: "https://avatars.githubusercontent.com/u/42?v=4".to_string(),
                has_private_scope: false,
                scopes: Some(vec!["read:user".to_string(), "user:follow".to_string()]),
            });
        }
        if access_token.starts_with("ghp_missing_scopes") {
            return Ok(OAuthUserInfo {
                login: self.oauth_login.clone(),
                avatar_url: "https://avatars.githubusercontent.com/u/42?v=4".to_string(),
                has_private_scope: false,
                scopes: None,
            });
        }
        if access_token.starts_with("ghp_readonly") {
            return Ok(OAuthUserInfo {
                login: self.oauth_login.clone(),
                avatar_url: "https://avatars.githubusercontent.com/u/42?v=4".to_string(),
                has_private_scope: false,
                scopes: Some(vec![]),
            });
        }
        Ok(OAuthUserInfo {
            login: self.oauth_login.clone(),
            avatar_url: "https://avatars.githubusercontent.com/u/42?v=4".to_string(),
            has_private_scope: self.oauth_has_private_scope,
            scopes: Some(if self.oauth_has_private_scope {
                vec!["read:user".to_string(), "repo".to_string()]
            } else {
                vec!["read:user".to_string()]
            }),
        })
    }

    async fn get_rate_limit(&self, token: Option<&str>) -> Result<GitHubRateLimit, AppError> {
        let reset = Utc::now().timestamp() + 3600;
        if token.is_some() {
            Ok(GitHubRateLimit {
                limit: 5000,
                remaining: 4990,
                reset,
            })
        } else {
            let rem = self.anon_rate_limit_remaining.load(Ordering::SeqCst);
            Ok(GitHubRateLimit {
                limit: if rem > 60 { 5000 } else { 60 },
                remaining: rem,
                reset,
            })
        }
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
        degraded: false,
        notice: None,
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

#[tokio::test]
async fn token_auth_rejects_csrf_bad_format_invalid_and_elevated_tokens() {
    let mut cfg = test_config(4, 100);
    cfg.github_client_id = None;
    cfg.github_client_secret = None;
    let (app, _) = build_test_app(cfg, Arc::new(MockGitHub::new(2, 0)));

    // GET not allowed
    let get_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/auth/token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(get_resp.status(), StatusCode::METHOD_NOT_ALLOWED);

    // Cross-site POST rejected (CSRF)
    let cross_site = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/auth/token")
                .header(header::CONTENT_TYPE, "application/json")
                .header("sec-fetch-site", "cross-site")
                .body(Body::from(r#"{"token":"ghp_readonly_token_12345"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cross_site.status(), StatusCode::FORBIDDEN);

    // Missing Origin / Sec-Fetch-Site rejected
    let missing_origin = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/auth/token")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"token":"ghp_readonly_token_12345"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(missing_origin.status(), StatusCode::FORBIDDEN);

    // Wrong origin rejected
    let wrong_origin = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/auth/token")
                .header(header::CONTENT_TYPE, "application/json")
                .header("origin", "https://evil.example")
                .body(Body::from(r#"{"token":"ghp_readonly_token_12345"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wrong_origin.status(), StatusCode::FORBIDDEN);

    // Disallowed prefixes, unverifiable fine-grained tokens, malformed tokens, missing scope headers,
    // and elevated/private/write scopes -> 400
    for bad_token in [
        "",
        "gho_cli_write_token_must_be_rejected",
        "github_pat_unverifiable_scopes_123456",
        "ghp_short",
        "ghp_has spaces inside 12345",
        "ghp_repo_scope_123456",
        "ghp_write_scope_123456",
        "ghp_follow_scope_123456",
        "ghp_missing_scopes_header_123456",
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/auth/token")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header("sec-fetch-site", "same-origin")
                    .body(Body::from(
                        serde_json::json!({ "token": bad_token }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "expected 400 for token {bad_token}"
        );
        assert!(resp.headers().get(header::SET_COOKIE).is_none());
        let txt = body_text(resp).await;
        if !bad_token.is_empty() {
            assert!(!txt.contains(bad_token), "token must never be echoed back");
        }
    }

    // Invalid token rejected by GitHub GET /user -> 401
    let invalid_resp = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/auth/token")
                .header(header::CONTENT_TYPE, "application/json")
                .header("sec-fetch-site", "same-origin")
                .body(Body::from(r#"{"token":"ghp_invalid_token_123456"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(invalid_resp.status(), StatusCode::UNAUTHORIZED);
    assert!(invalid_resp.headers().get(header::SET_COOKIE).is_none());
}

#[tokio::test]
async fn token_auth_sets_signed_httponly_cookie_rotates_session_and_isolates_private_repos() {
    let mut cfg = test_config(4, 100);
    cfg.github_client_id = None;
    cfg.github_client_secret = None;
    let mock = Arc::new(MockGitHub::new(2, 0));
    let (app, state) = build_test_app(cfg, Arc::clone(&mock));

    // Seed alice's private scan in PrivateOwner scope to confirm PAT session cannot read it
    let opts = ScanOptions {
        include_private: true,
        include_forks: false,
        include_archived: false,
        limit: 30,
    };
    state
        .cache
        .set_profile(
            "alice",
            &CacheScope::PrivateOwner("alice".to_string()),
            opts,
            &ProfileScanResult {
                profile: GitHubProfile {
                    login: "alice".to_string(),
                    name: Some("Alice".to_string()),
                    avatar_url: String::new(),
                    bio: None,
                    public_repos: 1,
                    html_url: "https://github.com/alice".to_string(),
                },
                languages: BTreeMap::from([("Rust".to_string(), 999)]),
                technologies: BTreeMap::from([("private-only-tech".to_string(), 1)]),
                repos: vec![],
                scanned_at: Utc::now().timestamp_millis(),
                scope: "private".to_string(),
                demo: false,
                degraded: false,
                notice: None,
            },
            Utc::now().timestamp(),
        )
        .unwrap();

    // 1. Connect valid zero-scope classic read-only PAT
    let raw_pat = "ghp_readonly_valid_1234567890abcdef";
    let connect_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/auth/token")
                .header(header::CONTENT_TYPE, "application/json")
                .header("origin", "http://localhost:8080")
                .header("sec-fetch-site", "same-origin")
                .body(Body::from(
                    serde_json::json!({ "token": raw_pat }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(connect_resp.status(), StatusCode::OK);
    assert_eq!(
        connect_resp.headers().get(header::CACHE_CONTROL).unwrap(),
        "private, no-store"
    );

    let set_cookie = connect_resp
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(set_cookie.starts_with(&format!("{SESSION_COOKIE_NAME}=")));
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Lax"));
    assert!(!set_cookie.contains(raw_pat));

    let body_str = body_text(connect_resp).await;
    assert!(!body_str.contains(raw_pat), "PAT must never be echoed back");
    let body_json: Value = serde_json::from_str(&body_str).unwrap();
    assert_eq!(body_json["authenticated"], true);
    assert_eq!(body_json["oauth_enabled"], false);
    assert_eq!(body_json["token_auth_enabled"], true);
    assert_eq!(body_json["user"]["login"], "alice");
    assert_eq!(body_json["user"]["has_private_scope"], false);

    let session_cookie_1 = extract_cookie_pair(&set_cookie);

    // 2. /api/auth/me and /api/rate-limit recognize the signed session
    let me_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/auth/me")
                .header(header::COOKIE, &session_cookie_1)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let me_json: Value = serde_json::from_str(&body_text(me_resp).await).unwrap();
    assert_eq!(me_json["authenticated"], true);
    assert_eq!(me_json["token_auth_enabled"], true);
    assert_eq!(me_json["user"]["has_private_scope"], false);

    let rl_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/rate-limit")
                .header(header::COOKIE, &session_cookie_1)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rl_resp.status(), StatusCode::OK);
    let rl_json: Value = serde_json::from_str(&body_text(rl_resp).await).unwrap();
    assert_eq!(rl_json["limit"], 5000);
    assert_eq!(rl_json["authenticated"], true);
    assert_eq!(rl_json["source"], "user_session");

    // 3. Private isolation: PAT session CANNOT read private cache or start private scan
    let priv_profile = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/profile/alice?private=true")
                .header(header::COOKIE, &session_cookie_1)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(priv_profile.status(), StatusCode::FORBIDDEN);

    let priv_scan = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/scan?username=alice&private=true")
                .header(header::COOKIE, &session_cookie_1)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(priv_scan.status(), StatusCode::FORBIDDEN);

    // Quota-only PAT sessions cannot authorize OAuth-only public cache withdrawal
    let pat_invalidate = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/profile/alice/invalidate")
                .header("sec-fetch-site", "same-origin")
                .header(header::COOKIE, &session_cookie_1)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pat_invalidate.status(), StatusCode::FORBIDDEN);

    // 4. Reject connecting a second token while an active session cookie is present
    //    (prevents unrevoked predecessor sessions and interrupted-response lockouts);
    //    explicit same-origin POST logout revokes the session cleanly, then reconnecting works!
    let already_signed_in = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/auth/token")
                .header(header::CONTENT_TYPE, "application/json")
                .header("sec-fetch-site", "same-origin")
                .header(header::COOKIE, &session_cookie_1)
                .body(Body::from(r#"{"token":"ghp_readonly_second_token_12345"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(already_signed_in.status(), StatusCode::BAD_REQUEST);

    let logout_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/auth/logout")
                .header("sec-fetch-site", "same-origin")
                .header(header::COOKIE, &session_cookie_1)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(logout_resp.status(), StatusCode::OK);

    let after_logout = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/auth/me")
                .header(header::COOKIE, &session_cookie_1)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let after_logout_json: Value = serde_json::from_str(&body_text(after_logout).await).unwrap();
    assert_eq!(after_logout_json["authenticated"], false);

    // Non-loopback plain HTTP refuses cleartext PAT submission (both plain HTTP deployment and
    // HTTP Origin sent to an HTTPS-configured deployment)
    let mut http_cfg = test_config(4, 100);
    http_cfg.public_base_url = "http://insecure.example.com".to_string();
    let (http_app, _) = build_test_app(http_cfg, Arc::clone(&mock));
    let cleartext_rejected = http_app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/auth/token")
                .header(header::HOST, "insecure.example.com")
                .header(header::CONTENT_TYPE, "application/json")
                .header("sec-fetch-site", "same-origin")
                .body(Body::from(r#"{"token":"ghp_readonly_cleartext_12345"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cleartext_rejected.status(), StatusCode::BAD_REQUEST);

    let mut mixed_cfg = test_config(4, 100);
    mixed_cfg.public_base_url = "https://mixed.example.com".to_string();
    mixed_cfg.cookie_secure = Some(true);
    let (mixed_app, _) = build_test_app(mixed_cfg, Arc::clone(&mock));
    let cleartext_origin_rejected = mixed_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/auth/token")
                .header(header::HOST, "mixed.example.com")
                .header(header::ORIGIN, "http://mixed.example.com")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"token":"ghp_readonly_cleartext_12345"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cleartext_origin_rejected.status(), StatusCode::BAD_REQUEST);

    // Plaintext non-browser request with Sec-Fetch-Site only (no Origin/Referer) under
    // COOKIE_SECURE=true from an untrusted peer MUST also be rejected with 400.
    let mut no_origin_req = Request::builder()
        .method(Method::POST)
        .uri("/api/auth/token")
        .header(header::HOST, "mixed.example.com")
        .header("sec-fetch-site", "same-origin")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"token":"ghp_readonly_cleartext_12345"}"#))
        .unwrap();
    no_origin_req
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([198, 51, 100, 22], 54321))));
    let no_origin_rejected = mixed_app.oneshot(no_origin_req).await.unwrap();
    assert_eq!(no_origin_rejected.status(), StatusCode::BAD_REQUEST);

    // Trusted proxy appending X-Forwarded-Proto: https succeeds, while spoofed leading https
    // followed by proxy-appended http ("https, http") is rejected with 400.
    let mut proxy_cfg = test_config(4, 100);
    proxy_cfg.public_base_url = "https://proxy.example.com".to_string();
    proxy_cfg.trust_proxy = true;
    let (proxy_app, _) = build_test_app(proxy_cfg, Arc::clone(&mock));

    let mut spoofed_xfp_req = Request::builder()
        .method(Method::POST)
        .uri("/api/auth/token")
        .header(header::HOST, "proxy.example.com")
        .header("sec-fetch-site", "same-origin")
        .header("x-forwarded-proto", "https, http")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"token":"ghp_readonly_proxy_12345"}"#))
        .unwrap();
    spoofed_xfp_req
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([10, 0, 0, 5], 44321))));
    let spoofed_xfp_resp = proxy_app.clone().oneshot(spoofed_xfp_req).await.unwrap();
    assert_eq!(spoofed_xfp_resp.status(), StatusCode::BAD_REQUEST);

    let mut valid_xfp_req = Request::builder()
        .method(Method::POST)
        .uri("/api/auth/token")
        .header(header::HOST, "proxy.example.com")
        .header(header::ORIGIN, "https://proxy.example.com")
        .header("x-forwarded-proto", "https")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"token":"ghp_readonly_proxy_12345"}"#))
        .unwrap();
    valid_xfp_req
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([10, 0, 0, 5], 44322))));
    let valid_xfp_resp = proxy_app.oneshot(valid_xfp_req).await.unwrap();
    assert_eq!(valid_xfp_resp.status(), StatusCode::OK);

    // Non-loopback plaintext HTTP GITHUB_API_BASE override is rejected BEFORE transmitting
    // either a new PAT or an already-saved PAT session across /api/auth/token, /api/rate-limit,
    // and /api/scan.
    let mut bad_upstream_cfg = test_config(4, 100);
    bad_upstream_cfg.github_api_base = "http://api.insecure.example".to_string();
    let (bad_upstream_app, bad_upstream_state) =
        build_test_app(bad_upstream_cfg, Arc::clone(&mock));
    let bad_upstream_resp = bad_upstream_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/auth/token")
                .header(header::HOST, "localhost:8080")
                .header(header::ORIGIN, "http://localhost:8080")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"token":"ghp_readonly_upstream_12345"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_upstream_resp.status(), StatusCode::SERVICE_UNAVAILABLE);

    let saved_now = chrono::Utc::now().timestamp();
    let saved_exp = saved_now + 3600;
    let saved_lease = bad_upstream_state.cache.begin_pat_attempt();
    bad_upstream_state
        .cache
        .save_pat_session(
            &saved_lease,
            &stackscan_server::models::StoredSession {
                session_id: "saved_pat_sess".to_string(),
                login: "octocat".to_string(),
                avatar_url: String::new(),
                has_private_scope: false,
                access_token: "ghp_saved_readonly_12345".to_string(),
                expires_at: saved_exp,
            },
            saved_now,
        )
        .unwrap();
    drop(saved_lease);
    let saved_cookie = format!(
        "stackscan_session={}",
        stackscan_server::session::sign_session_token(
            &bad_upstream_state.config.session_secret,
            "saved_pat_sess",
            saved_exp
        )
        .unwrap()
    );
    let saved_rl = bad_upstream_app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/rate-limit")
                .header(header::COOKIE, &saved_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(saved_rl.status(), StatusCode::SERVICE_UNAVAILABLE);
    let saved_scan = bad_upstream_app
        .oneshot(
            Request::builder()
                .uri("/api/scan?username=octocat")
                .header(header::COOKIE, &saved_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(saved_scan.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn graceful_rate_limit_fallback_uses_metadata_and_never_downgrades_full_cache() {
    let mock = Arc::new(MockGitHub::new(4, 0));
    mock.anon_rate_limit_remaining.store(5, Ordering::SeqCst);
    let (app, _) = build_test_app(test_config(2, 100), Arc::clone(&mock));

    // 1. Live /api/rate-limit reports low anonymous remaining quota
    let rl_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/rate-limit")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rl_resp.status(), StatusCode::OK);
    let rl_json: Value = serde_json::from_str(&body_text(rl_resp).await).unwrap();
    assert_eq!(rl_json["limit"], 60);
    assert_eq!(rl_json["remaining"], 5);
    assert_eq!(rl_json["source"], "anonymous");

    // 2. Scan with remaining=5 (below threshold 12) degrades cleanly to repo language + topic metadata
    //    without issuing any expensive tree fetches!
    let degraded_scan = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/scan?username=octocat")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(degraded_scan.status(), StatusCode::OK);
    let sse = body_text(degraded_scan).await;
    assert!(sse.contains("event: done"));
    assert!(!sse.contains("event: error"));
    assert_eq!(
        mock.tree_fetch_calls.load(Ordering::SeqCst),
        0,
        "tree fetches must be skipped when rate limit headroom is below threshold"
    );

    // 3. Degraded metadata snapshot is cached reliably without synthetic byte counts
    //    and never populates the canonical public SVG badge slot!
    let cached_degraded = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/profile/octocat")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cached_degraded.status(), StatusCode::OK);
    let deg_json: Value = serde_json::from_str(&body_text(cached_degraded).await).unwrap();
    assert_eq!(deg_json["degraded"], true);
    assert!(deg_json["notice"].as_str().is_some());
    assert!(
        deg_json["languages"].as_object().unwrap().is_empty(),
        "metadata fallback must not inject synthetic 1-byte entries into languages"
    );
    assert_eq!(deg_json["repos"][0]["language"], "Rust");
    assert_eq!(deg_json["technologies"]["docker"], 4);
    assert_eq!(deg_json["technologies"]["tailwindcss"], 4);
    assert_eq!(deg_json["technologies"]["rust"], 4);

    let badge_during_degraded = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/badge/octocat.svg")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(badge_during_degraded.status(), StatusCode::OK);
    let badge_svg = body_text(badge_during_degraded).await;
    assert!(
        !badge_svg.contains("TAILWINDCSS"),
        "degraded metadata snapshot must not populate canonical public SVG badge"
    );

    // 4. Once rate limit recovers (or user signs in), refresh upgrades cache to full manifest scan
    mock.anon_rate_limit_remaining.store(4950, Ordering::SeqCst);
    let full_scan = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/scan?username=octocat&refresh=true")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(full_scan.status(), StatusCode::OK);
    let _ = body_text(full_scan).await;
    assert_eq!(mock.tree_fetch_calls.load(Ordering::SeqCst), 4);

    let cached_full = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/profile/octocat")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cached_full.status(), StatusCode::OK);
    let full_json: Value = serde_json::from_str(&body_text(cached_full).await).unwrap();
    assert_eq!(full_json["degraded"], false);
    assert_eq!(full_json["technologies"]["axum"], 4);

    // 5. Subsequent degraded refresh MUST NOT overwrite the richer full cached snapshot
    mock.anon_rate_limit_remaining.store(3, Ordering::SeqCst);
    let low_refresh = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/scan?username=octocat&refresh=true")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(low_refresh.status(), StatusCode::OK);
    let _ = body_text(low_refresh).await;

    let preserved_full = app
        .oneshot(
            Request::builder()
                .uri("/api/profile/octocat")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(preserved_full.status(), StatusCode::OK);
    let preserved_json: Value = serde_json::from_str(&body_text(preserved_full).await).unwrap();
    assert_eq!(preserved_json["degraded"], false);
    assert_eq!(preserved_json["technologies"]["axum"], 4);
}

#[tokio::test]
async fn mid_scan_rate_limit_degrades_gracefully_and_profile_rate_limit_emits_typed_error() {
    let mock = Arc::new(MockGitHub::new(3, 0));
    mock.rate_limit_tree_fetch.store(true, Ordering::SeqCst);
    let (app, _) = build_test_app(test_config(1, 100), Arc::clone(&mock));

    // Mid-scan 403/429 on tree fetch triggers immediate degradation instead of failing with zero techs
    let scan_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/scan?username=midlimit")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(scan_resp.status(), StatusCode::OK);
    let sse = body_text(scan_resp).await;
    assert!(sse.contains("event: done"));
    assert!(!sse.contains("event: error"));
    // First repo hit 403 -> marked budget degraded -> remaining repos skipped tree fetch!
    assert_eq!(mock.tree_fetch_calls.load(Ordering::SeqCst), 1);

    let cached = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/profile/midlimit")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cached.status(), StatusCode::OK);
    let json: Value = serde_json::from_str(&body_text(cached).await).unwrap();
    assert_eq!(json["degraded"], true);
    assert_eq!(json["technologies"]["docker"], 3);
    assert_eq!(json["technologies"]["rust"], 3);

    // Exhausted quota before profile fetch emits SSE error with structured code="rate_limited"
    mock.rate_limit_profile_fetch.store(true, Ordering::SeqCst);
    let hard_limited = app
        .oneshot(
            Request::builder()
                .uri("/api/scan?username=hardlimit")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(hard_limited.status(), StatusCode::OK);
    let err_sse = body_text(hard_limited).await;
    assert!(err_sse.contains("event: error"));
    assert!(err_sse.contains(r#""code":"rate_limited""#));
}

#[tokio::test]
async fn degraded_publication_does_not_block_inflight_full_scan_and_topics_refresh_on_cache_hit() {
    let mock = Arc::new(MockGitHub::new(2, 0));
    let (app, state) = build_test_app(test_config(2, 100), Arc::clone(&mock));

    // 1. Publication order invariant: full scan A starts (gen 1), degraded scan B starts (gen 2)
    //    and publishes first; A finishes second and MUST upgrade the cached snapshot to full!
    let opts = ScanOptions::canonical_badge();
    let now = Utc::now().timestamp();
    let lease_full_a = state
        .cache
        .begin_scan("raceuser", &CacheScope::Public, opts);
    let lease_deg_b = state
        .cache
        .begin_scan("raceuser", &CacheScope::Public, opts);

    let base_profile = GitHubProfile {
        login: "raceuser".to_string(),
        name: Some("Race User".to_string()),
        avatar_url: String::new(),
        bio: None,
        public_repos: 1,
        html_url: "https://github.com/raceuser".to_string(),
    };
    let degraded_res = ProfileScanResult {
        profile: base_profile.clone(),
        languages: BTreeMap::new(),
        technologies: BTreeMap::from([("rust".to_string(), 1)]),
        repos: vec![],
        scanned_at: now * 1000,
        scope: "public".to_string(),
        demo: false,
        degraded: true,
        notice: Some("degraded".to_string()),
    };
    let full_res = ProfileScanResult {
        profile: base_profile,
        languages: BTreeMap::from([("Rust".to_string(), 50_000)]),
        technologies: BTreeMap::from([("axum".to_string(), 1), ("rust".to_string(), 1)]),
        repos: vec![],
        scanned_at: now * 1000,
        scope: "public".to_string(),
        demo: false,
        degraded: false,
        notice: None,
    };

    assert!(
        state
            .cache
            .set_profile_with_lease(&lease_deg_b, &degraded_res, now)
            .unwrap()
    );
    assert!(
        state
            .cache
            .set_profile_with_lease(&lease_full_a, &full_res, now)
            .unwrap(),
        "in-flight full scan must still publish after a newer degraded scan"
    );
    drop(lease_deg_b);
    drop(lease_full_a);

    let winner = state
        .cache
        .get_profile("raceuser", &CacheScope::Public, opts, now)
        .unwrap()
        .unwrap();
    assert!(!winner.degraded);
    assert_eq!(winner.technologies.get("axum"), Some(&1));

    // 2. Full scans use strictly file/manifest/language evidence (never injecting unverified
    //    GitHub topics into full scans or canonical badges)
    *mock.topics_override.lock().unwrap() = Some(vec!["django".to_string()]);
    let full_topic_scan = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/scan?username=topicuser")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let _ = body_text(full_topic_scan).await;

    let full_topic_profile = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/profile/topicuser")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let full_topic_json: Value =
        serde_json::from_str(&body_text(full_topic_profile).await).unwrap();
    assert_eq!(full_topic_json["technologies"]["axum"], 2);
    assert!(
        full_topic_json["technologies"].get("django").is_none(),
        "full scans must rely on repository inspection/languages rather than unverified topics"
    );

    // Manifest-degraded full-path repo (lang+tree reserved at 14->12, manifest reservation fails)
    // merges topic metadata consistently with metadata-only fallback without writing repo_cache.
    let deg_mock = Arc::new(MockGitHub::new(1, 0));
    deg_mock
        .anon_rate_limit_remaining
        .store(14, Ordering::SeqCst);
    *deg_mock.topics_override.lock().unwrap() = Some(vec!["django".to_string()]);
    let (deg_app, _) = build_test_app(test_config(2, 100), Arc::clone(&deg_mock));
    let deg_scan = deg_app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/scan?username=manifestdeg")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let deg_sse = body_text(deg_scan).await;
    assert!(deg_sse.contains("event: done"));
    assert_eq!(deg_mock.tree_fetch_calls.load(Ordering::SeqCst), 1);
    let deg_prof = deg_app
        .oneshot(
            Request::builder()
                .uri("/api/profile/manifestdeg")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let deg_json: Value = serde_json::from_str(&body_text(deg_prof).await).unwrap();
    assert_eq!(deg_json["degraded"], true);
    assert_eq!(deg_json["technologies"]["django"], 1);

    // 3. Generic 403 Forbidden (permission denial) is NOT converted into a degraded success
    mock.forbidden_tree_fetch.store(true, Ordering::SeqCst);
    let perm_scan = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/scan?username=permuser")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let _ = body_text(perm_scan).await;

    let cached_perm = app
        .oneshot(
            Request::builder()
                .uri("/api/profile/permuser")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        cached_perm.status(),
        StatusCode::NOT_FOUND,
        "permission 403 must not be cached as a degraded quota snapshot"
    );
}

#[tokio::test]
async fn isolated_quota_and_auth_limiters_do_not_starve_invalidation_or_token_login() {
    let mock = Arc::new(MockGitHub::new(1, 0));
    let (app, state) = build_test_app(test_config(2, 2), Arc::clone(&mock));

    // Exhaust /api/rate-limit (quota_limiter = 2)
    for _ in 0..2 {
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/rate-limit")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
    }
    let limited_quota = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/rate-limit")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(limited_quota.status(), StatusCode::TOO_MANY_REQUESTS);

    // Owner cache withdrawal (api_limiter) MUST still succeed even when quota_limiter is exhausted!
    let exp = Utc::now().timestamp() + 3600;
    state
        .cache
        .save_session(
            &stackscan_server::models::StoredSession {
                session_id: "alice_iso_sess".to_string(),
                login: "alice".to_string(),
                avatar_url: String::new(),
                has_private_scope: false,
                access_token: "ghp_readonly_iso_12345".to_string(),
                expires_at: exp,
            },
            Utc::now().timestamp(),
        )
        .unwrap();
    let alice_cookie =
        sign_session_token(&state.config.session_secret, "alice_iso_sess", exp).unwrap();
    let inv = app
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
    assert_eq!(inv.status(), StatusCode::OK);

    // Exhaust /api/scan (scan_limiter = 2), then verify POST /api/auth/token (auth_limiter) still works!
    for _ in 0..2 {
        let s = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/scan?username=demo")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(s.status(), StatusCode::OK);
        let _ = body_text(s).await;
    }
    let blocked_scan = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/scan?username=demo")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(blocked_scan.status(), StatusCode::TOO_MANY_REQUESTS);

    let token_login = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/auth/token")
                .header(header::CONTENT_TYPE, "application/json")
                .header("sec-fetch-site", "same-origin")
                .body(Body::from(
                    r#"{"token":"ghp_readonly_after_scan_limit_123"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(token_login.status(), StatusCode::OK);
}

#[tokio::test]
async fn degraded_memory_cache_isolates_public_and_private_pools_and_never_persists_to_sqlite() {
    use stackscan_server::cache::CacheLimits;

    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("degraded_isolation.db");
    let db_str = db_path.to_str().unwrap();

    let limits = CacheLimits {
        max_public_profile_rows: 2,
        max_public_profile_bytes: 1024 * 1024,
        max_private_profile_rows: 2,
        max_private_profile_bytes: 1024 * 1024,
        max_public_repo_rows: 10,
        max_public_repo_bytes: 1024 * 1024,
        max_private_repo_rows: 10,
        max_private_repo_bytes: 1024 * 1024,
        max_pat_sessions: 256,
    };
    let store = CacheStore::open_with_limits(db_str, 3600, limits).unwrap();
    let opts = ScanOptions::canonical_badge();
    let now = Utc::now().timestamp();

    let make_degraded = |login: &str, scope: &str| ProfileScanResult {
        profile: GitHubProfile {
            login: login.to_string(),
            name: None,
            avatar_url: String::new(),
            bio: None,
            public_repos: 1,
            html_url: format!("https://github.com/{login}"),
        },
        languages: BTreeMap::new(),
        technologies: BTreeMap::from([("rust".to_string(), 1)]),
        repos: vec![],
        scanned_at: now * 1000,
        scope: scope.to_string(),
        demo: false,
        degraded: true,
        notice: Some("degraded".to_string()),
    };

    let priv_scope = CacheScope::PrivateOwner("alice".to_string());
    store
        .set_profile(
            "alice",
            &priv_scope,
            opts,
            &make_degraded("alice", "private"),
            now,
        )
        .unwrap();

    // Flood public degraded pool past its 2-row cap -> MUST NOT evict private degraded row!
    for i in 0..5 {
        let user = format!("pubuser{i}");
        store
            .set_profile(
                &user,
                &CacheScope::Public,
                opts,
                &make_degraded(&user, "public"),
                now + i,
            )
            .unwrap();
    }

    assert!(
        store
            .get_profile("alice", &priv_scope, opts, now + 10)
            .unwrap()
            .is_some(),
        "public degraded eviction must never evict private owner degraded snapshots"
    );

    // Reopening the same SQLite DB (simulating rollback/redeploy) sees zero degraded snapshots
    drop(store);
    let reopened = CacheStore::open_with_limits(db_str, 3600, limits).unwrap();
    assert!(
        reopened
            .get_profile("pubuser4", &CacheScope::Public, opts, now + 10)
            .unwrap()
            .is_none(),
        "degraded snapshots must not persist to SQLite across rollback/redeploy"
    );

    // Overlapping degraded scans preserve monotonic generation order (gen 1 cannot overwrite gen 2)
    let lease_older = reopened.begin_scan("orderuser", &CacheScope::Public, opts);
    let lease_newer = reopened.begin_scan("orderuser", &CacheScope::Public, opts);
    let mut newer_deg = make_degraded("orderuser", "public");
    newer_deg.technologies.insert("nextjs".to_string(), 1);
    let older_deg = make_degraded("orderuser", "public");

    assert!(
        reopened
            .set_profile_with_lease(&lease_newer, &newer_deg, now + 20)
            .unwrap()
    );
    assert!(
        !reopened
            .set_profile_with_lease(&lease_older, &older_deg, now + 25)
            .unwrap(),
        "older degraded scan must not overwrite newer degraded snapshot"
    );
    let stored_deg = reopened
        .get_profile("orderuser", &CacheScope::Public, opts, now + 25)
        .unwrap()
        .unwrap();
    assert_eq!(stored_deg.technologies.get("nextjs"), Some(&1));
}
