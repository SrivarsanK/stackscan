pub mod auth;
pub mod badge;
pub mod health;
pub mod scan;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::{ConnectInfo, Request};
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri, header};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use chrono::Utc;
use tower_http::compression::CompressionLayer;
use tower_http::services::ServeDir;
use tower_http::trace::TraceLayer;

use crate::cache::{CacheScope, CacheStore};
use crate::config::AppConfig;
use crate::error::AppError;
use crate::github::GitHubClient;
use crate::models::StoredSession;
use crate::rate_limit::IpRateLimiter;
use crate::scanner::QuotaCoordinator;
use crate::session::{SESSION_COOKIE_NAME, extract_cookie, verify_session_token};
use crate::validation::validate_username;

pub struct AppState {
    pub config: AppConfig,
    pub cache: Arc<CacheStore>,
    pub github: Arc<dyn GitHubClient>,
    pub api_limiter: Arc<IpRateLimiter>,
    pub scan_limiter: Arc<IpRateLimiter>,
    pub quota_limiter: Arc<IpRateLimiter>,
    pub auth_limiter: Arc<IpRateLimiter>,
    pub quota_coordinator: Arc<QuotaCoordinator>,
}

impl AppState {
    #[must_use]
    pub fn new(
        config: AppConfig,
        cache: Arc<CacheStore>,
        github: Arc<dyn GitHubClient>,
    ) -> Arc<Self> {
        let api_limiter = Arc::new(IpRateLimiter::new(
            config.rate_limit_per_min,
            Duration::from_secs(60),
        ));
        let scan_limiter = Arc::new(IpRateLimiter::new(
            config.scan_rate_limit_per_min,
            Duration::from_secs(60),
        ));
        let quota_limiter = Arc::new(IpRateLimiter::new(
            config.rate_limit_per_min,
            Duration::from_secs(60),
        ));
        let auth_limiter = Arc::new(IpRateLimiter::new(
            config.scan_rate_limit_per_min,
            Duration::from_secs(60),
        ));
        let quota_coordinator = Arc::new(QuotaCoordinator::default());
        Arc::new(Self {
            config,
            cache,
            github,
            api_limiter,
            scan_limiter,
            quota_limiter,
            auth_limiter,
            quota_coordinator,
        })
    }

    pub fn resolve_session(&self, headers: &HeaderMap) -> Result<Option<StoredSession>, AppError> {
        Ok(self.resolve_session_with_kind(headers)?.map(|(s, _)| s))
    }

    pub fn resolve_session_with_kind(
        &self,
        headers: &HeaderMap,
    ) -> Result<Option<(StoredSession, bool)>, AppError> {
        let Some(raw_cookie) = extract_cookie(headers, SESSION_COOKIE_NAME) else {
            return Ok(None);
        };
        let now_secs = Utc::now().timestamp();
        let Some(session_id) =
            verify_session_token(&self.config.session_secret, &raw_cookie, now_secs)
        else {
            return Ok(None);
        };
        self.cache.get_session_with_kind(&session_id, now_secs)
    }

    /// Canonical private/public scope authorization shared by `/api/profile` and `/api/scan`.
    pub fn authorize_scan_scope(
        &self,
        requested_username: &str,
        include_private: bool,
        headers: &HeaderMap,
    ) -> Result<(CacheScope, Option<String>), AppError> {
        let session = self.resolve_session(headers)?;

        if !include_private {
            // Never use a repo-scoped OAuth token for public publication, preventing a repository
            // that turns private mid-scan from being read via private authority and cached publicly.
            let token = session
                .filter(|s| !s.has_private_scope)
                .map(|s| s.access_token);
            return Ok((CacheScope::Public, token));
        }

        let Some(sess) = session else {
            return Err(AppError::Unauthorized(
                "Authentication with a valid signed session is required to access private repository scans."
                    .to_string(),
            ));
        };

        if !sess.login.eq_ignore_ascii_case(requested_username) {
            return Err(AppError::Forbidden(
                "Private repository scans are restricted to the authenticated account owner."
                    .to_string(),
            ));
        }

        if !sess.has_private_scope {
            return Err(AppError::Forbidden(
                "Private repository scanning requires re-authenticating with private repo scope."
                    .to_string(),
            ));
        }

        Ok((
            CacheScope::PrivateOwner(sess.login),
            Some(sess.access_token),
        ))
    }

    #[must_use]
    pub fn client_ip(
        &self,
        connect_info: Option<&ConnectInfo<SocketAddr>>,
        headers: &HeaderMap,
    ) -> IpAddr {
        let peer_ip = connect_info
            .map(|ci| ci.0.ip())
            .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));

        if !self.config.is_trusted_proxy_peer(peer_ip) {
            return peer_ip;
        }

        // Walk X-Forwarded-For right-to-left skipping trusted proxy hops so clients cannot spoof identity.
        if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
            let parsed_chain: Vec<IpAddr> = xff
                .split(',')
                .filter_map(|part| part.trim().parse::<IpAddr>().ok())
                .collect();

            if let Some(&client) = parsed_chain
                .iter()
                .rev()
                .find(|&&ip| !self.config.is_trusted_proxy_peer(ip))
            {
                return client;
            }
            if let Some(&first) = parsed_chain.first() {
                return first;
            }
        }

        peer_ip
    }
}

pub fn build_router(state: Arc<AppState>) -> Router {
    let static_dir = state.config.static_dir.clone();

    let static_service = ServeDir::new(&static_dir).fallback(get(move |uri: Uri| {
        let dir = static_dir.clone();
        async move { serve_profile_fallback(uri, dir).await }
    }));

    Router::new()
        .route("/health", get(health::health_check))
        .route("/api/auth/me", get(auth::me))
        .route("/api/auth/login", get(auth::login))
        .route("/api/auth/callback", get(auth::callback))
        .route("/api/auth/token", post(auth::connect_token))
        .route("/api/auth/logout", post(auth::logout))
        .route("/api/rate-limit", get(scan::rate_limit_status))
        .route("/api/scan", get(scan::scan_sse))
        .route("/api/profile/{username}", get(scan::get_profile))
        .route(
            "/api/profile/{username}/invalidate",
            post(scan::invalidate_profile),
        )
        .route("/api/badge/{target}", get(badge::get_badge))
        .fallback_service(static_service)
        .layer(middleware::from_fn(security_headers_middleware))
        .layer(CompressionLayer::new())
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

async fn serve_profile_fallback(uri: Uri, static_dir: PathBuf) -> Response {
    let path = uri.path();
    if path.starts_with("/api/") || path == "/api" {
        return AppError::NotFound("API endpoint not found.".to_string()).into_response();
    }

    let candidate = path.trim_matches('/');
    if candidate.is_empty() {
        return serve_html_file(&static_dir.join("index.html"))
            .await
            .unwrap_or_else(|| {
                (
                    StatusCode::OK,
                    Html("<!doctype html><html><body><h1>StackScan API</h1><p>Frontend assets not built yet.</p></body></html>"),
                )
                    .into_response()
            });
    }

    if !candidate.contains('/') && validate_username(candidate).is_ok() {
        let profile_html = static_dir.join("profile").join("index.html");
        if let Some(resp) = serve_html_file(&profile_html).await {
            return resp;
        }
        let alt_profile_html = static_dir.join("profile.html");
        if let Some(resp) = serve_html_file(&alt_profile_html).await {
            return resp;
        }
    }

    (
        StatusCode::NOT_FOUND,
        Html("<!doctype html><html><body style=\"background:#000;color:#fff;font-family:system-ui;padding:48px\"><h1>404 Not Found</h1><p><a href=\"/\" style=\"color:#38bdf8\">Return to StackScan</a></p></body></html>"),
    )
        .into_response()
}

async fn serve_html_file(path: &std::path::Path) -> Option<Response> {
    let html = tokio::fs::read_to_string(path).await.ok()?;
    let mut resp = (StatusCode::OK, Html(html)).into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    Some(resp)
}

async fn security_headers_middleware(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();

    headers
        .entry(header::X_CONTENT_TYPE_OPTIONS)
        .or_insert_with(|| HeaderValue::from_static("nosniff"));
    headers
        .entry(header::X_FRAME_OPTIONS)
        .or_insert_with(|| HeaderValue::from_static("DENY"));
    headers
        .entry(header::REFERRER_POLICY)
        .or_insert_with(|| HeaderValue::from_static("strict-origin-when-cross-origin"));
    headers
        .entry("permissions-policy")
        .or_insert_with(|| HeaderValue::from_static("camera=(), microphone=(), geolocation=()"));
    headers
        .entry(header::CONTENT_SECURITY_POLICY)
        .or_insert_with(|| {
            HeaderValue::from_static(
                "default-src 'self'; base-uri 'self'; object-src 'none'; frame-ancestors 'none'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com https://cdn.jsdelivr.net; font-src 'self' https://fonts.gstatic.com https://cdn.jsdelivr.net; img-src 'self' data: https://avatars.githubusercontent.com https://skillicons.dev; connect-src 'self'",
            )
        });

    resp
}
