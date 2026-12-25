use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;

use axum::Json;
use axum::extract::{ConnectInfo, Extension, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, header};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use chrono::Utc;
use serde::Deserialize;
use serde_json::json;
use tokio::sync::mpsc;
use tokio_stream::StreamExt as _;
use tokio_stream::wrappers::ReceiverStream;

use crate::cache::CacheScope;
use crate::detector::demo_profile_result;
use crate::error::AppError;
use crate::github::is_secure_github_api_base;
use crate::models::{ScanOptions, ScanSseEvent};
use crate::routes::AppState;
use crate::scanner::ScanContext;
use crate::validation::{clamp_repo_limit, validate_same_origin_post, validate_username};

#[derive(Debug, Deserialize)]
pub struct ScanQuery {
    pub username: Option<String>,
    #[serde(default)]
    pub private: bool,
    #[serde(default)]
    pub forks: bool,
    #[serde(default)]
    pub archived: bool,
    pub limit: Option<String>,
    #[serde(default)]
    pub refresh: bool,
}

#[derive(Debug, Deserialize)]
pub struct ProfileQuery {
    #[serde(default)]
    pub private: bool,
    #[serde(default)]
    pub forks: bool,
    #[serde(default)]
    pub archived: bool,
    pub limit: Option<String>,
}

pub async fn get_profile(
    State(state): State<Arc<AppState>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Path(raw_username): Path<String>,
    Query(query): Query<ProfileQuery>,
) -> Result<Response, AppError> {
    let ip = state.client_ip(connect_info.as_ref().map(|e| &e.0), &headers);
    if let Err(retry_after) = state.api_limiter.check(ip) {
        return Ok(rate_limited_response(retry_after));
    }

    let username = validate_username(&raw_username)?;
    let options = ScanOptions {
        include_private: query.private,
        include_forks: query.forks,
        include_archived: query.archived,
        limit: clamp_repo_limit(query.limit.as_deref()),
    };

    let (scope, _token) =
        state.authorize_scan_scope(username, options.include_private, &headers)?;
    let now_secs = Utc::now().timestamp();

    if username.eq_ignore_ascii_case("demo") && !options.include_private {
        let demo = demo_profile_result(Utc::now().timestamp_millis());
        let _ = state
            .cache
            .set_profile("demo", &CacheScope::Public, options, &demo, now_secs);
        let mut resp = Json(demo).into_response();
        resp.headers_mut().insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("public, max-age=300"),
        );
        return Ok(resp);
    }

    let cached = state
        .cache
        .get_profile(username, &scope, options, now_secs)?;

    let Some(result) = cached else {
        return Err(AppError::NotFound(format!(
            "No cached scan found for @{username} with these options."
        )));
    };

    let mut resp = Json(result).into_response();
    let cache_control = match scope {
        CacheScope::Public => "public, max-age=300",
        CacheScope::PrivateOwner(_) => "private, no-store",
    };
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(cache_control),
    );
    Ok(resp)
}

/// Owner-authorized withdrawal of all public profile and repo cache snapshots for `{username}`.
pub async fn invalidate_profile(
    State(state): State<Arc<AppState>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Path(raw_username): Path<String>,
) -> Result<Response, AppError> {
    let ip = state.client_ip(connect_info.as_ref().map(|e| &e.0), &headers);
    if let Err(retry_after) = state.api_limiter.check(ip) {
        return Ok(rate_limited_response(retry_after));
    }

    validate_same_origin_post(&headers, &state.config.public_base_url)?;
    let username = validate_username(&raw_username)?;

    let Some((session, is_pat_session)) = state.resolve_session_with_kind(&headers)? else {
        return Err(AppError::Unauthorized(
            "Authentication with a valid signed session is required to withdraw public cache snapshots."
                .to_string(),
        ));
    };

    if is_pat_session {
        return Err(AppError::Forbidden(
            "Public cache withdrawal requires signing in with GitHub OAuth rather than a read-only quota token."
                .to_string(),
        ));
    }

    if !session.login.eq_ignore_ascii_case(username) {
        return Err(AppError::Forbidden(
            "Public cache withdrawal is restricted to the authenticated account owner.".to_string(),
        ));
    }

    // Propagate SQLite invalidation errors so callers never observe a false-positive withdrawal.
    let counts = state.cache.invalidate_public_profiles(username)?;
    let mut resp = Json(json!({
        "invalidated": true,
        "username": username,
        "deleted_profiles": counts.deleted_profiles,
        "deleted_repos": counts.deleted_repos,
    }))
    .into_response();
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    Ok(resp)
}

/// Reports live GitHub core API rate-limit status for the caller's effective public scan identity.
pub async fn rate_limit_status(
    State(state): State<Arc<AppState>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    let ip = state.client_ip(connect_info.as_ref().map(|e| &e.0), &headers);
    if let Err(retry_after) = state.quota_limiter.check(ip) {
        return Ok(rate_limited_response(retry_after));
    }

    let session = state.resolve_session(&headers)?;
    let session_public_token = session
        .as_ref()
        .filter(|s| !s.has_private_scope)
        .map(|s| s.access_token.as_str());

    if (session_public_token.is_some() || state.config.github_pat.is_some())
        && !is_secure_github_api_base(&state.config.github_api_base)
    {
        return Err(AppError::ServiceUnavailable(
            "GitHub API upstream must use HTTPS before transmitting bearer tokens (plain HTTP is permitted only on localhost)."
                .to_string(),
        ));
    }

    let source = if session_public_token.is_some() {
        "user_session"
    } else if state.config.github_pat.is_some() {
        "server_pat"
    } else {
        "anonymous"
    };

    let rl = state.github.get_rate_limit(session_public_token).await?;
    let mut resp = Json(json!({
        "limit": rl.limit,
        "remaining": rl.remaining,
        "reset": rl.reset,
        "authenticated": session.is_some(),
        "source": source,
    }))
    .into_response();
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    Ok(resp)
}

pub async fn scan_sse(
    State(state): State<Arc<AppState>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Query(query): Query<ScanQuery>,
) -> Result<Response, AppError> {
    let ip = state.client_ip(connect_info.as_ref().map(|e| &e.0), &headers);
    if let Err(retry_after) = state.scan_limiter.check(ip) {
        return Ok(rate_limited_response(retry_after));
    }

    let raw_username = query.username.as_deref().ok_or_else(|| {
        AppError::BadRequest("Query parameter 'username' is required.".to_string())
    })?;
    let username = validate_username(raw_username)?.to_string();

    let options = ScanOptions {
        include_private: query.private,
        include_forks: query.forks,
        include_archived: query.archived,
        limit: clamp_repo_limit(query.limit.as_deref()),
    };

    // Enforce authorization synchronously before opening SSE stream.
    let (scope, token) =
        state.authorize_scan_scope(&username, options.include_private, &headers)?;
    if (token.is_some() || state.config.github_pat.is_some())
        && !is_secure_github_api_base(&state.config.github_api_base)
    {
        return Err(AppError::ServiceUnavailable(
            "GitHub API upstream must use HTTPS before transmitting bearer tokens (plain HTTP is permitted only on localhost)."
                .to_string(),
        ));
    }

    let (tx, rx) = mpsc::channel::<ScanSseEvent>(64);
    let cache = Arc::clone(&state.cache);
    let github = Arc::clone(&state.github);
    let quota_coordinator = Arc::clone(&state.quota_coordinator);
    let max_concurrency = state.config.max_concurrency;
    let refresh = query.refresh;

    tokio::spawn(async move {
        let now_secs = Utc::now().timestamp();
        if !refresh
            && let Ok(Some(cached)) = cache.get_profile(&username, &scope, options, now_secs)
        {
            let _ = tx
                .send(ScanSseEvent::Status {
                    message: "Loaded verified cached scan result.".to_string(),
                })
                .await;
            let _ = tx.send(ScanSseEvent::Done(Box::new(cached))).await;
            return;
        }

        let ctx = ScanContext {
            github,
            cache,
            quota_coordinator,
            max_concurrency,
        };
        if let Err(err) = ctx
            .run_profile_scan(&username, options, scope, token, refresh, tx.clone())
            .await
        {
            let code =
                matches!(err, AppError::RateLimited { .. }).then(|| "rate_limited".to_string());
            let _ = tx
                .send(ScanSseEvent::Error {
                    message: err.public_message(),
                    code,
                })
                .await;
        }
    });

    let stream = ReceiverStream::new(rx).map(sse_event_from_scan);
    let mut resp = Sse::new(stream)
        .keep_alive(KeepAlive::default())
        .into_response();
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-cache, no-store"),
    );
    resp.headers_mut()
        .insert("x-accel-buffering", HeaderValue::from_static("no"));
    Ok(resp)
}

fn sse_event_from_scan(ev: ScanSseEvent) -> Result<Event, Infallible> {
    let name = ev.event_name();
    let data = ev
        .payload_json()
        .unwrap_or_else(|_| r#"{"message":"serialization error"}"#.to_string());
    Ok(Event::default().event(name).data(data))
}

pub fn rate_limited_response(retry_after_secs: u64) -> Response {
    let mut resp = (
        axum::http::StatusCode::TOO_MANY_REQUESTS,
        Json(json!({
            "error": format!("Rate limit exceeded. Retry after {retry_after_secs} seconds."),
            "code": "local_rate_limited",
            "retry_after": retry_after_secs,
        })),
    )
        .into_response();
    if let Ok(val) = HeaderValue::from_str(&retry_after_secs.to_string()) {
        resp.headers_mut().insert(header::RETRY_AFTER, val);
    }
    resp
}
