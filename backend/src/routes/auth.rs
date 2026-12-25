use std::net::SocketAddr;
use std::sync::Arc;

use axum::Json;
use axum::extract::{ConnectInfo, Extension, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use chrono::Utc;
use serde::Deserialize;
use serde_json::json;

use crate::error::AppError;
use crate::models::{PublicSessionUser, StoredSession};
use crate::routes::AppState;
use crate::routes::scan::rate_limited_response;
use crate::session::{
    OAUTH_STATE_COOKIE_NAME, OAUTH_STATE_TTL_SECS, OAuthStatePayload, PAT_SESSION_TTL_SECS,
    SESSION_COOKIE_NAME, SESSION_TTL_SECS, build_clear_cookie, build_set_cookie, extract_cookie,
    random_hex_32, sign_oauth_state, sign_session_token, verify_oauth_state, verify_session_token,
};
use crate::validation::{validate_return_to, validate_same_origin_post};

#[derive(Debug, Deserialize)]
pub struct LoginQuery {
    pub return_to: Option<String>,
    pub redirect: Option<String>,
    #[serde(default)]
    pub private: bool,
}

#[derive(Debug, Deserialize)]
pub struct CallbackQuery {
    pub code: Option<String>,
    pub state: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ConnectTokenRequest {
    pub token: String,
}

const MIN_PAT_LEN: usize = 10;
const MAX_PAT_LEN: usize = 512;

fn is_loopback_host(raw: &str) -> bool {
    let trimmed = raw.trim().to_ascii_lowercase();
    let without_scheme = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))
        .unwrap_or(&trimmed);
    let authority = without_scheme.split('/').next().unwrap_or("");
    if authority.contains('@') {
        return false;
    }
    let host = if let Some(rest) = authority.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };
    matches!(host, "localhost" | "127.0.0.1" | "::1")
}

fn is_plaintext_non_loopback_url(raw: &str) -> bool {
    let trimmed = raw.trim();
    let Some(rest) = trimmed
        .get(..7)
        .filter(|prefix| prefix.eq_ignore_ascii_case("http://"))
        .map(|_| &trimmed[7..])
    else {
        return false;
    };
    !is_loopback_host(rest)
}

fn github_api_transport_is_secure(api_base: &str) -> bool {
    let trimmed = api_base.trim();
    if trimmed
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://"))
    {
        return true;
    }
    if trimmed
        .get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("http://"))
    {
        return is_loopback_host(trimmed);
    }
    false
}

fn token_transport_is_secure(
    state: &AppState,
    headers: &HeaderMap,
    peer_ip: Option<std::net::IpAddr>,
) -> bool {
    // Reject explicit plaintext non-loopback Origin/Referer unconditionally.
    if headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .is_some_and(is_plaintext_non_loopback_url)
        || headers
            .get(header::REFERER)
            .and_then(|v| v.to_str().ok())
            .is_some_and(is_plaintext_non_loopback_url)
    {
        return false;
    }

    // Derive HTTPS strictly from the trusted reverse proxy's appended X-Forwarded-Proto value
    // (last entry in comma-separated list, matching right-to-left client_ip traversal) rather
    // than COOKIE_SECURE or PUBLIC_BASE_URL, because the Axum listener itself speaks plain TCP.
    if peer_ip.is_some_and(|p| state.config.is_trusted_proxy_peer(p))
        && headers
            .get("x-forwarded-proto")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.rsplit(',').next())
            .is_some_and(|last| last.trim().eq_ignore_ascii_case("https"))
    {
        return true;
    }

    let peer_is_loopback = peer_ip.is_none_or(|ip| ip.is_loopback());
    let host_ok = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .is_none_or(is_loopback_host);
    peer_is_loopback && is_loopback_host(&state.config.public_base_url) && host_ok
}

fn validate_pat_format(raw: &str) -> Result<&str, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AppError::BadRequest(
            "Please paste a GitHub Personal Access Token.".to_string(),
        ));
    }
    if trimmed.starts_with("github_pat_") {
        return Err(AppError::BadRequest(
            "Fine-grained tokens (github_pat_) do not expose verifiable read-only scope headers via GitHub's API. Please create a zero-scope classic Personal Access Token (ghp_) so StackScan can verify read-only public access server-side."
                .to_string(),
        ));
    }
    if !trimmed.starts_with("ghp_") {
        return Err(AppError::BadRequest(
            "Only classic read-only GitHub Personal Access Tokens starting with 'ghp_' are accepted."
                .to_string(),
        ));
    }
    if trimmed.len() < MIN_PAT_LEN
        || trimmed.len() > MAX_PAT_LEN
        || !trimmed.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(AppError::BadRequest(
            "Invalid GitHub Personal Access Token format.".to_string(),
        ));
    }
    Ok(trimmed)
}

pub async fn me(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    let session = state.resolve_session(&headers)?;
    let user = session.as_ref().map(PublicSessionUser::from);
    let body = Json(json!({
        "authenticated": user.is_some(),
        "oauth_enabled": state.config.oauth_enabled(),
        "token_auth_enabled": true,
        "user": user,
    }));

    let mut resp = body.into_response();
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    Ok(resp)
}

pub async fn login(
    State(state): State<Arc<AppState>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Query(query): Query<LoginQuery>,
) -> Result<Response, AppError> {
    // Always validate return_to/redirect strictly first so open redirects fail with 400.
    let raw_return_to = query.return_to.as_deref().or(query.redirect.as_deref());
    let return_to = validate_return_to(raw_return_to)?;

    let Some(client_id) = state.config.github_client_id.as_deref() else {
        return Err(AppError::ServiceUnavailable(
            "GitHub OAuth is not configured on this server. Public scans and /demo work without login."
                .to_string(),
        ));
    };
    if state.config.github_client_secret.is_none() {
        return Err(AppError::ServiceUnavailable(
            "GitHub OAuth client secret is not configured on this server.".to_string(),
        ));
    }

    let state_nonce = random_hex_32()?;
    let now_secs = Utc::now().timestamp();
    let oauth_payload = OAuthStatePayload {
        state: state_nonce.clone(),
        return_to,
        include_private: query.private,
        exp: now_secs + OAUTH_STATE_TTL_SECS,
    };
    let state_cookie_val = sign_oauth_state(&state.config.session_secret, &oauth_payload)?;

    // Minimal least-privilege scope: read:user by default, repo ONLY on explicit private opt-in.
    let scope = if query.private {
        "read:user repo"
    } else {
        "read:user"
    };

    let authorize_url = format!(
        "{}/login/oauth/authorize?client_id={}&redirect_uri={}&scope={}&state={}",
        state.config.github_oauth_base,
        urlencoding::encode(client_id),
        urlencoding::encode(&state.config.github_redirect_uri),
        urlencoding::encode(scope),
        urlencoding::encode(&state_nonce),
    );

    let peer_ip = connect_info.as_ref().map(|e| e.0.0.ip());
    let secure = state.config.cookie_secure_for(&headers, peer_ip);
    let cookie = build_set_cookie(
        OAUTH_STATE_COOKIE_NAME,
        &state_cookie_val,
        OAUTH_STATE_TTL_SECS,
        secure,
    );

    let mut response = Redirect::temporary(&authorize_url).into_response();
    if let Ok(cookie_header) = HeaderValue::from_str(&cookie) {
        response
            .headers_mut()
            .append(header::SET_COOKIE, cookie_header);
    }
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    Ok(response)
}

pub async fn callback(
    State(state): State<Arc<AppState>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Query(query): Query<CallbackQuery>,
) -> Result<Response, AppError> {
    let code = query
        .code
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::BadRequest("Missing OAuth authorization code.".to_string()))?;

    let query_state = query
        .state
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::BadRequest("Missing OAuth state parameter.".to_string()))?;

    let cookie_val = extract_cookie(&headers, OAUTH_STATE_COOKIE_NAME).ok_or_else(|| {
        AppError::BadRequest(
            "Missing OAuth state cookie. Please restart login from StackScan.".to_string(),
        )
    })?;

    let now_secs = Utc::now().timestamp();
    let verified_state = verify_oauth_state(
        &state.config.session_secret,
        &cookie_val,
        query_state,
        now_secs,
    )?;

    // Defense in depth: re-validate return_to before redirecting.
    let return_to = validate_return_to(Some(&verified_state.return_to))?;

    let (Some(client_id), Some(client_secret)) = (
        state.config.github_client_id.as_deref(),
        state.config.github_client_secret.as_deref(),
    ) else {
        return Err(AppError::ServiceUnavailable(
            "GitHub OAuth credentials are not configured on this server.".to_string(),
        ));
    };

    let token_exchange = state
        .github
        .exchange_oauth_code(
            client_id,
            client_secret,
            code,
            &state.config.github_redirect_uri,
        )
        .await?;

    let user_info = state
        .github
        .get_authenticated_user(&token_exchange.access_token)
        .await?;

    let token_scopes_has_repo = token_exchange
        .scope
        .split([',', ' '])
        .any(|s| s.trim().eq_ignore_ascii_case("repo"));
    let has_private_scope = user_info.has_private_scope || token_scopes_has_repo;

    let session_id = random_hex_32()?;
    let expires_at = now_secs + SESSION_TTL_SECS;
    let signed_session = sign_session_token(&state.config.session_secret, &session_id, expires_at)?;

    let stored = StoredSession {
        session_id: session_id.clone(),
        login: user_info.login,
        avatar_url: user_info.avatar_url,
        has_private_scope,
        access_token: token_exchange.access_token,
        expires_at,
    };
    state.cache.save_session(&stored, now_secs)?;

    let peer_ip = connect_info.as_ref().map(|e| e.0.0.ip());
    let secure = state.config.cookie_secure_for(&headers, peer_ip);

    let session_cookie = build_set_cookie(
        SESSION_COOKIE_NAME,
        &signed_session,
        SESSION_TTL_SECS,
        secure,
    );
    let clear_state_cookie = build_clear_cookie(OAUTH_STATE_COOKIE_NAME, secure);

    let mut response = Redirect::to(&return_to).into_response();
    if let Ok(val) = HeaderValue::from_str(&session_cookie) {
        response.headers_mut().append(header::SET_COOKIE, val);
    }
    if let Ok(val) = HeaderValue::from_str(&clear_state_cookie) {
        response.headers_mut().append(header::SET_COOKIE, val);
    }
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );

    Ok(response)
}

/// Validates a user-supplied read-only classic GitHub PAT (`ghp_`) via `GET /user` and
/// authoritative `X-OAuth-Scopes` headers, then atomically creates a signed HttpOnly
/// server-side session cookie without storing tokens in browser storage or echoing them back.
pub async fn connect_token(
    State(state): State<Arc<AppState>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Json(payload): Json<ConnectTokenRequest>,
) -> Result<Response, AppError> {
    let ip = state.client_ip(connect_info.as_ref().map(|e| &e.0), &headers);
    if let Err(retry_after) = state.auth_limiter.check(ip) {
        return Ok(rate_limited_response(retry_after));
    }

    let peer_ip = connect_info.as_ref().map(|e| e.0.0.ip());
    if !token_transport_is_secure(&state, &headers, peer_ip) {
        return Err(AppError::BadRequest(
            "Connecting a GitHub token requires HTTPS (cleartext HTTP is permitted only on localhost)."
                .to_string(),
        ));
    }

    validate_same_origin_post(&headers, &state.config.public_base_url)?;
    if state.resolve_session(&headers)?.is_some() {
        return Err(AppError::BadRequest(
            "You are already signed in. Please log out first before connecting another GitHub token."
                .to_string(),
        ));
    }

    let token = validate_pat_format(&payload.token)?;
    if !github_api_transport_is_secure(&state.config.github_api_base) {
        return Err(AppError::ServiceUnavailable(
            "GitHub API upstream must use HTTPS before transmitting personal access tokens (plain HTTP is permitted only on localhost)."
                .to_string(),
        ));
    }

    let user_info = state.github.get_authenticated_user(token).await?;
    if user_info.has_disallowed_pat_scopes() {
        return Err(AppError::BadRequest(
            "Token has private, write, or unverifiable scopes. For security, please connect a classic GitHub Personal Access Token (ghp_) with no scopes selected (or strictly read:user)."
                .to_string(),
        ));
    }

    let now_secs = Utc::now().timestamp();
    let session_id = random_hex_32()?;
    let expires_at = now_secs + PAT_SESSION_TTL_SECS;
    let signed_session = sign_session_token(&state.config.session_secret, &session_id, expires_at)?;

    let stored = StoredSession {
        session_id: session_id.clone(),
        login: user_info.login,
        avatar_url: user_info.avatar_url,
        has_private_scope: false,
        access_token: token.to_string(),
        expires_at,
    };
    state.cache.save_pat_session(&stored, now_secs)?;

    let secure = state.config.cookie_secure_for(&headers, peer_ip);
    let session_cookie = build_set_cookie(
        SESSION_COOKIE_NAME,
        &signed_session,
        PAT_SESSION_TTL_SECS,
        secure,
    );

    let public_user = PublicSessionUser::from(&stored);
    let mut response = (
        StatusCode::OK,
        Json(json!({
            "authenticated": true,
            "oauth_enabled": state.config.oauth_enabled(),
            "token_auth_enabled": true,
            "user": public_user,
        })),
    )
        .into_response();

    if let Ok(val) = HeaderValue::from_str(&session_cookie) {
        response.headers_mut().append(header::SET_COOKIE, val);
    }
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );

    Ok(response)
}

pub async fn logout(
    State(state): State<Arc<AppState>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    validate_same_origin_post(&headers, &state.config.public_base_url)?;

    let now_secs = Utc::now().timestamp();
    if let Some(raw_cookie) = extract_cookie(&headers, SESSION_COOKIE_NAME)
        && let Some(session_id) =
            verify_session_token(&state.config.session_secret, &raw_cookie, now_secs)
    {
        // Propagate SQLite revocation failure so caller never treats failed revocation as success.
        state.cache.delete_session(&session_id)?;
    }

    let peer_ip = connect_info.as_ref().map(|e| e.0.0.ip());
    let secure = state.config.cookie_secure_for(&headers, peer_ip);
    let clear_session = build_clear_cookie(SESSION_COOKIE_NAME, secure);
    let clear_legacy_token = build_clear_cookie("github_token", secure);
    let clear_legacy_user = build_clear_cookie("github_user", secure);

    let mut response = (StatusCode::OK, Json(json!({ "ok": true }))).into_response();
    for c in [clear_session, clear_legacy_token, clear_legacy_user] {
        if let Ok(val) = HeaderValue::from_str(&c) {
            response.headers_mut().append(header::SET_COOKIE, val);
        }
    }
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    Ok(response)
}
