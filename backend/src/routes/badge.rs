use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::{ConnectInfo, Extension, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use chrono::Utc;
use serde::Deserialize;

use crate::badge::{
    BadgeStyle, BadgeTheme, compute_etag, render_profile_badge, render_unscanned_badge,
};
use crate::detector::demo_profile_result;
use crate::error::AppError;
use crate::routes::AppState;
use crate::routes::scan::rate_limited_response;
use crate::validation::validate_username;

#[derive(Debug, Deserialize)]
pub struct BadgeQuery {
    pub theme: Option<String>,
    pub style: Option<String>,
}

pub async fn get_badge(
    State(state): State<Arc<AppState>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Path(raw_target): Path<String>,
    Query(query): Query<BadgeQuery>,
) -> Result<Response, AppError> {
    let ip = state.client_ip(connect_info.as_ref().map(|e| &e.0), &headers);
    if let Err(retry_after) = state.api_limiter.check(ip) {
        return Ok(rate_limited_response(retry_after));
    }

    let raw_username = raw_target.strip_suffix(".svg").unwrap_or(&raw_target);
    let username = validate_username(raw_username)?;

    let theme = match query
        .theme
        .as_deref()
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("light") => BadgeTheme::Light,
        _ => BadgeTheme::Dark,
    };

    let style = match query
        .style
        .as_deref()
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("flat") => BadgeStyle::Flat,
        _ => BadgeStyle::Card,
    };

    let now_secs = Utc::now().timestamp();
    let (svg, cache_control) = if username.eq_ignore_ascii_case("demo") {
        let demo = demo_profile_result(Utc::now().timestamp_millis());
        (
            render_profile_badge(&demo, theme, style),
            "public, max-age=3600, stale-while-revalidate=86400",
        )
    } else if let Some(public_profile) =
        state.cache.get_latest_public_profile(username, now_secs)?
    {
        // Strictly public scope only: private repo scans never appear on public badges.
        (
            render_profile_badge(&public_profile, theme, style),
            "public, max-age=3600, stale-while-revalidate=86400",
        )
    } else {
        (
            render_unscanned_badge(username, theme, style),
            "public, max-age=300",
        )
    };

    let etag = compute_etag(&svg);
    if headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim() == etag)
    {
        let mut not_mod = StatusCode::NOT_MODIFIED.into_response();
        if let Ok(etag_val) = HeaderValue::from_str(&etag) {
            not_mod.headers_mut().insert(header::ETAG, etag_val);
        }
        not_mod.headers_mut().insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static(cache_control),
        );
        return Ok(not_mod);
    }

    let mut resp = (StatusCode::OK, svg).into_response();
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("image/svg+xml; charset=utf-8"),
    );
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(cache_control),
    );
    if let Ok(etag_val) = HeaderValue::from_str(&etag) {
        h.insert(header::ETAG, etag_val);
    }
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; style-src 'unsafe-inline'"),
    );
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );

    Ok(resp)
}
