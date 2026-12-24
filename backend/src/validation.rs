use std::sync::OnceLock;

use axum::http::HeaderMap;
use regex::Regex;

use crate::error::AppError;

pub const MIN_REPO_LIMIT: usize = 1;
pub const DEFAULT_REPO_LIMIT: usize = 30;
pub const MAX_REPO_LIMIT: usize = 50;
pub const MAX_RETURN_TO_LEN: usize = 256;

fn username_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        // INFALLIBLE: static compile-time validated regex literal
        Regex::new(r"^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,37}[a-zA-Z0-9])?$")
            .expect("valid username regex")
    })
}

fn return_to_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        // INFALLIBLE: static compile-time validated regex literal
        Regex::new(r"^/[A-Za-z0-9._/?=&%+-]*$").expect("valid return_to regex")
    })
}

pub fn validate_username(raw: &str) -> Result<&str, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || !username_regex().is_match(trimmed) {
        return Err(AppError::BadRequest(
            "Invalid GitHub username. Must be 1-39 alphanumeric characters or hyphens, without leading or trailing hyphens."
                .to_string(),
        ));
    }
    Ok(trimmed)
}

#[must_use]
pub fn clamp_repo_limit(raw: Option<&str>) -> usize {
    let Some(value) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return DEFAULT_REPO_LIMIT;
    };
    match value.parse::<i64>() {
        Ok(parsed) if parsed <= MIN_REPO_LIMIT as i64 => MIN_REPO_LIMIT,
        Ok(parsed) if parsed >= MAX_REPO_LIMIT as i64 => MAX_REPO_LIMIT,
        Ok(parsed) => parsed as usize,
        Err(_) => DEFAULT_REPO_LIMIT,
    }
}

pub fn validate_return_to(raw: Option<&str>) -> Result<String, AppError> {
    let Some(val) = raw else {
        return Ok("/".to_string());
    };
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return Ok("/".to_string());
    }
    if trimmed.len() > MAX_RETURN_TO_LEN
        || !trimmed.starts_with('/')
        || trimmed.starts_with("//")
        || trimmed.starts_with("/\\")
        || trimmed.contains('\\')
        || trimmed.contains("://")
        || trimmed.contains('\r')
        || trimmed.contains('\n')
        || trimmed.contains('\0')
        || !return_to_regex().is_match(trimmed)
    {
        return Err(AppError::BadRequest(
            "Invalid return_to path. Only relative paths starting with a single '/' are permitted."
                .to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

pub fn validate_same_origin_post(
    headers: &HeaderMap,
    public_base_url: &str,
) -> Result<(), AppError> {
    let mut verified_signal = false;

    if let Some(fetch_site) = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok()) {
        let site = fetch_site.trim().to_ascii_lowercase();
        if site != "same-origin" && site != "none" {
            return Err(AppError::Forbidden(
                "Cross-site state-changing request rejected.".to_string(),
            ));
        }
        verified_signal = true;
    }

    if let Some(origin) = headers.get("origin").and_then(|v| v.to_str().ok()) {
        if !origin_matches_server(origin, headers, public_base_url) {
            return Err(AppError::Forbidden(
                "Request Origin does not match server origin.".to_string(),
            ));
        }
        verified_signal = true;
    } else if !verified_signal
        && let Some(referer) = headers.get("referer").and_then(|v| v.to_str().ok())
    {
        if !referer_matches_server(referer, headers, public_base_url) {
            return Err(AppError::Forbidden(
                "Request Referer does not match server origin.".to_string(),
            ));
        }
        verified_signal = true;
    }

    if !verified_signal {
        return Err(AppError::Forbidden(
            "Missing same-origin verification header (Sec-Fetch-Site, Origin, or Referer)."
                .to_string(),
        ));
    }

    Ok(())
}

fn origin_matches_server(origin: &str, headers: &HeaderMap, public_base_url: &str) -> bool {
    let origin_clean = origin.trim().trim_end_matches('/');
    let host_matches = headers
        .get("host")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|host| {
            let host = host.trim();
            origin_clean.eq_ignore_ascii_case(&format!("http://{host}"))
                || origin_clean.eq_ignore_ascii_case(&format!("https://{host}"))
        });
    let base_matches = origin_clean.eq_ignore_ascii_case(public_base_url.trim_end_matches('/'));
    host_matches || base_matches
}

fn referer_matches_server(referer: &str, headers: &HeaderMap, public_base_url: &str) -> bool {
    let trimmed = referer.trim();
    let Some(scheme_end) = trimmed.find("://") else {
        return false;
    };
    let rest = &trimmed[scheme_end + 3..];
    let origin_end = rest.find('/').map_or(trimmed.len(), |i| scheme_end + 3 + i);
    origin_matches_server(&trimmed[..origin_end], headers, public_base_url)
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderValue;

    use super::*;

    #[test]
    fn accepts_valid_github_usernames() {
        for name in ["a", "octocat", "SrivarsanK", "rust-lang", "user-123-ok"] {
            assert_eq!(validate_username(name).unwrap(), name);
        }
    }

    #[test]
    fn rejects_invalid_github_usernames() {
        let too_long = "a".repeat(40);
        for bad in [
            "",
            "-leading",
            "trailing-",
            "../etc/passwd",
            "user<script>",
            "hello world",
            "foo/bar",
            &too_long,
        ] {
            assert!(
                validate_username(bad).is_err(),
                "expected invalid username: {bad}"
            );
        }
    }

    #[test]
    fn clamps_repo_limit_strictly() {
        assert_eq!(clamp_repo_limit(None), DEFAULT_REPO_LIMIT);
        assert_eq!(clamp_repo_limit(Some("")), DEFAULT_REPO_LIMIT);
        assert_eq!(clamp_repo_limit(Some("not-a-num")), DEFAULT_REPO_LIMIT);
        assert_eq!(clamp_repo_limit(Some("0")), MIN_REPO_LIMIT);
        assert_eq!(clamp_repo_limit(Some("-50")), MIN_REPO_LIMIT);
        assert_eq!(clamp_repo_limit(Some("12")), 12);
        assert_eq!(clamp_repo_limit(Some("9999")), MAX_REPO_LIMIT);
    }

    #[test]
    fn validates_return_to_and_blocks_open_redirects() {
        assert_eq!(validate_return_to(None).unwrap(), "/");
        assert_eq!(validate_return_to(Some("/octocat")).unwrap(), "/octocat");
        assert_eq!(
            validate_return_to(Some("/octocat?private=true&limit=25")).unwrap(),
            "/octocat?private=true&limit=25"
        );

        for evil in [
            "https://evil.com",
            "http://evil.com/phish",
            "//evil.com",
            "//evil.com/path",
            "/\\evil.com",
            "javascript:alert(1)",
            "data:text/html,boom",
            "/ok\r\nLocation: https://evil.com",
            "/bad<script>",
        ] {
            assert!(
                validate_return_to(Some(evil)).is_err(),
                "expected open redirect rejected: {evil}"
            );
        }
    }

    #[test]
    fn same_origin_post_rejects_cross_site() {
        let mut headers = HeaderMap::new();
        headers.insert("sec-fetch-site", HeaderValue::from_static("cross-site"));
        assert!(validate_same_origin_post(&headers, "http://localhost:8080").is_err());

        let mut ok_headers = HeaderMap::new();
        ok_headers.insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
        ok_headers.insert("origin", HeaderValue::from_static("http://localhost:8080"));
        assert!(validate_same_origin_post(&ok_headers, "http://localhost:8080").is_ok());

        let mut bad_origin = HeaderMap::new();
        bad_origin.insert("origin", HeaderValue::from_static("https://evil.example"));
        assert!(validate_same_origin_post(&bad_origin, "http://localhost:8080").is_err());

        let empty = HeaderMap::new();
        assert!(validate_same_origin_post(&empty, "http://localhost:8080").is_err());

        let mut ok_referer = HeaderMap::new();
        ok_referer.insert(
            "referer",
            HeaderValue::from_static("http://localhost:8080/octocat"),
        );
        assert!(validate_same_origin_post(&ok_referer, "http://localhost:8080").is_ok());
    }
}
