use axum::http::HeaderMap;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use subtle::ConstantTimeEq;

use crate::error::AppError;

type HmacSha256 = Hmac<Sha256>;

pub const SESSION_COOKIE_NAME: &str = "stackscan_session";
pub const OAUTH_STATE_COOKIE_NAME: &str = "stackscan_oauth_state";
pub const SESSION_TTL_SECS: i64 = 7 * 24 * 60 * 60;
pub const PAT_SESSION_TTL_SECS: i64 = 24 * 60 * 60;
pub const OAUTH_STATE_TTL_SECS: i64 = 300;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OAuthStatePayload {
    pub state: String,
    pub return_to: String,
    pub include_private: bool,
    pub exp: i64,
}

pub fn random_hex_32() -> Result<String, AppError> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|e| AppError::Internal(format!("CSPRNG failure: {e}")))?;
    Ok(hex::encode(bytes))
}

fn compute_hmac(secret: &[u8], domain: &[u8], payload: &[u8]) -> Result<Vec<u8>, AppError> {
    let mut mac = HmacSha256::new_from_slice(secret)
        .map_err(|e| AppError::Internal(format!("invalid HMAC key: {e}")))?;
    mac.update(domain);
    mac.update(b":");
    mac.update(payload);
    Ok(mac.finalize().into_bytes().to_vec())
}

pub fn sign_session_token(
    secret: &[u8],
    session_id: &str,
    expires_at: i64,
) -> Result<String, AppError> {
    let raw = format!("{session_id}.{expires_at}");
    let payload_b64 = URL_SAFE_NO_PAD.encode(raw.as_bytes());
    let sig = compute_hmac(secret, b"session", payload_b64.as_bytes())?;
    let sig_b64 = URL_SAFE_NO_PAD.encode(sig);
    Ok(format!("{payload_b64}.{sig_b64}"))
}

#[must_use]
pub fn verify_session_token(secret: &[u8], token: &str, now_secs: i64) -> Option<String> {
    let (payload_b64, sig_b64) = token.split_once('.')?;
    let provided_sig = URL_SAFE_NO_PAD.decode(sig_b64).ok()?;
    let expected_sig = compute_hmac(secret, b"session", payload_b64.as_bytes()).ok()?;

    if provided_sig.len() != expected_sig.len() || !bool::from(provided_sig.ct_eq(&expected_sig)) {
        return None;
    }

    let raw_bytes = URL_SAFE_NO_PAD.decode(payload_b64).ok()?;
    let raw = String::from_utf8(raw_bytes).ok()?;
    let (session_id, exp_str) = raw.split_once('.')?;
    let exp = exp_str.parse::<i64>().ok()?;
    if exp <= now_secs || session_id.is_empty() {
        return None;
    }
    Some(session_id.to_string())
}

pub fn sign_oauth_state(secret: &[u8], payload: &OAuthStatePayload) -> Result<String, AppError> {
    let json = serde_json::to_vec(payload)
        .map_err(|e| AppError::Internal(format!("failed to serialize oauth state: {e}")))?;
    let payload_b64 = URL_SAFE_NO_PAD.encode(json);
    let sig = compute_hmac(secret, b"oauth-state", payload_b64.as_bytes())?;
    let sig_b64 = URL_SAFE_NO_PAD.encode(sig);
    Ok(format!("{payload_b64}.{sig_b64}"))
}

pub fn verify_oauth_state(
    secret: &[u8],
    cookie_value: &str,
    query_state: &str,
    now_secs: i64,
) -> Result<OAuthStatePayload, AppError> {
    let (payload_b64, sig_b64) = cookie_value
        .split_once('.')
        .ok_or_else(|| AppError::BadRequest("Malformed OAuth state cookie.".to_string()))?;

    let provided_sig = URL_SAFE_NO_PAD
        .decode(sig_b64)
        .map_err(|_| AppError::BadRequest("Malformed OAuth state signature.".to_string()))?;
    let expected_sig = compute_hmac(secret, b"oauth-state", payload_b64.as_bytes())?;

    if provided_sig.len() != expected_sig.len() || !bool::from(provided_sig.ct_eq(&expected_sig)) {
        return Err(AppError::BadRequest(
            "Invalid OAuth state signature.".to_string(),
        ));
    }

    let payload_bytes = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|_| AppError::BadRequest("Malformed OAuth state payload.".to_string()))?;
    let payload: OAuthStatePayload = serde_json::from_slice(&payload_bytes)
        .map_err(|_| AppError::BadRequest("Corrupted OAuth state payload.".to_string()))?;

    if payload.exp <= now_secs {
        return Err(AppError::BadRequest(
            "OAuth state has expired. Please start login again.".to_string(),
        ));
    }

    let state_matches = payload.state.len() == query_state.len()
        && bool::from(payload.state.as_bytes().ct_eq(query_state.as_bytes()));
    if !state_matches || query_state.is_empty() {
        return Err(AppError::BadRequest(
            "OAuth state mismatch (CSRF validation failed).".to_string(),
        ));
    }

    Ok(payload)
}

#[must_use]
pub fn extract_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    for header in headers.get_all(axum::http::header::COOKIE) {
        let Ok(raw) = header.to_str() else {
            continue;
        };
        for pair in raw.split(';') {
            let Some((k, v)) = pair.trim().split_once('=') else {
                continue;
            };
            if k.trim() == name {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

#[must_use]
pub fn build_set_cookie(name: &str, value: &str, max_age: i64, secure: bool) -> String {
    let mut cookie = format!("{name}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}");
    if secure {
        cookie.push_str("; Secure");
    }
    cookie
}

#[must_use]
pub fn build_clear_cookie(name: &str, secure: bool) -> String {
    build_set_cookie(name, "", 0, secure)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_SECRET: &[u8] = b"0123456789abcdef0123456789abcdef";

    #[test]
    fn session_token_roundtrip_and_tamper_rejection() {
        let token = sign_session_token(TEST_SECRET, "sess_abc123", 2000).unwrap();
        assert_eq!(
            verify_session_token(TEST_SECRET, &token, 1500),
            Some("sess_abc123".to_string())
        );
        // Expired
        assert_eq!(verify_session_token(TEST_SECRET, &token, 2001), None);
        // Tampered payload
        let mut tampered = token.clone();
        tampered.replace_range(0..1, if tampered.starts_with('A') { "B" } else { "A" });
        assert_eq!(verify_session_token(TEST_SECRET, &tampered, 1500), None);
        // Wrong secret
        assert_eq!(
            verify_session_token(b"different_secret_key_for_testing!", &token, 1500),
            None
        );
    }

    #[test]
    fn oauth_state_verification_blocks_mismatch_and_expiry() {
        let payload = OAuthStatePayload {
            state: "nonce_xyz".to_string(),
            return_to: "/octocat".to_string(),
            include_private: false,
            exp: 5000,
        };
        let signed = sign_oauth_state(TEST_SECRET, &payload).unwrap();

        let verified = verify_oauth_state(TEST_SECRET, &signed, "nonce_xyz", 4900).unwrap();
        assert_eq!(verified.return_to, "/octocat");
        assert!(verify_oauth_state(TEST_SECRET, &signed, "wrong_nonce", 4900).is_err());
        assert!(verify_oauth_state(TEST_SECRET, &signed, "nonce_xyz", 5001).is_err());
    }
}
