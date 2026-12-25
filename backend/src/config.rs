use std::collections::HashMap;
use std::env;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use axum::http::HeaderMap;
use tracing::warn;

use crate::error::AppError;

#[derive(Debug, Clone)]
pub struct AppConfig {
    pub host: String,
    pub port: u16,
    pub public_base_url: String,
    pub database_path: String,
    pub static_dir: PathBuf,
    pub session_secret: Vec<u8>,
    pub cookie_secure: Option<bool>,
    pub trust_proxy: bool,
    pub trusted_proxies: Vec<IpAddr>,
    pub github_client_id: Option<String>,
    pub github_client_secret: Option<String>,
    pub github_redirect_uri: String,
    pub github_pat: Option<String>,
    pub github_api_base: String,
    pub github_oauth_base: String,
    pub max_concurrency: usize,
    pub cache_ttl_secs: u64,
    pub rate_limit_per_min: u32,
    pub scan_rate_limit_per_min: u32,
}

impl AppConfig {
    pub fn from_env() -> Result<Self, AppError> {
        let dotenv_vars = load_dotenv_fallback(&[Path::new(".env"), Path::new("../.env")]);
        Self::from_env_with_fallback(&dotenv_vars)
    }

    pub fn from_env_with_fallback(dotenv: &HashMap<String, String>) -> Result<Self, AppError> {
        let host = get_non_empty("HOST", dotenv).unwrap_or_else(|| "0.0.0.0".to_string());
        let port = get_parse::<u16>("PORT", dotenv).unwrap_or(8080);
        let public_base_url = get_non_empty("PUBLIC_BASE_URL", dotenv)
            .unwrap_or_else(|| format!("http://localhost:{port}"))
            .trim_end_matches('/')
            .to_string();

        let database_path = get_non_empty("DATABASE_PATH", dotenv)
            .unwrap_or_else(|| "data/stackscan.db".to_string());
        let static_dir = PathBuf::from(
            get_non_empty("STATIC_DIR", dotenv).unwrap_or_else(|| "dist".to_string()),
        );

        let session_secret = match get_non_empty("SESSION_SECRET", dotenv) {
            Some(secret) => {
                if secret.len() < 32 {
                    warn!(
                        "SESSION_SECRET is shorter than 32 bytes; use a 32+ byte secret in production"
                    );
                }
                secret.into_bytes()
            }
            None => {
                warn!(
                    "SESSION_SECRET not set; generating ephemeral CSPRNG secret for this process"
                );
                let mut bytes = vec![0u8; 32];
                getrandom::fill(&mut bytes).map_err(|e| {
                    AppError::Internal(format!("failed to generate ephemeral session secret: {e}"))
                })?;
                bytes
            }
        };

        let cookie_secure = get_non_empty("COOKIE_SECURE", dotenv).and_then(|v| {
            match v.to_ascii_lowercase().as_str() {
                "true" | "1" | "yes" => Some(true),
                "false" | "0" | "no" => Some(false),
                _ => None,
            }
        });

        let trust_proxy = get_bool("TRUST_PROXY", false, dotenv);
        let trusted_proxies = get_non_empty("TRUSTED_PROXIES", dotenv)
            .map(|raw| {
                raw.split(',')
                    .filter_map(|s| s.trim().parse::<IpAddr>().ok())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();

        let github_client_id = get_non_empty("GITHUB_CLIENT_ID", dotenv);
        let github_client_secret = get_non_empty("GITHUB_CLIENT_SECRET", dotenv);
        let github_redirect_uri = get_non_empty("GITHUB_REDIRECT_URI", dotenv)
            .unwrap_or_else(|| format!("{public_base_url}/api/auth/callback"));
        let github_pat = get_non_empty("GITHUB_PAT", dotenv);
        let github_api_base = get_non_empty("GITHUB_API_BASE", dotenv)
            .unwrap_or_else(|| "https://api.github.com".to_string())
            .trim_end_matches('/')
            .to_string();
        let github_oauth_base = get_non_empty("GITHUB_OAUTH_BASE", dotenv)
            .unwrap_or_else(|| "https://github.com".to_string())
            .trim_end_matches('/')
            .to_string();

        let max_concurrency = get_parse::<usize>("MAX_CONCURRENCY", dotenv)
            .unwrap_or(4)
            .clamp(1, 8);
        let cache_ttl_secs = get_parse::<u64>("CACHE_TTL_SECS", dotenv)
            .unwrap_or(86_400)
            .clamp(60, 7 * 86_400);
        let rate_limit_per_min = get_parse::<u32>("RATE_LIMIT_PER_MIN", dotenv)
            .unwrap_or(60)
            .clamp(5, 10_000);
        let scan_rate_limit_per_min = get_parse::<u32>("SCAN_RATE_LIMIT_PER_MIN", dotenv)
            .unwrap_or(15)
            .clamp(2, 1_000);

        Ok(Self {
            host,
            port,
            public_base_url,
            database_path,
            static_dir,
            session_secret,
            cookie_secure,
            trust_proxy,
            trusted_proxies,
            github_client_id,
            github_client_secret,
            github_redirect_uri,
            github_pat,
            github_api_base,
            github_oauth_base,
            max_concurrency,
            cache_ttl_secs,
            rate_limit_per_min,
            scan_rate_limit_per_min,
        })
    }

    #[must_use]
    pub fn oauth_enabled(&self) -> bool {
        self.github_client_id.is_some() && self.github_client_secret.is_some()
    }

    /// Returns true only when proxy trust is enabled AND the socket peer is a verified proxy IP.
    #[must_use]
    pub fn is_trusted_proxy_peer(&self, peer: IpAddr) -> bool {
        if !self.trust_proxy {
            return false;
        }
        if !self.trusted_proxies.is_empty() {
            return self.trusted_proxies.contains(&peer);
        }
        is_private_or_loopback(peer)
    }

    #[must_use]
    pub fn cookie_secure_for(&self, headers: &HeaderMap, peer: Option<IpAddr>) -> bool {
        if let Some(explicit) = self.cookie_secure {
            return explicit;
        }
        if self.public_base_url.starts_with("https://") {
            return true;
        }
        if peer.is_some_and(|p| self.is_trusted_proxy_peer(p))
            && let Some(proto) = headers
                .get("x-forwarded-proto")
                .and_then(|v| v.to_str().ok())
        {
            return proto
                .split(',')
                .next_back()
                .is_some_and(|last| last.trim().eq_ignore_ascii_case("https"));
        }
        false
    }
}

#[must_use]
fn is_private_or_loopback(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

/// Safe, thread-safe `.env` file parser that avoids unsafe `std::env::set_var` in Rust 2024.
#[must_use]
pub fn parse_dotenv_str(content: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for raw_line in content.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let line = trimmed.strip_prefix("export ").unwrap_or(trimmed).trim();
        let Some((raw_key, raw_val)) = line.split_once('=') else {
            continue;
        };
        let key = raw_key.trim();
        if key.is_empty() {
            continue;
        }
        let val = unquote_env_value(raw_val.trim());
        map.insert(key.to_string(), val);
    }
    map
}

fn unquote_env_value(val: &str) -> String {
    let mut chars = val.chars();
    if let Some(quote) = chars.next().filter(|&c| c == '"' || c == '\'') {
        let mut out = String::new();
        for ch in chars {
            if ch == quote {
                return out;
            }
            out.push(ch);
        }
        return out;
    }
    val.split(" #").next().unwrap_or(val).trim().to_string()
}

fn load_dotenv_fallback(paths: &[&Path]) -> HashMap<String, String> {
    for path in paths {
        if let Ok(content) = std::fs::read_to_string(path) {
            return parse_dotenv_str(&content);
        }
    }
    HashMap::new()
}

fn resolve_env_key<F>(key: &str, dotenv: &HashMap<String, String>, lookup: F) -> Option<String>
where
    F: Fn(&str) -> Result<String, env::VarError>,
{
    match lookup(key) {
        Ok(val) => {
            let trimmed = val.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        }
        Err(env::VarError::NotPresent) => dotenv
            .get(key)
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty()),
        Err(env::VarError::NotUnicode(_)) => None,
    }
}

fn get_non_empty(key: &str, dotenv: &HashMap<String, String>) -> Option<String> {
    resolve_env_key(key, dotenv, |k| env::var(k))
}

fn get_parse<T: std::str::FromStr>(key: &str, dotenv: &HashMap<String, String>) -> Option<T> {
    get_non_empty(key, dotenv).and_then(|v| v.parse::<T>().ok())
}

fn get_bool(key: &str, default: bool, dotenv: &HashMap<String, String>) -> bool {
    match get_non_empty(key, dotenv) {
        Some(v) => matches!(v.to_ascii_lowercase().as_str(), "true" | "1" | "yes"),
        None => default,
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    #[test]
    fn parses_dotenv_comments_exports_and_quotes() {
        let sample = r#"
# Comment line
PORT="9090" # local port comment
export GITHUB_CLIENT_ID="cid#123" # keeps hash inside quotes
GITHUB_CLIENT_SECRET='sec_456' # single-quoted trailing comment
TRUST_PROXY=true # inline comment
EMPTY_KEY=
"#;
        let parsed = parse_dotenv_str(sample);
        assert_eq!(parsed.get("PORT").map(String::as_str), Some("9090"));
        assert_eq!(
            parsed.get("GITHUB_CLIENT_ID").map(String::as_str),
            Some("cid#123")
        );
        assert_eq!(
            parsed.get("GITHUB_CLIENT_SECRET").map(String::as_str),
            Some("sec_456")
        );
        assert_eq!(parsed.get("TRUST_PROXY").map(String::as_str), Some("true"));
        assert_eq!(parsed.get("EMPTY_KEY").map(String::as_str), Some(""));

        // Explicit empty process env var must override .env fallback to None
        let mut dotenv = HashMap::new();
        dotenv.insert("GITHUB_PAT".to_string(), "file_token".to_string());
        assert_eq!(
            resolve_env_key("GITHUB_PAT", &dotenv, |_| Ok(String::new())),
            None
        );
        assert_eq!(
            resolve_env_key("GITHUB_PAT", &dotenv, |_| Err(env::VarError::NotPresent)),
            Some("file_token".to_string())
        );
    }

    #[test]
    fn verifies_trusted_proxy_peers_strictly() {
        let mut cfg = AppConfig::from_env_with_fallback(&HashMap::new()).unwrap();
        cfg.trust_proxy = false;
        assert!(!cfg.is_trusted_proxy_peer(IpAddr::V4(Ipv4Addr::LOCALHOST)));

        cfg.trust_proxy = true;
        cfg.trusted_proxies.clear();
        assert!(cfg.is_trusted_proxy_peer(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert!(cfg.is_trusted_proxy_peer(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))));
        assert!(!cfg.is_trusted_proxy_peer(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10))));

        cfg.trusted_proxies = vec![IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))];
        assert!(cfg.is_trusted_proxy_peer(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))));
        assert!(!cfg.is_trusted_proxy_peer(IpAddr::V4(Ipv4Addr::LOCALHOST)));

        // cookie_secure_for must read the trusted-proxy-appended LAST X-Forwarded-Proto entry
        cfg.cookie_secure = None;
        cfg.public_base_url = "http://internal.example.com".to_string();
        let trusted_peer = Some(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)));
        let mut h_https = HeaderMap::new();
        h_https.insert("x-forwarded-proto", "http, https".parse().unwrap());
        assert!(cfg.cookie_secure_for(&h_https, trusted_peer));

        let mut h_spoofed = HeaderMap::new();
        h_spoofed.insert("x-forwarded-proto", "https, http".parse().unwrap());
        assert!(!cfg.cookie_secure_for(&h_spoofed, trusted_peer));
    }
}
