use std::env;
use std::path::PathBuf;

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
        let host = env_non_empty("HOST").unwrap_or_else(|| "0.0.0.0".to_string());
        let port = env_parse::<u16>("PORT").unwrap_or(8080);
        let public_base_url = env_non_empty("PUBLIC_BASE_URL")
            .unwrap_or_else(|| format!("http://localhost:{port}"))
            .trim_end_matches('/')
            .to_string();

        let database_path =
            env_non_empty("DATABASE_PATH").unwrap_or_else(|| "data/stackscan.db".to_string());
        let static_dir =
            PathBuf::from(env_non_empty("STATIC_DIR").unwrap_or_else(|| "dist".to_string()));

        let session_secret = match env_non_empty("SESSION_SECRET") {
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

        let cookie_secure =
            env_non_empty("COOKIE_SECURE").and_then(|v| match v.to_ascii_lowercase().as_str() {
                "true" | "1" | "yes" => Some(true),
                "false" | "0" | "no" => Some(false),
                _ => None,
            });

        let trust_proxy = env_bool("TRUST_PROXY", false);
        let github_client_id = env_non_empty("GITHUB_CLIENT_ID");
        let github_client_secret = env_non_empty("GITHUB_CLIENT_SECRET");
        let github_redirect_uri = env_non_empty("GITHUB_REDIRECT_URI")
            .unwrap_or_else(|| format!("{public_base_url}/api/auth/callback"));
        let github_pat = env_non_empty("GITHUB_PAT");
        let github_api_base = env_non_empty("GITHUB_API_BASE")
            .unwrap_or_else(|| "https://api.github.com".to_string())
            .trim_end_matches('/')
            .to_string();
        let github_oauth_base = env_non_empty("GITHUB_OAUTH_BASE")
            .unwrap_or_else(|| "https://github.com".to_string())
            .trim_end_matches('/')
            .to_string();

        let max_concurrency = env_parse::<usize>("MAX_CONCURRENCY")
            .unwrap_or(4)
            .clamp(1, 8);
        let cache_ttl_secs = env_parse::<u64>("CACHE_TTL_SECS")
            .unwrap_or(86_400)
            .clamp(60, 7 * 86_400);
        let rate_limit_per_min = env_parse::<u32>("RATE_LIMIT_PER_MIN")
            .unwrap_or(60)
            .clamp(5, 10_000);
        let scan_rate_limit_per_min = env_parse::<u32>("SCAN_RATE_LIMIT_PER_MIN")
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

    #[must_use]
    pub fn cookie_secure_for(&self, headers: &HeaderMap) -> bool {
        if let Some(explicit) = self.cookie_secure {
            return explicit;
        }
        if self.public_base_url.starts_with("https://") {
            return true;
        }
        if self.trust_proxy
            && let Some(proto) = headers
                .get("x-forwarded-proto")
                .and_then(|v| v.to_str().ok())
        {
            return proto
                .split(',')
                .next()
                .is_some_and(|first| first.trim().eq_ignore_ascii_case("https"));
        }
        false
    }
}

fn env_non_empty(key: &str) -> Option<String> {
    env::var(key)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn env_parse<T: std::str::FromStr>(key: &str) -> Option<T> {
    env_non_empty(key).and_then(|v| v.parse::<T>().ok())
}

fn env_bool(key: &str, default: bool) -> bool {
    match env_non_empty(key) {
        Some(v) => matches!(v.to_ascii_lowercase().as_str(), "true" | "1" | "yes"),
        None => default,
    }
}
