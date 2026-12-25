use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use chrono::Utc;
use reqwest::{Client, StatusCode, header};
use serde::Deserialize;

use crate::error::AppError;
use crate::models::{GitHubProfile, GitHubRateLimit, GitHubRepoSummary, ScanOptions};

const MAX_MANIFEST_BYTES: usize = 256 * 1024;
const USER_AGENT: &str = "StackScan-Rust/1.0";
const ANON_RATE_LIMIT_CACHE_TTL: Duration = Duration::from_secs(20);

#[derive(Debug, Clone)]
pub struct OAuthTokenExchange {
    pub access_token: String,
    pub scope: String,
}

#[derive(Debug, Clone)]
pub struct OAuthUserInfo {
    pub login: String,
    pub avatar_url: String,
    pub has_private_scope: bool,
    /// `Some(scopes)` when GitHub returned an authoritative `X-OAuth-Scopes` header;
    /// `None` when scope metadata was absent (e.g. fine-grained PATs).
    pub scopes: Option<Vec<String>>,
}

impl OAuthUserInfo {
    /// Returns true unless GitHub supplied authoritative `X-OAuth-Scopes` metadata
    /// confirming zero private/write scopes. Fail-closed when header is absent.
    #[must_use]
    pub fn has_disallowed_pat_scopes(&self) -> bool {
        if self.has_private_scope {
            return true;
        }
        let Some(scopes) = &self.scopes else {
            return true;
        };
        scopes.iter().any(|s| !is_readonly_pat_scope(s))
    }
}

#[must_use]
pub fn is_readonly_pat_scope(scope: &str) -> bool {
    matches!(scope.trim().to_ascii_lowercase().as_str(), "" | "read:user")
}

#[async_trait]
pub trait GitHubClient: Send + Sync {
    async fn get_user_profile(
        &self,
        username: &str,
        token: Option<&str>,
    ) -> Result<GitHubProfile, AppError>;

    async fn get_user_repos(
        &self,
        username: &str,
        options: ScanOptions,
        is_self_private: bool,
        token: Option<&str>,
    ) -> Result<Vec<GitHubRepoSummary>, AppError>;

    async fn get_repo_languages(
        &self,
        owner: &str,
        repo: &str,
        token: Option<&str>,
    ) -> Result<BTreeMap<String, u64>, AppError>;

    async fn get_repo_tree_paths(
        &self,
        owner: &str,
        repo: &str,
        default_branch: &str,
        token: Option<&str>,
    ) -> Result<Vec<String>, AppError>;

    async fn get_manifest_text(
        &self,
        owner: &str,
        repo: &str,
        path: &str,
        token: Option<&str>,
    ) -> Result<Option<String>, AppError>;

    async fn exchange_oauth_code(
        &self,
        client_id: &str,
        client_secret: &str,
        code: &str,
        redirect_uri: &str,
    ) -> Result<OAuthTokenExchange, AppError>;

    async fn get_authenticated_user(&self, access_token: &str) -> Result<OAuthUserInfo, AppError>;

    async fn get_rate_limit(&self, token: Option<&str>) -> Result<GitHubRateLimit, AppError>;
}

pub struct ReqwestGitHubClient {
    http: Client,
    api_base: String,
    oauth_base: String,
    fallback_pat: Option<String>,
    anon_rate_limit: Mutex<Option<(Instant, GitHubRateLimit)>>,
}

#[must_use]
pub fn is_loopback_url_host(raw: &str) -> bool {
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

/// Returns true only when `api_base` uses HTTPS or loopback plain HTTP (for local test mocks),
/// preventing bearer tokens from ever traversing a non-loopback cleartext HTTP upstream hop.
#[must_use]
pub fn is_secure_github_api_base(api_base: &str) -> bool {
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
        return is_loopback_url_host(trimmed);
    }
    false
}

impl ReqwestGitHubClient {
    pub fn new(
        api_base: String,
        oauth_base: String,
        fallback_pat: Option<String>,
    ) -> Result<Self, AppError> {
        let http = Client::builder()
            .timeout(Duration::from_secs(12))
            .connect_timeout(Duration::from_secs(5))
            .pool_max_idle_per_host(16)
            .user_agent(USER_AGENT)
            .build()
            .map_err(|e| AppError::Internal(format!("failed to construct HTTP client: {e}")))?;

        Ok(Self {
            http,
            api_base: api_base.trim_end_matches('/').to_string(),
            oauth_base: oauth_base.trim_end_matches('/').to_string(),
            fallback_pat,
            anon_rate_limit: Mutex::new(None),
        })
    }

    fn effective_token<'a>(&'a self, token: Option<&'a str>) -> Option<&'a str> {
        token.or(self.fallback_pat.as_deref())
    }

    fn store_anon_rate_limit(&self, sample: GitHubRateLimit) -> GitHubRateLimit {
        let mut slot = self
            .anon_rate_limit
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Within a known reset window, GitHub core remaining never increases; keep the lower
        // sample without refreshing its timestamp so late responses never overstate quota.
        if let Some((_, prev)) = *slot
            && sample.reset > 0
            && prev.reset == sample.reset
            && prev.remaining < sample.remaining
        {
            return prev;
        }
        *slot = Some((Instant::now(), sample));
        sample
    }

    fn record_rate_limit(&self, user_token: Option<&str>, headers: &header::HeaderMap) {
        // Only cache the shared anonymous / server-PAT quota; never mix per-user session quotas.
        if user_token.is_some() {
            return;
        }
        if let Some(rl) = parse_rate_limit_headers(headers) {
            let _ = self.store_anon_rate_limit(rl);
        }
    }

    fn cached_anon_rate_limit(&self) -> Option<GitHubRateLimit> {
        let now_instant = Instant::now();
        let now_unix = Utc::now().timestamp();
        let slot = self
            .anon_rate_limit
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (captured_at, rl) = (*slot)?;
        if now_instant.duration_since(captured_at) < ANON_RATE_LIMIT_CACHE_TTL
            && (rl.reset <= 0 || rl.reset > now_unix)
        {
            Some(rl)
        } else {
            None
        }
    }

    fn ensure_secure_bearer_transport(&self) -> Result<(), AppError> {
        if !is_secure_github_api_base(&self.api_base) {
            return Err(AppError::ServiceUnavailable(
                "GitHub API upstream must use HTTPS before transmitting bearer tokens (plain HTTP is permitted only on localhost)."
                    .to_string(),
            ));
        }
        Ok(())
    }

    fn api_get(
        &self,
        path: &str,
        token: Option<&str>,
    ) -> Result<reqwest::RequestBuilder, AppError> {
        let url = format!("{}{}", self.api_base, path);
        let mut req = self
            .http
            .get(url)
            .header(header::ACCEPT, "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28");
        if let Some(tok) = self.effective_token(token) {
            self.ensure_secure_bearer_transport()?;
            req = req.header(header::AUTHORIZATION, format!("Bearer {tok}"));
        }
        Ok(req)
    }
}

#[derive(Debug, Deserialize)]
struct GitTreeResponse {
    tree: Vec<GitTreeEntry>,
}

#[derive(Debug, Deserialize)]
struct GitTreeEntry {
    path: String,
    #[serde(rename = "type")]
    entry_type: String,
}

#[derive(Debug, Deserialize)]
struct OAuthTokenRaw {
    access_token: Option<String>,
    scope: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AuthenticatedUserRaw {
    login: String,
    avatar_url: String,
}

#[derive(Debug, Deserialize)]
struct RateLimitRaw {
    resources: RateLimitResourcesRaw,
}

#[derive(Debug, Deserialize)]
struct RateLimitResourcesRaw {
    core: GitHubRateLimit,
}

#[must_use]
pub fn parse_rate_limit_headers(headers: &header::HeaderMap) -> Option<GitHubRateLimit> {
    let limit = headers
        .get("x-ratelimit-limit")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u32>().ok())?;
    let remaining = headers
        .get("x-ratelimit-remaining")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u32>().ok())?;
    let reset = headers
        .get("x-ratelimit-reset")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<i64>().ok())
        .unwrap_or(0);
    Some(GitHubRateLimit {
        limit,
        remaining,
        reset,
    })
}

fn body_indicates_rate_limit(body: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    lower.contains("rate limit")
        || lower.contains("secondary rate")
        || lower.contains("abuse detection")
}

fn extract_rate_limit_reset(headers: &header::HeaderMap) -> Option<i64> {
    headers
        .get("x-ratelimit-reset")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<i64>().ok())
        .filter(|&r| r > 0)
}

fn map_github_status(
    status: StatusCode,
    headers: &header::HeaderMap,
    body: &str,
    context: &str,
) -> AppError {
    match status {
        StatusCode::NOT_FOUND => AppError::NotFound(format!("{context} not found on GitHub.")),
        StatusCode::TOO_MANY_REQUESTS => AppError::rate_limited(
            "GitHub API rate limit reached. Sign in with GitHub or configure GITHUB_PAT for higher limits.",
            extract_rate_limit_reset(headers),
        ),
        StatusCode::FORBIDDEN => {
            let is_rate_limit = headers
                .get("x-ratelimit-remaining")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|s| s.trim() == "0")
                || headers.contains_key(header::RETRY_AFTER)
                || body_indicates_rate_limit(body);
            if is_rate_limit {
                AppError::rate_limited(
                    "GitHub API rate limit reached. Sign in with GitHub or configure GITHUB_PAT for higher limits.",
                    extract_rate_limit_reset(headers),
                )
            } else {
                AppError::Forbidden(format!(
                    "GitHub API denied access (403) while fetching {context}."
                ))
            }
        }
        StatusCode::UNAUTHORIZED => {
            AppError::Unauthorized("GitHub authentication token is invalid or expired.".to_string())
        }
        other => AppError::Upstream(format!(
            "GitHub API error ({other}) while fetching {context}."
        )),
    }
}

async fn map_github_error_response(resp: reqwest::Response, context: &str) -> AppError {
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = if status == StatusCode::FORBIDDEN {
        resp.text().await.unwrap_or_default()
    } else {
        String::new()
    };
    map_github_status(status, &headers, &body, context)
}

#[async_trait]
impl GitHubClient for ReqwestGitHubClient {
    async fn get_user_profile(
        &self,
        username: &str,
        token: Option<&str>,
    ) -> Result<GitHubProfile, AppError> {
        let encoded = urlencoding::encode(username);
        let resp = self
            .api_get(&format!("/users/{encoded}"), token)?
            .send()
            .await
            .map_err(|e| AppError::Upstream(format!("GitHub profile request failed: {e}")))?;
        self.record_rate_limit(token, resp.headers());

        if !resp.status().is_success() {
            return Err(map_github_error_response(resp, &format!("user @{username}")).await);
        }

        resp.json::<GitHubProfile>()
            .await
            .map_err(|e| AppError::Upstream(format!("failed to decode GitHub profile: {e}")))
    }

    async fn get_user_repos(
        &self,
        username: &str,
        options: ScanOptions,
        is_self_private: bool,
        token: Option<&str>,
    ) -> Result<Vec<GitHubRepoSummary>, AppError> {
        let mut collected = Vec::new();
        let mut page: u32 = 1;
        let per_page: usize = 100;

        while collected.len() < options.limit && page <= 3 {
            let path = if is_self_private && token.is_some() {
                format!("/user/repos?per_page={per_page}&page={page}&sort=updated&type=owner")
            } else {
                let encoded = urlencoding::encode(username);
                format!("/users/{encoded}/repos?per_page={per_page}&page={page}&sort=updated")
            };

            let resp = self
                .api_get(&path, token)?
                .send()
                .await
                .map_err(|e| AppError::Upstream(format!("GitHub repos request failed: {e}")))?;
            self.record_rate_limit(token, resp.headers());

            if !resp.status().is_success() {
                return Err(
                    map_github_error_response(resp, &format!("repos for @{username}")).await,
                );
            }

            let batch = resp
                .json::<Vec<GitHubRepoSummary>>()
                .await
                .map_err(|e| AppError::Upstream(format!("failed to decode GitHub repos: {e}")))?;

            let batch_len = batch.len();
            if batch_len == 0 {
                break;
            }

            for repo in batch {
                if !options.include_forks && repo.fork {
                    continue;
                }
                if !options.include_archived && repo.archived {
                    continue;
                }
                if !is_self_private && repo.private {
                    continue;
                }
                collected.push(repo);
                if collected.len() >= options.limit {
                    break;
                }
            }

            if batch_len < per_page {
                break;
            }
            page += 1;
        }

        collected.truncate(options.limit);
        Ok(collected)
    }

    async fn get_repo_languages(
        &self,
        owner: &str,
        repo: &str,
        token: Option<&str>,
    ) -> Result<BTreeMap<String, u64>, AppError> {
        let owner_enc = urlencoding::encode(owner);
        let repo_enc = urlencoding::encode(repo);
        let resp = self
            .api_get(&format!("/repos/{owner_enc}/{repo_enc}/languages"), token)?
            .send()
            .await
            .map_err(|e| AppError::Upstream(format!("languages request failed: {e}")))?;
        self.record_rate_limit(token, resp.headers());

        if resp.status() == StatusCode::NOT_FOUND || resp.status() == StatusCode::NO_CONTENT {
            return Ok(BTreeMap::new());
        }
        if !resp.status().is_success() {
            return Err(
                map_github_error_response(resp, &format!("{owner}/{repo} languages")).await,
            );
        }

        resp.json::<BTreeMap<String, u64>>()
            .await
            .map_err(|e| AppError::Upstream(format!("failed to decode repo languages: {e}")))
    }

    async fn get_repo_tree_paths(
        &self,
        owner: &str,
        repo: &str,
        default_branch: &str,
        token: Option<&str>,
    ) -> Result<Vec<String>, AppError> {
        let owner_enc = urlencoding::encode(owner);
        let repo_enc = urlencoding::encode(repo);
        let ref_enc = urlencoding::encode(default_branch);
        let resp = self
            .api_get(
                &format!("/repos/{owner_enc}/{repo_enc}/git/trees/{ref_enc}?recursive=1"),
                token,
            )?
            .send()
            .await
            .map_err(|e| AppError::Upstream(format!("git tree request failed: {e}")))?;
        self.record_rate_limit(token, resp.headers());

        if matches!(
            resp.status(),
            StatusCode::NOT_FOUND | StatusCode::CONFLICT | StatusCode::UNPROCESSABLE_ENTITY
        ) {
            return Ok(Vec::new());
        }
        if !resp.status().is_success() {
            return Err(map_github_error_response(resp, &format!("{owner}/{repo} tree")).await);
        }

        let tree = resp
            .json::<GitTreeResponse>()
            .await
            .map_err(|e| AppError::Upstream(format!("failed to decode git tree: {e}")))?;

        Ok(prioritize_and_cap_tree_paths(
            tree.tree
                .into_iter()
                .filter(|e| e.entry_type == "blob")
                .map(|e| e.path),
            2_000,
        ))
    }

    async fn get_manifest_text(
        &self,
        owner: &str,
        repo: &str,
        path: &str,
        token: Option<&str>,
    ) -> Result<Option<String>, AppError> {
        let owner_enc = urlencoding::encode(owner);
        let repo_enc = urlencoding::encode(repo);
        let encoded_path = path
            .split('/')
            .map(|seg| urlencoding::encode(seg).into_owned())
            .collect::<Vec<_>>()
            .join("/");

        let url = format!(
            "{}/repos/{owner_enc}/{repo_enc}/contents/{encoded_path}",
            self.api_base
        );
        let mut req = self
            .http
            .get(url)
            .header(header::ACCEPT, "application/vnd.github.raw+json")
            .header("X-GitHub-Api-Version", "2022-11-28");
        if let Some(tok) = self.effective_token(token) {
            self.ensure_secure_bearer_transport()?;
            req = req.header(header::AUTHORIZATION, format!("Bearer {tok}"));
        }

        let mut resp = req
            .send()
            .await
            .map_err(|e| AppError::Upstream(format!("manifest fetch failed: {e}")))?;
        self.record_rate_limit(token, resp.headers());

        if matches!(
            resp.status(),
            StatusCode::NOT_FOUND | StatusCode::GONE | StatusCode::UNPROCESSABLE_ENTITY
        ) {
            return Ok(None);
        }
        if !resp.status().is_success() {
            return Err(map_github_error_response(resp, &format!("{owner}/{repo}:{path}")).await);
        }

        if let Some(len) = resp.content_length()
            && len as usize > MAX_MANIFEST_BYTES
        {
            return Ok(None);
        }

        let mut buf: Vec<u8> = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| AppError::Upstream(format!("failed to read manifest chunk: {e}")))?
        {
            if buf.len().saturating_add(chunk.len()) > MAX_MANIFEST_BYTES {
                return Ok(None);
            }
            buf.extend_from_slice(&chunk);
        }

        if buf.len() > MAX_MANIFEST_BYTES {
            return Ok(None);
        }

        Ok(String::from_utf8(buf).ok())
    }

    async fn exchange_oauth_code(
        &self,
        client_id: &str,
        client_secret: &str,
        code: &str,
        redirect_uri: &str,
    ) -> Result<OAuthTokenExchange, AppError> {
        let url = format!("{}/login/oauth/access_token", self.oauth_base);
        let resp = self
            .http
            .post(url)
            .header(header::ACCEPT, "application/json")
            .json(&serde_json::json!({
                "client_id": client_id,
                "client_secret": client_secret,
                "code": code,
                "redirect_uri": redirect_uri,
            }))
            .send()
            .await
            .map_err(|e| AppError::Upstream(format!("OAuth token exchange request failed: {e}")))?;

        if !resp.status().is_success() {
            return Err(AppError::Upstream(format!(
                "GitHub OAuth token exchange returned status {}",
                resp.status()
            )));
        }

        let raw = resp.json::<OAuthTokenRaw>().await.map_err(|e| {
            AppError::Upstream(format!("failed to decode OAuth token response: {e}"))
        })?;

        if let Some(err) = raw.error {
            let desc = raw.error_description.unwrap_or(err);
            return Err(AppError::Unauthorized(format!(
                "GitHub OAuth error: {desc}"
            )));
        }

        let access_token = raw.access_token.ok_or_else(|| {
            AppError::Upstream("GitHub OAuth response omitted access_token.".to_string())
        })?;

        Ok(OAuthTokenExchange {
            access_token,
            scope: raw.scope.unwrap_or_default(),
        })
    }

    async fn get_authenticated_user(&self, access_token: &str) -> Result<OAuthUserInfo, AppError> {
        self.ensure_secure_bearer_transport()?;
        let resp = self
            .http
            .get(format!("{}/user", self.api_base))
            .header(header::ACCEPT, "application/vnd.github+json")
            .header(header::AUTHORIZATION, format!("Bearer {access_token}"))
            .header("X-GitHub-Api-Version", "2022-11-28")
            .send()
            .await
            .map_err(|e| {
                AppError::Upstream(format!("failed to fetch authenticated GitHub user: {e}"))
            })?;

        if !resp.status().is_success() {
            return Err(map_github_error_response(resp, "authenticated user").await);
        }

        let scopes: Option<Vec<String>> = resp
            .headers()
            .get("x-oauth-scopes")
            .and_then(|v| v.to_str().ok())
            .map(|raw| {
                raw.split(',')
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| !s.is_empty())
                    .collect()
            });
        let has_private_scope = scopes
            .as_ref()
            .is_some_and(|list| list.iter().any(|s| s == "repo"));

        let user = resp
            .json::<AuthenticatedUserRaw>()
            .await
            .map_err(|e| AppError::Upstream(format!("failed to decode GitHub user: {e}")))?;

        Ok(OAuthUserInfo {
            login: user.login,
            avatar_url: user.avatar_url,
            has_private_scope,
            scopes,
        })
    }

    async fn get_rate_limit(&self, token: Option<&str>) -> Result<GitHubRateLimit, AppError> {
        if token.is_none()
            && let Some(cached) = self.cached_anon_rate_limit()
        {
            return Ok(cached);
        }

        let resp = self
            .api_get("/rate_limit", token)?
            .send()
            .await
            .map_err(|e| AppError::Upstream(format!("GitHub rate limit request failed: {e}")))?;

        if !resp.status().is_success() {
            return Err(map_github_error_response(resp, "rate limit").await);
        }

        let raw = resp
            .json::<RateLimitRaw>()
            .await
            .map_err(|e| AppError::Upstream(format!("failed to decode GitHub rate limit: {e}")))?;
        let core = raw.resources.core;

        if token.is_none() {
            return Ok(self.store_anon_rate_limit(core));
        }

        Ok(core)
    }
}

/// Keeps root and shallow manifest/config paths ahead of deep asset blobs before applying a cap.
#[must_use]
pub fn prioritize_and_cap_tree_paths<I>(paths: I, max_paths: usize) -> Vec<String>
where
    I: IntoIterator<Item = String>,
{
    let mut high_signal = Vec::new();
    let mut shallow = Vec::new();
    let mut other = Vec::new();

    for path in paths {
        let depth = path.matches('/').count();
        let lower = path.to_ascii_lowercase();
        let file = lower.rsplit('/').next().unwrap_or(&lower);
        let is_manifest_or_config = depth <= 2
            && (matches!(
                file,
                "package.json"
                    | "cargo.toml"
                    | "pyproject.toml"
                    | "requirements.txt"
                    | "go.mod"
                    | "gemfile"
                    | "composer.json"
                    | "pom.xml"
                    | "build.gradle"
                    | "build.gradle.kts"
                    | "pubspec.yaml"
                    | "mix.exs"
                    | "dockerfile"
                    | "docker-compose.yml"
                    | "docker-compose.yaml"
                    | "compose.yml"
                    | "compose.yaml"
                    | "tsconfig.json"
                    | "schema.prisma"
                    | "vercel.json"
                    | "netlify.toml"
                    | "fly.toml"
                    | "render.yaml"
                    | "wrangler.toml"
                    | "wrangler.jsonc"
                    | "flake.nix"
            ) || lower.starts_with(".github/workflows/")
                || file.ends_with(".csproj")
                || file.ends_with(".tf")
                || file.starts_with("astro.config.")
                || file.starts_with("next.config.")
                || file.starts_with("nuxt.config.")
                || file.starts_with("vite.config.")
                || file.starts_with("svelte.config.")
                || file.starts_with("tailwind.config.")
                || file.starts_with("drizzle.config.")
                || file.starts_with("playwright.config.")
                || file.starts_with("vitest.config.")
                || file.starts_with("jest.config."));

        if is_manifest_or_config {
            high_signal.push(path);
        } else if depth <= 1 {
            if shallow.len() < max_paths {
                shallow.push(path);
            }
        } else if other.len() < max_paths {
            other.push(path);
        }
    }

    let mut result =
        Vec::with_capacity(max_paths.min(high_signal.len() + shallow.len() + other.len()));
    result.extend(high_signal.into_iter().take(max_paths));
    if result.len() < max_paths {
        let rem = max_paths - result.len();
        result.extend(shallow.into_iter().take(rem));
    }
    if result.len() < max_paths {
        let rem = max_paths - result.len();
        result.extend(other.into_iter().take(rem));
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_root_manifests_when_thousands_of_assets_precede_them() {
        let mut blobs: Vec<String> = (0..2_500)
            .map(|i| format!("assets/images/nested/img_{i:04}.png"))
            .collect();
        blobs.push("package.json".to_string());
        blobs.push("Cargo.toml".to_string());
        blobs.push(".github/workflows/ci.yml".to_string());

        let capped = prioritize_and_cap_tree_paths(blobs, 2_000);
        assert_eq!(capped.len(), 2_000);
        assert!(capped.iter().any(|p| p == "package.json"));
        assert!(capped.iter().any(|p| p == "Cargo.toml"));
        assert!(capped.iter().any(|p| p == ".github/workflows/ci.yml"));
    }

    #[test]
    fn parses_rate_limit_headers_and_checks_readonly_pat_scopes() {
        let mut headers = header::HeaderMap::new();
        headers.insert("x-ratelimit-limit", "5000".parse().unwrap());
        headers.insert("x-ratelimit-remaining", "4988".parse().unwrap());
        headers.insert("x-ratelimit-reset", "1766647200".parse().unwrap());

        let parsed = parse_rate_limit_headers(&headers).unwrap();
        assert_eq!(parsed.limit, 5000);
        assert_eq!(parsed.remaining, 4988);
        assert_eq!(parsed.reset, 1_766_647_200);

        let readonly = OAuthUserInfo {
            login: "alice".to_string(),
            avatar_url: String::new(),
            has_private_scope: false,
            scopes: Some(vec!["read:user".to_string()]),
        };
        assert!(!readonly.has_disallowed_pat_scopes());

        let zero_scope = OAuthUserInfo {
            login: "alice".to_string(),
            avatar_url: String::new(),
            has_private_scope: false,
            scopes: Some(vec![]),
        };
        assert!(!zero_scope.has_disallowed_pat_scopes());

        let missing_header = OAuthUserInfo {
            login: "alice".to_string(),
            avatar_url: String::new(),
            has_private_scope: false,
            scopes: None,
        };
        assert!(missing_header.has_disallowed_pat_scopes());

        let write_scope = OAuthUserInfo {
            login: "alice".to_string(),
            avatar_url: String::new(),
            has_private_scope: false,
            scopes: Some(vec!["public_repo".to_string()]),
        };
        assert!(write_scope.has_disallowed_pat_scopes());

        let follow_scope = OAuthUserInfo {
            login: "alice".to_string(),
            avatar_url: String::new(),
            has_private_scope: false,
            scopes: Some(vec!["user:follow".to_string()]),
        };
        assert!(follow_scope.has_disallowed_pat_scopes());

        let extra_org_scope = OAuthUserInfo {
            login: "alice".to_string(),
            avatar_url: String::new(),
            has_private_scope: false,
            scopes: Some(vec!["read:org".to_string()]),
        };
        assert!(extra_org_scope.has_disallowed_pat_scopes());

        let extra_email_scope = OAuthUserInfo {
            login: "alice".to_string(),
            avatar_url: String::new(),
            has_private_scope: false,
            scopes: Some(vec!["user:email".to_string()]),
        };
        assert!(extra_email_scope.has_disallowed_pat_scopes());

        // Distinguish rate-limit 403 (primary, Retry-After, and secondary body message) from permission 403
        let mut rl_headers = header::HeaderMap::new();
        rl_headers.insert("x-ratelimit-remaining", "0".parse().unwrap());
        rl_headers.insert("x-ratelimit-reset", "1800000000".parse().unwrap());
        assert!(matches!(
            map_github_status(StatusCode::FORBIDDEN, &rl_headers, "", "repo"),
            AppError::RateLimited {
                reset: Some(1_800_000_000),
                ..
            }
        ));

        let mut retry_headers = header::HeaderMap::new();
        retry_headers.insert(header::RETRY_AFTER, "60".parse().unwrap());
        assert!(matches!(
            map_github_status(StatusCode::FORBIDDEN, &retry_headers, "", "repo"),
            AppError::RateLimited { reset: None, .. }
        ));

        let mut perm_headers = header::HeaderMap::new();
        perm_headers.insert("x-ratelimit-remaining", "4950".parse().unwrap());
        assert!(matches!(
            map_github_status(
                StatusCode::FORBIDDEN,
                &perm_headers,
                r#"{"message":"You have exceeded a secondary rate limit."}"#,
                "repo"
            ),
            AppError::RateLimited { reset: None, .. }
        ));
        assert!(matches!(
            map_github_status(
                StatusCode::FORBIDDEN,
                &perm_headers,
                r#"{"message":"Resource not accessible by integration"}"#,
                "repo"
            ),
            AppError::Forbidden(_)
        ));

        // Same-window higher remaining sample never overwrites a lower sample
        let client = ReqwestGitHubClient::new(
            "https://api.github.com".to_string(),
            "https://github.com".to_string(),
            None,
        )
        .unwrap();
        let future_reset = Utc::now().timestamp() + 3600;
        client.store_anon_rate_limit(GitHubRateLimit {
            limit: 60,
            remaining: 15,
            reset: future_reset,
        });
        let kept = client.store_anon_rate_limit(GitHubRateLimit {
            limit: 60,
            remaining: 20,
            reset: future_reset,
        });
        assert_eq!(kept.remaining, 15);
        assert_eq!(client.cached_anon_rate_limit().unwrap().remaining, 15);
        // Newer reset window updates cleanly
        client.store_anon_rate_limit(GitHubRateLimit {
            limit: 60,
            remaining: 60,
            reset: future_reset + 3600,
        });
        assert_eq!(client.cached_anon_rate_limit().unwrap().remaining, 60);
    }

    #[tokio::test]
    async fn refuses_sending_bearer_tokens_to_non_loopback_http_api_base() {
        let insecure = ReqwestGitHubClient::new(
            "http://api.insecure.example".to_string(),
            "https://github.com".to_string(),
            None,
        )
        .unwrap();

        assert!(matches!(
            insecure.get_authenticated_user("ghp_saved_token").await,
            Err(AppError::ServiceUnavailable(_))
        ));
        assert!(matches!(
            insecure.get_rate_limit(Some("ghp_saved_token")).await,
            Err(AppError::ServiceUnavailable(_))
        ));
        assert!(matches!(
            insecure
                .get_user_profile("octocat", Some("ghp_saved_token"))
                .await,
            Err(AppError::ServiceUnavailable(_))
        ));
        assert!(is_secure_github_api_base("https://api.github.com"));
        assert!(is_secure_github_api_base("http://127.0.0.1:9999"));
        assert!(is_secure_github_api_base("http://localhost:9999"));
        assert!(!is_secure_github_api_base("http://localhost@evil.example"));
        assert!(!is_secure_github_api_base("http://api.insecure.example"));
    }
}
