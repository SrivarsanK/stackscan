use std::collections::BTreeMap;
use std::time::Duration;

use async_trait::async_trait;
use reqwest::{Client, StatusCode, header};
use serde::Deserialize;

use crate::error::AppError;
use crate::models::{GitHubProfile, GitHubRepoSummary, ScanOptions};

const MAX_MANIFEST_BYTES: usize = 256 * 1024;
const USER_AGENT: &str = "StackScan-Rust/1.0";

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
}

pub struct ReqwestGitHubClient {
    http: Client,
    api_base: String,
    oauth_base: String,
    fallback_pat: Option<String>,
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
        })
    }

    fn effective_token<'a>(&'a self, token: Option<&'a str>) -> Option<&'a str> {
        token.or(self.fallback_pat.as_deref())
    }

    fn api_get(&self, path: &str, token: Option<&str>) -> reqwest::RequestBuilder {
        let url = format!("{}{}", self.api_base, path);
        let mut req = self
            .http
            .get(url)
            .header(header::ACCEPT, "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28");
        if let Some(tok) = self.effective_token(token) {
            req = req.header(header::AUTHORIZATION, format!("Bearer {tok}"));
        }
        req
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

fn map_github_status(status: StatusCode, context: &str) -> AppError {
    match status {
        StatusCode::NOT_FOUND => AppError::NotFound(format!("{context} not found on GitHub.")),
        StatusCode::FORBIDDEN | StatusCode::TOO_MANY_REQUESTS => AppError::RateLimited(
            "GitHub API rate limit reached. Sign in with GitHub or configure GITHUB_PAT for higher limits."
                .to_string(),
        ),
        StatusCode::UNAUTHORIZED => {
            AppError::Unauthorized("GitHub authentication token is invalid or expired.".to_string())
        }
        other => AppError::Upstream(format!("GitHub API error ({other}) while fetching {context}.")),
    }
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
            .api_get(&format!("/users/{encoded}"), token)
            .send()
            .await
            .map_err(|e| AppError::Upstream(format!("GitHub profile request failed: {e}")))?;

        if !resp.status().is_success() {
            return Err(map_github_status(
                resp.status(),
                &format!("user @{username}"),
            ));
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
                .api_get(&path, token)
                .send()
                .await
                .map_err(|e| AppError::Upstream(format!("GitHub repos request failed: {e}")))?;

            if !resp.status().is_success() {
                return Err(map_github_status(
                    resp.status(),
                    &format!("repos for @{username}"),
                ));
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
            .api_get(&format!("/repos/{owner_enc}/{repo_enc}/languages"), token)
            .send()
            .await
            .map_err(|e| AppError::Upstream(format!("languages request failed: {e}")))?;

        if resp.status() == StatusCode::NOT_FOUND || resp.status() == StatusCode::NO_CONTENT {
            return Ok(BTreeMap::new());
        }
        if !resp.status().is_success() {
            return Err(map_github_status(
                resp.status(),
                &format!("{owner}/{repo} languages"),
            ));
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
            )
            .send()
            .await
            .map_err(|e| AppError::Upstream(format!("git tree request failed: {e}")))?;

        if matches!(
            resp.status(),
            StatusCode::NOT_FOUND | StatusCode::CONFLICT | StatusCode::UNPROCESSABLE_ENTITY
        ) {
            return Ok(Vec::new());
        }
        if !resp.status().is_success() {
            return Err(map_github_status(
                resp.status(),
                &format!("{owner}/{repo} tree"),
            ));
        }

        let tree = resp
            .json::<GitTreeResponse>()
            .await
            .map_err(|e| AppError::Upstream(format!("failed to decode git tree: {e}")))?;

        Ok(tree
            .tree
            .into_iter()
            .filter(|e| e.entry_type == "blob")
            .take(2_000)
            .map(|e| e.path)
            .collect())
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
            req = req.header(header::AUTHORIZATION, format!("Bearer {tok}"));
        }

        let resp = req
            .send()
            .await
            .map_err(|e| AppError::Upstream(format!("manifest fetch failed: {e}")))?;

        if !resp.status().is_success() {
            return Ok(None);
        }

        if let Some(len) = resp.content_length()
            && len as usize > MAX_MANIFEST_BYTES
        {
            return Ok(None);
        }

        let bytes = resp
            .bytes()
            .await
            .map_err(|e| AppError::Upstream(format!("failed to read manifest bytes: {e}")))?;

        if bytes.len() > MAX_MANIFEST_BYTES {
            return Ok(None);
        }

        Ok(String::from_utf8(bytes.to_vec()).ok())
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
            return Err(map_github_status(resp.status(), "authenticated user"));
        }

        let scopes_header = resp
            .headers()
            .get("x-oauth-scopes")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let has_private_scope = scopes_header
            .split(',')
            .map(|s| s.trim().to_ascii_lowercase())
            .any(|s| s == "repo");

        let user = resp
            .json::<AuthenticatedUserRaw>()
            .await
            .map_err(|e| AppError::Upstream(format!("failed to decode GitHub user: {e}")))?;

        Ok(OAuthUserInfo {
            login: user.login,
            avatar_url: user.avatar_url,
            has_private_scope,
        })
    }
}
