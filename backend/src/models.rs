use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GitHubProfile {
    pub login: String,
    pub name: Option<String>,
    pub avatar_url: String,
    pub bio: Option<String>,
    pub public_repos: u64,
    pub html_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GitHubRepoSummary {
    pub name: String,
    pub full_name: String,
    pub default_branch: String,
    pub fork: bool,
    pub private: bool,
    pub archived: bool,
    pub updated_at: String,
    pub pushed_at: Option<String>,
    pub stargazers_count: u64,
    pub html_url: String,
    pub language: Option<String>,
    #[serde(default)]
    pub topics: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScannedRepo {
    pub name: String,
    pub html_url: String,
    pub language: Option<String>,
    pub private: bool,
    pub stargazers_count: u64,
    pub updated_at: String,
    pub languages: BTreeMap<String, u64>,
    pub technologies: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProfileScanResult {
    pub profile: GitHubProfile,
    pub languages: BTreeMap<String, u64>,
    pub technologies: BTreeMap<String, u64>,
    pub repos: Vec<ScannedRepo>,
    #[serde(rename = "scannedAt")]
    pub scanned_at: i64,
    pub scope: String,
    pub demo: bool,
    #[serde(default)]
    pub degraded: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notice: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct GitHubRateLimit {
    pub limit: u32,
    pub remaining: u32,
    pub reset: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanOptions {
    pub include_private: bool,
    pub include_forks: bool,
    pub include_archived: bool,
    pub limit: usize,
}

impl ScanOptions {
    /// Stable default public scan variant represented by `/api/badge/{username}.svg`.
    #[must_use]
    pub const fn canonical_badge() -> Self {
        Self {
            include_private: false,
            include_forks: false,
            include_archived: false,
            limit: crate::validation::DEFAULT_REPO_LIMIT,
        }
    }

    #[must_use]
    pub fn options_key(self) -> String {
        format!(
            "forks={}&archived={}&limit={}",
            u8::from(self.include_forks),
            u8::from(self.include_archived),
            self.limit
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredSession {
    pub session_id: String,
    pub login: String,
    pub avatar_url: String,
    pub has_private_scope: bool,
    pub access_token: String,
    pub expires_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PublicSessionUser {
    pub login: String,
    pub avatar_url: String,
    pub has_private_scope: bool,
    pub can_invalidate_public_cache: bool,
}

impl PublicSessionUser {
    #[must_use]
    pub fn from_session(s: &StoredSession, is_pat_session: bool) -> Self {
        Self {
            login: s.login.clone(),
            avatar_url: s.avatar_url.clone(),
            has_private_scope: s.has_private_scope && !is_pat_session,
            can_invalidate_public_cache: !is_pat_session,
        }
    }
}

impl From<&StoredSession> for PublicSessionUser {
    fn from(s: &StoredSession) -> Self {
        Self::from_session(s, false)
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "event", content = "data")]
pub enum ScanSseEvent {
    #[serde(rename = "status")]
    Status { message: String },
    #[serde(rename = "start")]
    Start {
        profile: GitHubProfile,
        #[serde(rename = "totalRepos")]
        total_repos: usize,
    },
    #[serde(rename = "progress")]
    Progress {
        current: usize,
        total: usize,
        #[serde(rename = "repoName")]
        repo_name: String,
        languages: BTreeMap<String, u64>,
        technologies: Vec<String>,
    },
    #[serde(rename = "done")]
    Done(Box<ProfileScanResult>),
    #[serde(rename = "error")]
    Error {
        message: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        code: Option<String>,
    },
}

impl ScanSseEvent {
    #[must_use]
    pub fn event_name(&self) -> &'static str {
        match self {
            Self::Status { .. } => "status",
            Self::Start { .. } => "start",
            Self::Progress { .. } => "progress",
            Self::Done(_) => "done",
            Self::Error { .. } => "error",
        }
    }

    pub fn payload_json(&self) -> Result<String, serde_json::Error> {
        match self {
            Self::Status { message } => serde_json::to_string(&serde_json::json!({
                "message": message,
            })),
            Self::Start {
                profile,
                total_repos,
            } => serde_json::to_string(&serde_json::json!({
                "profile": profile,
                "totalRepos": total_repos,
            })),
            Self::Progress {
                current,
                total,
                repo_name,
                languages,
                technologies,
            } => serde_json::to_string(&serde_json::json!({
                "current": current,
                "total": total,
                "repoName": repo_name,
                "languages": languages,
                "technologies": technologies,
            })),
            Self::Done(result) => serde_json::to_string(result),
            Self::Error { message, code } => {
                if let Some(code) = code {
                    serde_json::to_string(&serde_json::json!({
                        "message": message,
                        "code": code,
                    }))
                } else {
                    serde_json::to_string(&serde_json::json!({
                        "message": message,
                    }))
                }
            }
        }
    }
}
