use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Mutex;

use rusqlite::{Connection, OptionalExtension, params};

use crate::error::AppError;
use crate::models::{ProfileScanResult, ScanOptions, StoredSession};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CacheScope {
    Public,
    PrivateOwner(String),
}

impl CacheScope {
    #[must_use]
    pub fn as_db_key(&self) -> String {
        match self {
            Self::Public => "public".to_string(),
            Self::PrivateOwner(owner) => format!("private:{}", owner.to_ascii_lowercase()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedRepoScan {
    pub languages: BTreeMap<String, u64>,
    pub technologies: Vec<String>,
}

pub struct CacheStore {
    conn: Mutex<Connection>,
    ttl_secs: u64,
}

impl CacheStore {
    pub fn open(database_path: &str, ttl_secs: u64) -> Result<Self, AppError> {
        let conn = if database_path == ":memory:" {
            Connection::open_in_memory()
        } else {
            if let Some(parent) = Path::new(database_path).parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(parent).map_err(|e| {
                    AppError::Internal(format!("failed to create database dir: {e}"))
                })?;
            }
            Connection::open(database_path)
        }
        .map_err(|e| AppError::Internal(format!("failed to open SQLite database: {e}")))?;

        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 5000;
             PRAGMA foreign_keys = ON;

             CREATE TABLE IF NOT EXISTS profile_cache (
               username_lower TEXT NOT NULL,
               scope TEXT NOT NULL,
               options_key TEXT NOT NULL,
               payload_json TEXT NOT NULL,
               scanned_at INTEGER NOT NULL,
               PRIMARY KEY (username_lower, scope, options_key)
             );

             CREATE TABLE IF NOT EXISTS repo_cache (
               owner_lower TEXT NOT NULL,
               repo_lower TEXT NOT NULL,
               visibility_scope TEXT NOT NULL,
               cache_ref TEXT NOT NULL,
               languages_json TEXT NOT NULL,
               technologies_json TEXT NOT NULL,
               scanned_at INTEGER NOT NULL,
               PRIMARY KEY (owner_lower, repo_lower, visibility_scope, cache_ref)
             );

             CREATE TABLE IF NOT EXISTS sessions (
               session_id TEXT PRIMARY KEY,
               login TEXT NOT NULL,
               avatar_url TEXT NOT NULL,
               has_private_scope INTEGER NOT NULL,
               access_token TEXT NOT NULL,
               expires_at INTEGER NOT NULL
             );

             CREATE TABLE IF NOT EXISTS profile_invalidations (
               username_lower TEXT PRIMARY KEY,
               invalidated_at_ms INTEGER NOT NULL
             );

             CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at);",
        )
        .map_err(|e| AppError::Internal(format!("failed to initialize SQLite schema: {e}")))?;

        Ok(Self {
            conn: Mutex::new(conn),
            ttl_secs,
        })
    }

    pub fn ping(&self) -> Result<(), AppError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let one: i64 = conn
            .query_row("SELECT 1", [], |row| row.get(0))
            .map_err(|e| AppError::Internal(format!("SQLite health check failed: {e}")))?;
        if one == 1 {
            Ok(())
        } else {
            Err(AppError::Internal(
                "SQLite health check returned unexpected value".to_string(),
            ))
        }
    }

    pub fn get_profile(
        &self,
        username: &str,
        scope: &CacheScope,
        options: ScanOptions,
        now_secs: i64,
    ) -> Result<Option<ProfileScanResult>, AppError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let user_key = username.to_ascii_lowercase();
        let scope_key = scope.as_db_key();
        let opt_key = options.options_key();

        let row: Option<(String, i64)> = conn
            .query_row(
                "SELECT payload_json, scanned_at FROM profile_cache
                 WHERE username_lower = ?1 AND scope = ?2 AND options_key = ?3",
                params![user_key, scope_key, opt_key],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| AppError::Internal(format!("profile cache query failed: {e}")))?;

        let Some((payload_json, scanned_at)) = row else {
            return Ok(None);
        };

        if now_secs.saturating_sub(scanned_at) > self.ttl_secs as i64 {
            let _ = conn.execute(
                "DELETE FROM profile_cache WHERE username_lower = ?1 AND scope = ?2 AND options_key = ?3",
                params![user_key, scope_key, opt_key],
            );
            return Ok(None);
        }

        let parsed: ProfileScanResult = serde_json::from_str(&payload_json)
            .map_err(|e| AppError::Internal(format!("corrupt cached profile json: {e}")))?;
        Ok(Some(parsed))
    }

    /// Reads the freshest valid public profile cache entry for a username (used by SVG badge).
    pub fn get_latest_public_profile(
        &self,
        username: &str,
        now_secs: i64,
    ) -> Result<Option<ProfileScanResult>, AppError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let user_key = username.to_ascii_lowercase();

        let row: Option<(String, i64, String)> = conn
            .query_row(
                "SELECT payload_json, scanned_at, options_key FROM profile_cache
                 WHERE username_lower = ?1 AND scope = 'public'
                 ORDER BY scanned_at DESC LIMIT 1",
                params![user_key],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(|e| AppError::Internal(format!("badge cache query failed: {e}")))?;

        let Some((payload_json, scanned_at, opt_key)) = row else {
            return Ok(None);
        };

        if now_secs.saturating_sub(scanned_at) > self.ttl_secs as i64 {
            let _ = conn.execute(
                "DELETE FROM profile_cache WHERE username_lower = ?1 AND scope = 'public' AND options_key = ?2",
                params![user_key, opt_key],
            );
            return Ok(None);
        }

        let parsed: ProfileScanResult = serde_json::from_str(&payload_json)
            .map_err(|e| AppError::Internal(format!("corrupt cached badge json: {e}")))?;
        Ok(Some(parsed))
    }

    pub fn set_profile(
        &self,
        username: &str,
        scope: &CacheScope,
        options: ScanOptions,
        result: &ProfileScanResult,
        now_secs: i64,
    ) -> Result<(), AppError> {
        self.set_profile_monotonic(
            username,
            scope,
            options,
            result,
            result.scanned_at,
            now_secs,
        )
    }

    /// Writes a profile snapshot while preventing older scans from republishing after withdrawal.
    pub fn set_profile_monotonic(
        &self,
        username: &str,
        scope: &CacheScope,
        options: ScanOptions,
        result: &ProfileScanResult,
        scan_started_ms: i64,
        now_secs: i64,
    ) -> Result<(), AppError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let user_key = username.to_ascii_lowercase();
        let scope_key = scope.as_db_key();
        let opt_key = options.options_key();

        if matches!(scope, CacheScope::Public) {
            let invalidated_at: Option<i64> = conn
                .query_row(
                    "SELECT invalidated_at_ms FROM profile_invalidations WHERE username_lower = ?1",
                    params![user_key],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| AppError::Internal(format!("invalidation lookup failed: {e}")))?;
            if invalidated_at.is_some_and(|inv_ms| inv_ms > scan_started_ms) {
                return Ok(());
            }
        }

        let payload_json = serde_json::to_string(result)
            .map_err(|e| AppError::Internal(format!("failed to serialize profile: {e}")))?;

        conn.execute(
            "INSERT INTO profile_cache (username_lower, scope, options_key, payload_json, scanned_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(username_lower, scope, options_key)
             DO UPDATE SET payload_json = excluded.payload_json, scanned_at = excluded.scanned_at
             WHERE excluded.scanned_at >= profile_cache.scanned_at",
            params![user_key, scope_key, opt_key, payload_json, now_secs],
        )
        .map_err(|e| AppError::Internal(format!("failed to save profile cache: {e}")))?;

        Ok(())
    }

    pub fn get_repo(
        &self,
        owner: &str,
        repo: &str,
        scope: &CacheScope,
        cache_ref: &str,
        now_secs: i64,
    ) -> Result<Option<CachedRepoScan>, AppError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let owner_key = owner.to_ascii_lowercase();
        let repo_key = repo.to_ascii_lowercase();
        let scope_key = scope.as_db_key();

        let row: Option<(String, String, i64)> = conn
            .query_row(
                "SELECT languages_json, technologies_json, scanned_at FROM repo_cache
                 WHERE owner_lower = ?1 AND repo_lower = ?2 AND visibility_scope = ?3 AND cache_ref = ?4",
                params![owner_key, repo_key, scope_key, cache_ref],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(|e| AppError::Internal(format!("repo cache query failed: {e}")))?;

        let Some((langs_json, techs_json, scanned_at)) = row else {
            return Ok(None);
        };

        if now_secs.saturating_sub(scanned_at) > self.ttl_secs as i64 {
            return Ok(None);
        }

        let languages: BTreeMap<String, u64> = serde_json::from_str(&langs_json)
            .map_err(|e| AppError::Internal(format!("corrupt cached repo languages: {e}")))?;
        let technologies: Vec<String> = serde_json::from_str(&techs_json)
            .map_err(|e| AppError::Internal(format!("corrupt cached repo techs: {e}")))?;

        Ok(Some(CachedRepoScan {
            languages,
            technologies,
        }))
    }

    pub fn set_repo(
        &self,
        owner: &str,
        repo: &str,
        scope: &CacheScope,
        cache_ref: &str,
        scan: &CachedRepoScan,
        now_secs: i64,
    ) -> Result<(), AppError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let owner_key = owner.to_ascii_lowercase();
        let repo_key = repo.to_ascii_lowercase();
        let scope_key = scope.as_db_key();
        let langs_json = serde_json::to_string(&scan.languages)
            .map_err(|e| AppError::Internal(format!("failed to serialize repo languages: {e}")))?;
        let techs_json = serde_json::to_string(&scan.technologies)
            .map_err(|e| AppError::Internal(format!("failed to serialize repo techs: {e}")))?;

        conn.execute(
            "INSERT INTO repo_cache (owner_lower, repo_lower, visibility_scope, cache_ref, languages_json, technologies_json, scanned_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(owner_lower, repo_lower, visibility_scope, cache_ref)
             DO UPDATE SET languages_json = excluded.languages_json,
                           technologies_json = excluded.technologies_json,
                           scanned_at = excluded.scanned_at",
            params![owner_key, repo_key, scope_key, cache_ref, langs_json, techs_json, now_secs],
        )
        .map_err(|e| AppError::Internal(format!("failed to save repo cache: {e}")))?;

        Ok(())
    }

    /// Invalidates all public profile cache snapshots for a username and records a monotonic watermark
    /// so in-flight older scans started before withdrawal cannot republish stale public data.
    pub fn invalidate_public_profiles(
        &self,
        username: &str,
        invalidated_at_ms: i64,
    ) -> Result<(), AppError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let user_key = username.to_ascii_lowercase();
        conn.execute(
            "DELETE FROM profile_cache WHERE username_lower = ?1 AND scope = 'public'",
            params![user_key],
        )
        .map_err(|e| AppError::Internal(format!("failed to invalidate public cache: {e}")))?;
        conn.execute(
            "INSERT INTO profile_invalidations (username_lower, invalidated_at_ms)
             VALUES (?1, ?2)
             ON CONFLICT(username_lower)
             DO UPDATE SET invalidated_at_ms = MAX(profile_invalidations.invalidated_at_ms, excluded.invalidated_at_ms)",
            params![user_key, invalidated_at_ms],
        )
        .map_err(|e| AppError::Internal(format!("failed to record invalidation watermark: {e}")))?;
        Ok(())
    }

    /// Removes all expired sessions independently of session lookup so tokens do not linger.
    pub fn purge_expired_sessions(&self, now_secs: i64) -> Result<usize, AppError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let removed = conn
            .execute(
                "DELETE FROM sessions WHERE expires_at <= ?1",
                params![now_secs],
            )
            .map_err(|e| AppError::Internal(format!("failed to purge expired sessions: {e}")))?;
        Ok(removed)
    }

    pub fn save_session(&self, session: &StoredSession, now_secs: i64) -> Result<(), AppError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.execute(
            "DELETE FROM sessions WHERE expires_at <= ?1",
            params![now_secs],
        )
        .map_err(|e| AppError::Internal(format!("failed to purge expired sessions: {e}")))?;
        conn.execute(
            "INSERT INTO sessions (session_id, login, avatar_url, has_private_scope, access_token, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(session_id) DO UPDATE SET
               login = excluded.login,
               avatar_url = excluded.avatar_url,
               has_private_scope = excluded.has_private_scope,
               access_token = excluded.access_token,
               expires_at = excluded.expires_at",
            params![
                session.session_id,
                session.login,
                session.avatar_url,
                i64::from(session.has_private_scope),
                session.access_token,
                session.expires_at
            ],
        )
        .map_err(|e| AppError::Internal(format!("failed to store session: {e}")))?;
        Ok(())
    }

    pub fn get_session(
        &self,
        session_id: &str,
        now_secs: i64,
    ) -> Result<Option<StoredSession>, AppError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let row: Option<(String, String, String, i64, String, i64)> = conn
            .query_row(
                "SELECT session_id, login, avatar_url, has_private_scope, access_token, expires_at
                 FROM sessions WHERE session_id = ?1",
                params![session_id],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                },
            )
            .optional()
            .map_err(|e| AppError::Internal(format!("session query failed: {e}")))?;

        let Some((session_id, login, avatar_url, has_private_scope, access_token, expires_at)) =
            row
        else {
            return Ok(None);
        };

        if expires_at <= now_secs {
            let _ = conn.execute(
                "DELETE FROM sessions WHERE session_id = ?1",
                params![session_id],
            );
            return Ok(None);
        }

        Ok(Some(StoredSession {
            session_id,
            login,
            avatar_url,
            has_private_scope: has_private_scope != 0,
            access_token,
            expires_at,
        }))
    }

    pub fn delete_session(&self, session_id: &str) -> Result<(), AppError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.execute(
            "DELETE FROM sessions WHERE session_id = ?1",
            params![session_id],
        )
        .map_err(|e| AppError::Internal(format!("failed to delete session: {e}")))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::GitHubProfile;

    fn sample_result(login: &str, scope: &str) -> ProfileScanResult {
        ProfileScanResult {
            profile: GitHubProfile {
                login: login.to_string(),
                name: Some("Sample".to_string()),
                avatar_url: "https://example.com/a.png".to_string(),
                bio: None,
                public_repos: 1,
                html_url: format!("https://github.com/{login}"),
            },
            languages: BTreeMap::from([("Rust".to_string(), 1000)]),
            technologies: BTreeMap::from([("axum".to_string(), 1)]),
            repos: vec![],
            scanned_at: 1000,
            scope: scope.to_string(),
            demo: false,
        }
    }

    #[test]
    fn isolates_private_and_public_scopes_and_enforces_ttl() {
        let store = CacheStore::open(":memory:", 3600).unwrap();
        let opts = ScanOptions {
            include_private: true,
            include_forks: false,
            include_archived: false,
            limit: 30,
        };
        let priv_scope = CacheScope::PrivateOwner("alice".to_string());
        store
            .set_profile(
                "Alice",
                &priv_scope,
                opts,
                &sample_result("alice", "private"),
                1000,
            )
            .unwrap();

        // Public lookup MUST NEVER see private entry
        assert!(
            store
                .get_profile("alice", &CacheScope::Public, opts, 1100)
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .get_latest_public_profile("alice", 1100)
                .unwrap()
                .is_none()
        );
        // Different owner private lookup MUST NOT see alice's private entry
        assert!(
            store
                .get_profile(
                    "alice",
                    &CacheScope::PrivateOwner("bob".to_string()),
                    opts,
                    1100
                )
                .unwrap()
                .is_none()
        );
        // Owner lookup hits before TTL
        assert!(
            store
                .get_profile("alice", &priv_scope, opts, 4500)
                .unwrap()
                .is_some()
        );
        // Expires cleanly after TTL
        assert!(
            store
                .get_profile("alice", &priv_scope, opts, 4601)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn save_session_purges_expired_sessions_independently_of_lookup() {
        let store = CacheStore::open(":memory:", 3600).unwrap();
        let old = StoredSession {
            session_id: "expired_sess".to_string(),
            login: "olduser".to_string(),
            avatar_url: String::new(),
            has_private_scope: true,
            access_token: "gho_expired".to_string(),
            expires_at: 1000,
        };
        store.save_session(&old, 500).unwrap();

        let fresh = StoredSession {
            session_id: "fresh_sess".to_string(),
            login: "newuser".to_string(),
            avatar_url: String::new(),
            has_private_scope: false,
            access_token: "gho_fresh".to_string(),
            expires_at: 5000,
        };
        store.save_session(&fresh, 2000).unwrap();

        // Expired row must already be deleted from SQLite even without looking it up
        assert!(store.get_session("expired_sess", 500).unwrap().is_none());
        assert!(store.get_session("fresh_sess", 2000).unwrap().is_some());
    }

    #[test]
    fn older_scan_cannot_republish_after_public_invalidation_watermark() {
        let store = CacheStore::open(":memory:", 3600).unwrap();
        let opts = ScanOptions {
            include_private: false,
            include_forks: false,
            include_archived: false,
            limit: 30,
        };
        store.invalidate_public_profiles("alice", 5_000).unwrap();
        // An older scan started at 4_000ms must NOT republish withdrawn data
        store
            .set_profile_monotonic(
                "alice",
                &CacheScope::Public,
                opts,
                &sample_result("alice", "public"),
                4_000,
                1000,
            )
            .unwrap();
        assert!(
            store
                .get_profile("alice", &CacheScope::Public, opts, 1005)
                .unwrap()
                .is_none()
        );
        // A newer scan started at 5_000ms CAN publish
        store
            .set_profile_monotonic(
                "alice",
                &CacheScope::Public,
                opts,
                &sample_result("alice", "public"),
                5_000,
                1010,
            )
            .unwrap();
        assert!(
            store
                .get_profile("alice", &CacheScope::Public, opts, 1015)
                .unwrap()
                .is_some()
        );
    }
}
