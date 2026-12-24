use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::{Arc, Mutex};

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidationCounts {
    pub deleted_profiles: usize,
    pub deleted_repos: usize,
}

#[derive(Default)]
struct FenceState {
    next_gen: u64,
    entries: HashMap<(String, String), ScopeFence>,
}

#[derive(Default)]
struct ScopeFence {
    active_scans: usize,
    /// Minimum generation allowed to publish ANY profile variant or repo entry in this scope.
    scope_min_gen: u64,
    /// Minimum generation allowed to publish a specific `options_key` variant.
    variant_min_gen: HashMap<String, u64>,
}

/// RAII generation lease held by an in-flight scan. Automatically retires the per-scope
/// fence entry as soon as the last active scan for `(username_lower, scope_key)` completes.
pub struct ScanLease {
    fence: Arc<Mutex<FenceState>>,
    username_lower: String,
    scope_key: String,
    options_key: String,
    generation: u64,
}

impl ScanLease {
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation
    }
}

impl Drop for ScanLease {
    fn drop(&mut self) {
        let mut fence = self
            .fence
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = (self.username_lower.clone(), self.scope_key.clone());
        if let Some(entry) = fence.entries.get_mut(&key) {
            entry.active_scans = entry.active_scans.saturating_sub(1);
            if entry.active_scans == 0 {
                fence.entries.remove(&key);
            }
        }
    }
}

pub struct CacheStore {
    conn: Mutex<Connection>,
    fence: Arc<Mutex<FenceState>>,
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
               generation INTEGER NOT NULL DEFAULT 0,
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

             DROP TABLE IF EXISTS profile_invalidations;

             CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at);",
        )
        .map_err(|e| AppError::Internal(format!("failed to initialize SQLite schema: {e}")))?;

        // Upgrade pre-existing local SQLite databases that lack the monotonic generation column.
        let mut has_generation_col = false;
        {
            let mut stmt = conn
                .prepare("PRAGMA table_info(profile_cache)")
                .map_err(|e| {
                    AppError::Internal(format!("failed to inspect profile_cache schema: {e}"))
                })?;
            let cols = stmt
                .query_map([], |row| row.get::<_, String>(1))
                .map_err(|e| {
                    AppError::Internal(format!("failed to read profile_cache schema: {e}"))
                })?;
            for col in cols {
                if col
                    .map_err(|e| AppError::Internal(format!("schema column error: {e}")))?
                    .eq_ignore_ascii_case("generation")
                {
                    has_generation_col = true;
                    break;
                }
            }
        }
        if !has_generation_col {
            conn.execute(
                "ALTER TABLE profile_cache ADD COLUMN generation INTEGER NOT NULL DEFAULT 0",
                [],
            )
            .map_err(|e| AppError::Internal(format!("failed to migrate profile_cache: {e}")))?;
        }

        let max_gen: i64 = conn
            .query_row(
                "SELECT COALESCE(MAX(generation), 0) FROM profile_cache",
                [],
                |row| row.get(0),
            )
            .map_err(|e| {
                AppError::Internal(format!("failed to initialize cache generation: {e}"))
            })?;

        Ok(Self {
            conn: Mutex::new(conn),
            fence: Arc::new(Mutex::new(FenceState {
                next_gen: u64::try_from(max_gen).unwrap_or(0),
                entries: HashMap::new(),
            })),
            ttl_secs,
        })
    }

    /// Returns the number of active in-memory fence entries (bounded strictly by in-flight scans).
    #[must_use]
    pub fn active_fence_entries(&self) -> usize {
        self.fence
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entries
            .len()
    }

    /// Allocates a strictly ordered cache-owned generation lease for an in-flight scan.
    /// When `is_refresh` is true, earlier in-flight scans for the same `(username, scope, options)`
    /// are fenced from publishing over this refresh while unrelated variants remain untouched.
    #[must_use]
    pub fn begin_scan(
        &self,
        username: &str,
        scope: &CacheScope,
        options: ScanOptions,
        is_refresh: bool,
    ) -> ScanLease {
        let username_lower = username.to_ascii_lowercase();
        let scope_key = scope.as_db_key();
        let options_key = options.options_key();

        let mut fence = self
            .fence
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        fence.next_gen = fence.next_gen.saturating_add(1);
        let generation = fence.next_gen;

        let entry = fence
            .entries
            .entry((username_lower.clone(), scope_key.clone()))
            .or_default();
        entry.active_scans = entry.active_scans.saturating_add(1);
        if is_refresh {
            entry
                .variant_min_gen
                .entry(options_key.clone())
                .and_modify(|min_g| *min_g = (*min_g).max(generation))
                .or_insert(generation);
        }

        ScanLease {
            fence: Arc::clone(&self.fence),
            username_lower,
            scope_key,
            options_key,
            generation,
        }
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
                 ORDER BY generation DESC, scanned_at DESC LIMIT 1",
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
        let lease = self.begin_scan(username, scope, options, false);
        let _ = self.set_profile_with_lease(&lease, result, now_secs)?;
        Ok(())
    }

    /// Writes a profile snapshot using the cache-owned monotonic generation lease.
    /// Returns `Ok(true)` if published or `Ok(false)` if fenced by a newer refresh or
    /// owner-authorized withdrawal, without relying on wall-clock ordering.
    pub fn set_profile_with_lease(
        &self,
        lease: &ScanLease,
        result: &ProfileScanResult,
        now_secs: i64,
    ) -> Result<bool, AppError> {
        let payload_json = serde_json::to_string(result)
            .map_err(|e| AppError::Internal(format!("failed to serialize profile: {e}")))?;

        // Strict lock ordering across CacheStore: always acquire `conn` before `fence`.
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut fence = self
            .fence
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let key = (lease.username_lower.clone(), lease.scope_key.clone());
        if let Some(entry) = fence.entries.get(&key) {
            if lease.generation < entry.scope_min_gen {
                return Ok(false);
            }
            if entry
                .variant_min_gen
                .get(&lease.options_key)
                .is_some_and(|&min_g| lease.generation < min_g)
            {
                return Ok(false);
            }
        }

        let gen_i64 = i64::try_from(lease.generation).unwrap_or(i64::MAX);
        conn.execute(
            "INSERT INTO profile_cache (username_lower, scope, options_key, payload_json, scanned_at, generation)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(username_lower, scope, options_key)
             DO UPDATE SET payload_json = excluded.payload_json,
                           scanned_at = excluded.scanned_at,
                           generation = excluded.generation",
            params![
                lease.username_lower,
                lease.scope_key,
                lease.options_key,
                payload_json,
                now_secs,
                gen_i64
            ],
        )
        .map_err(|e| AppError::Internal(format!("failed to save profile cache: {e}")))?;

        if let Some(entry) = fence.entries.get_mut(&key) {
            entry
                .variant_min_gen
                .entry(lease.options_key.clone())
                .and_modify(|min_g| *min_g = (*min_g).max(lease.generation))
                .or_insert(lease.generation);
        }

        Ok(true)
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

    pub fn set_repo_with_lease(
        &self,
        lease: &ScanLease,
        repo: &str,
        cache_ref: &str,
        scan: &CachedRepoScan,
        now_secs: i64,
    ) -> Result<bool, AppError> {
        let repo_key = repo.to_ascii_lowercase();
        let langs_json = serde_json::to_string(&scan.languages)
            .map_err(|e| AppError::Internal(format!("failed to serialize repo languages: {e}")))?;
        let techs_json = serde_json::to_string(&scan.technologies)
            .map_err(|e| AppError::Internal(format!("failed to serialize repo techs: {e}")))?;

        // Strict lock ordering across CacheStore: always acquire `conn` before `fence`.
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let fence = self
            .fence
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = (lease.username_lower.clone(), lease.scope_key.clone());
        if fence
            .entries
            .get(&key)
            .is_some_and(|entry| lease.generation < entry.scope_min_gen)
        {
            return Ok(false);
        }

        conn.execute(
            "INSERT INTO repo_cache (owner_lower, repo_lower, visibility_scope, cache_ref, languages_json, technologies_json, scanned_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(owner_lower, repo_lower, visibility_scope, cache_ref)
             DO UPDATE SET languages_json = excluded.languages_json,
                           technologies_json = excluded.technologies_json,
                           scanned_at = excluded.scanned_at",
            params![
                lease.username_lower,
                repo_key,
                lease.scope_key,
                cache_ref,
                langs_json,
                techs_json,
                now_secs
            ],
        )
        .map_err(|e| AppError::Internal(format!("failed to save repo cache: {e}")))?;

        Ok(true)
    }

    /// Owner-authorized withdrawal: atomically removes all public profile and repo cache snapshots
    /// for `username` and fences any currently active public scans from republishing stale data.
    /// Allocates zero persistent disk rows and zero fence entries when no scans are in flight.
    pub fn invalidate_public_profiles(
        &self,
        username: &str,
    ) -> Result<InvalidationCounts, AppError> {
        let user_key = username.to_ascii_lowercase();

        // Strict lock ordering across CacheStore: always acquire `conn` before `fence`.
        let mut conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tx = conn
            .transaction()
            .map_err(|e| AppError::Internal(format!("failed to begin invalidation tx: {e}")))?;
        let deleted_profiles = tx
            .execute(
                "DELETE FROM profile_cache WHERE username_lower = ?1 AND scope = 'public'",
                params![user_key],
            )
            .map_err(|e| AppError::Internal(format!("failed to invalidate public cache: {e}")))?;
        let deleted_repos = tx
            .execute(
                "DELETE FROM repo_cache WHERE owner_lower = ?1 AND visibility_scope = 'public'",
                params![user_key],
            )
            .map_err(|e| {
                AppError::Internal(format!("failed to invalidate public repo cache: {e}"))
            })?;
        tx.commit()
            .map_err(|e| AppError::Internal(format!("failed to commit invalidation tx: {e}")))?;

        let mut fence = self
            .fence
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = (user_key, "public".to_string());
        if fence.entries.contains_key(&key) {
            fence.next_gen = fence.next_gen.saturating_add(1);
            let next_gen = fence.next_gen;
            if let Some(entry) = fence.entries.get_mut(&key) {
                entry.scope_min_gen = entry.scope_min_gen.max(next_gen);
            }
        }

        Ok(InvalidationCounts {
            deleted_profiles,
            deleted_repos,
        })
    }

    /// Removes expired profile and repo cache snapshots so stale entries do not accumulate on disk.
    pub fn purge_expired_cache(&self, now_secs: i64) -> Result<(usize, usize), AppError> {
        let cutoff = now_secs.saturating_sub(self.ttl_secs as i64);
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let profiles = conn
            .execute(
                "DELETE FROM profile_cache WHERE scanned_at < ?1",
                params![cutoff],
            )
            .map_err(|e| AppError::Internal(format!("failed to purge expired profiles: {e}")))?;
        let repos = conn
            .execute(
                "DELETE FROM repo_cache WHERE scanned_at < ?1",
                params![cutoff],
            )
            .map_err(|e| AppError::Internal(format!("failed to purge expired repos: {e}")))?;
        Ok((profiles, repos))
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
    fn ordered_generation_fences_same_ms_scans_and_handles_clock_rollback() {
        let store = CacheStore::open(":memory:", 3600).unwrap();
        let opts = ScanOptions {
            include_private: false,
            include_forks: false,
            include_archived: false,
            limit: 30,
        };

        // Scan A (non-refresh) and Scan B (refresh) start in the exact same millisecond.
        let lease_a = store.begin_scan("alice", &CacheScope::Public, opts, false);
        let lease_b = store.begin_scan("alice", &CacheScope::Public, opts, true);
        assert!(lease_b.generation() > lease_a.generation());

        let mut stale = sample_result("alice", "public");
        stale.technologies = BTreeMap::from([("stale-tech".to_string(), 1)]);
        let mut fresh = sample_result("alice", "public");
        fresh.technologies = BTreeMap::from([("fresh-tech".to_string(), 1)]);

        // Older scan A MUST be fenced from publishing once refresh B started.
        assert!(
            !store
                .set_profile_with_lease(&lease_a, &stale, 5_000)
                .unwrap()
        );
        // Refresh B retains permission to publish even if the wall clock rolls backward.
        assert!(
            store
                .set_profile_with_lease(&lease_b, &fresh, 4_000)
                .unwrap()
        );

        let stored = store
            .get_profile("alice", &CacheScope::Public, opts, 4_010)
            .unwrap()
            .unwrap();
        assert!(stored.technologies.contains_key("fresh-tech"));

        // Dropping both leases immediately retires the in-memory fence entry.
        drop(lease_a);
        drop(lease_b);
        assert_eq!(store.active_fence_entries(), 0);
    }

    #[test]
    fn owner_invalidation_fences_inflight_writes_and_retires_state_cleanly() {
        let store = CacheStore::open(":memory:", 3600).unwrap();
        let opts = ScanOptions {
            include_private: false,
            include_forks: false,
            include_archived: false,
            limit: 30,
        };

        // Invalidation with no active scans allocates zero fence entries.
        let counts = store.invalidate_public_profiles("nobody").unwrap();
        assert_eq!(counts.deleted_profiles, 0);
        assert_eq!(store.active_fence_entries(), 0);

        // Start an in-flight public scan, then trigger owner withdrawal mid-flight.
        let older_lease = store.begin_scan("alice", &CacheScope::Public, opts, false);
        assert_eq!(store.active_fence_entries(), 1);

        store.invalidate_public_profiles("alice").unwrap();

        // Older in-flight scan cannot republish to either profile_cache or repo_cache.
        assert!(
            !store
                .set_repo_with_lease(
                    &older_lease,
                    "repo-1",
                    "sha-1",
                    &CachedRepoScan {
                        languages: BTreeMap::from([("Rust".to_string(), 100)]),
                        technologies: vec!["axum".to_string()],
                    },
                    1000
                )
                .unwrap()
        );
        assert!(
            !store
                .set_profile_with_lease(&older_lease, &sample_result("alice", "public"), 1000)
                .unwrap()
        );
        assert!(
            store
                .get_profile("alice", &CacheScope::Public, opts, 1005)
                .unwrap()
                .is_none()
        );

        // A newer scan started AFTER withdrawal publishes cleanly.
        let newer_lease = store.begin_scan("alice", &CacheScope::Public, opts, false);
        assert!(
            store
                .set_profile_with_lease(&newer_lease, &sample_result("alice", "public"), 900)
                .unwrap()
        );
        assert!(
            store
                .get_profile("alice", &CacheScope::Public, opts, 1010)
                .unwrap()
                .is_some()
        );

        drop(older_lease);
        drop(newer_lease);
        assert_eq!(store.active_fence_entries(), 0);
    }

    #[test]
    fn purge_expired_cache_removes_old_profiles_and_repos() {
        let store = CacheStore::open(":memory:", 60).unwrap();
        let opts = ScanOptions {
            include_private: false,
            include_forks: false,
            include_archived: false,
            limit: 30,
        };
        let lease = store.begin_scan("alice", &CacheScope::Public, opts, false);
        store
            .set_profile_with_lease(&lease, &sample_result("alice", "public"), 100)
            .unwrap();
        store
            .set_repo_with_lease(
                &lease,
                "r1",
                "ref1",
                &CachedRepoScan {
                    languages: BTreeMap::new(),
                    technologies: vec![],
                },
                100,
            )
            .unwrap();
        drop(lease);

        let (p, r) = store.purge_expired_cache(200).unwrap();
        assert_eq!((p, r), (1, 1));
    }
}
