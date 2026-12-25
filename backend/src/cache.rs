use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::{Arc, Mutex};

use chrono::Utc;
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use tracing::warn;

use crate::error::AppError;
use crate::models::{ProfileScanResult, ScanOptions, StoredSession};

/// Short freshness TTL for rate-limit-degraded metadata snapshots held in bounded memory
/// so repeated anonymous hits stay fast without persisting reduced coverage to SQLite.
pub const DEGRADED_CACHE_TTL_SECS: i64 = 600;
const MAX_PUBLIC_DEGRADED_ROWS: usize = 200;
const MAX_PUBLIC_DEGRADED_BYTES: u64 = 4 * 1024 * 1024;
const MAX_PRIVATE_DEGRADED_ROWS: usize = 50;
const MAX_PRIVATE_DEGRADED_BYTES: u64 = 2 * 1024 * 1024;

#[derive(Clone)]
struct DegradedEntry {
    result: ProfileScanResult,
    bytes: u64,
    scanned_at: i64,
    generation: u64,
}

#[derive(Default)]
struct DegradedPool {
    entries: HashMap<(String, String, String), DegradedEntry>,
    total_bytes: u64,
}

impl DegradedPool {
    fn prune_expired(&mut self, cutoff: i64) {
        self.entries.retain(|_, v| v.scanned_at >= cutoff);
        self.total_bytes = self.entries.values().map(|v| v.bytes).sum();
    }

    fn insert(
        &mut self,
        key: (String, String, String),
        entry: DegradedEntry,
        max_rows: usize,
        max_bytes: u64,
        cutoff: i64,
    ) -> bool {
        self.prune_expired(cutoff);
        if max_rows == 0 || entry.bytes > max_bytes {
            return false;
        }
        // Preserve monotonic generation order between overlapping degraded scans without
        // advancing the full-scan `variant_min_gen` fence.
        if let Some(prev) = self.entries.get(&key)
            && entry.generation < prev.generation
        {
            return false;
        }
        if let Some(prev) = self.entries.remove(&key) {
            self.total_bytes = self.total_bytes.saturating_sub(prev.bytes);
        }
        while self.entries.len() >= max_rows
            || self.total_bytes.saturating_add(entry.bytes) > max_bytes
        {
            let Some(oldest_key) = self
                .entries
                .iter()
                .min_by_key(|(_, v)| v.scanned_at)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            if let Some(removed) = self.entries.remove(&oldest_key) {
                self.total_bytes = self.total_bytes.saturating_sub(removed.bytes);
            }
        }
        self.total_bytes = self.total_bytes.saturating_add(entry.bytes);
        self.entries.insert(key, entry);
        true
    }

    fn remove(&mut self, key: &(String, String, String)) -> bool {
        if let Some(removed) = self.entries.remove(key) {
            self.total_bytes = self.total_bytes.saturating_sub(removed.bytes);
            true
        } else {
            false
        }
    }

    fn remove_user_public(&mut self, user_key: &str) -> usize {
        let before = self.entries.len();
        self.entries
            .retain(|(u, s, _), _| !(u == user_key && s == "public"));
        self.total_bytes = self.entries.values().map(|v| v.bytes).sum();
        before.saturating_sub(self.entries.len())
    }
}

/// Process-local degraded snapshot store with isolated public and private capacity pools.
/// Never persisted to SQLite so rollbacks and SQLite 48 MiB budgets remain untouched.
#[derive(Default)]
struct DegradedStore {
    public: DegradedPool,
    private: DegradedPool,
}

impl DegradedStore {
    fn pool_mut(&mut self, is_public: bool) -> &mut DegradedPool {
        if is_public {
            &mut self.public
        } else {
            &mut self.private
        }
    }
}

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheLimits {
    pub max_public_profile_rows: usize,
    pub max_public_profile_bytes: u64,
    pub max_private_profile_rows: usize,
    pub max_private_profile_bytes: u64,
    pub max_public_repo_rows: usize,
    pub max_public_repo_bytes: u64,
    pub max_private_repo_rows: usize,
    pub max_private_repo_bytes: u64,
    pub max_pat_sessions: usize,
}

impl Default for CacheLimits {
    fn default() -> Self {
        Self {
            // Hard 48 MiB total scan cache ceiling split into isolated public (36 MiB) and
            // private (12 MiB) pools so anonymous public traffic can neither evict private owner
            // snapshots nor exhaust persistent disk reserved for OAuth sessions.
            max_public_profile_rows: 800,
            max_public_profile_bytes: 24 * 1024 * 1024,
            max_private_profile_rows: 200,
            max_private_profile_bytes: 8 * 1024 * 1024,
            max_public_repo_rows: 8_000,
            max_public_repo_bytes: 12 * 1024 * 1024,
            max_private_repo_rows: 2_000,
            max_private_repo_bytes: 4 * 1024 * 1024,
            // Hard cap on public PAT-backed sessions isolated from OAuth sessions so repeated
            // PAT submissions can never exhaust persistent SQLite storage needed for OAuth.
            max_pat_sessions: 256,
        }
    }
}

impl CacheLimits {
    fn profile_pool(&self, is_public: bool) -> (usize, u64) {
        if is_public {
            (self.max_public_profile_rows, self.max_public_profile_bytes)
        } else {
            (
                self.max_private_profile_rows,
                self.max_private_profile_bytes,
            )
        }
    }

    fn repo_pool(&self, is_public: bool) -> (usize, u64) {
        if is_public {
            (self.max_public_repo_rows, self.max_public_repo_bytes)
        } else {
            (self.max_private_repo_rows, self.max_private_repo_bytes)
        }
    }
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
    /// Minimum generation allowed to publish a full snapshot for a specific `options_key` variant.
    variant_min_gen: HashMap<String, u64>,
    /// Separate minimum generation for degraded snapshots so eviction from a small degraded pool
    /// never allows an older overlapping degraded scan to overwrite a newer one, while still
    /// allowing an older full scan to upgrade a degraded snapshot.
    degraded_variant_min_gen: HashMap<String, u64>,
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

#[derive(Default)]
struct PatFenceState {
    next_seq: u64,
    active_attempts: usize,
    /// Per-login high-water mark of the latest accepted PAT save, logout, or expiry while
    /// any PAT validation attempt is in flight. Automatically cleared when `active_attempts == 0`.
    min_seq_by_login: HashMap<String, u64>,
}

impl PatFenceState {
    fn advance_for_logins<'a, I>(&mut self, logins: I)
    where
        I: IntoIterator<Item = &'a str>,
    {
        if self.active_attempts == 0 {
            return;
        }
        let mut iter = logins.into_iter().peekable();
        if iter.peek().is_none() {
            return;
        }
        self.next_seq = self.next_seq.saturating_add(1);
        let seq = self.next_seq;
        for login in iter {
            let entry = self
                .min_seq_by_login
                .entry(login.to_ascii_lowercase())
                .or_insert(0);
            if seq > *entry {
                *entry = seq;
            }
        }
    }
}

/// RAII ordering lease acquired before outbound GitHub PAT validation.
/// Ensures stale or cancelled earlier attempts cannot create a session after a newer login,
/// logout, or expiry even when the newer session row has already been deleted.
pub struct PatAttemptLease {
    fence: Arc<Mutex<PatFenceState>>,
    seq: u64,
}

impl Drop for PatAttemptLease {
    fn drop(&mut self) {
        let mut fence = self
            .fence
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        fence.active_attempts = fence.active_attempts.saturating_sub(1);
        if fence.active_attempts == 0 {
            fence.min_seq_by_login.clear();
        }
    }
}

pub struct CacheStore {
    conn: Mutex<Connection>,
    fence: Arc<Mutex<FenceState>>,
    pat_fence: Arc<Mutex<PatFenceState>>,
    degraded: Mutex<DegradedStore>,
    ttl_secs: u64,
    limits: CacheLimits,
}

impl CacheStore {
    pub fn open(database_path: &str, ttl_secs: u64) -> Result<Self, AppError> {
        Self::open_with_limits(database_path, ttl_secs, CacheLimits::default())
    }

    pub fn open_with_limits(
        database_path: &str,
        ttl_secs: u64,
        limits: CacheLimits,
    ) -> Result<Self, AppError> {
        let mut conn = if database_path == ":memory:" {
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

        // Configure busy timeout and set INCREMENTAL before creating tables (takes effect
        // immediately on brand-new databases without requiring a VACUUM rebuild).
        conn.execute_batch(
            "PRAGMA busy_timeout = 5000;
             PRAGMA auto_vacuum = INCREMENTAL;
             PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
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

             -- Dedicated PAT session store isolated from OAuth `sessions` so rollbacks to
             -- older binaries never read or transmit saved visitor PATs under legacy clients.
             CREATE TABLE IF NOT EXISTS pat_sessions (
               session_id TEXT PRIMARY KEY,
               login TEXT NOT NULL,
               avatar_url TEXT NOT NULL,
               access_token TEXT NOT NULL,
               expires_at INTEGER NOT NULL
             );

             DROP TABLE IF EXISTS profile_invalidations;

             CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at);
             CREATE INDEX IF NOT EXISTS idx_pat_sessions_expires_at ON pat_sessions(expires_at);
             CREATE INDEX IF NOT EXISTS idx_pat_sessions_login ON pat_sessions(lower(login));
             CREATE INDEX IF NOT EXISTS idx_repo_cache_scanned_at ON repo_cache(scanned_at);
             CREATE INDEX IF NOT EXISTS idx_repo_cache_public_scanned_at
               ON repo_cache(scanned_at) WHERE visibility_scope = 'public';
             CREATE INDEX IF NOT EXISTS idx_repo_cache_private_scanned_at
               ON repo_cache(scanned_at) WHERE visibility_scope != 'public';",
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

        conn.execute_batch(
            "CREATE INDEX IF NOT EXISTS idx_profile_cache_eviction
               ON profile_cache(scanned_at, generation);
             CREATE INDEX IF NOT EXISTS idx_profile_cache_public_eviction
               ON profile_cache(scanned_at, generation) WHERE scope = 'public';
             CREATE INDEX IF NOT EXISTS idx_profile_cache_private_eviction
               ON profile_cache(scanned_at, generation) WHERE scope != 'public';",
        )
        .map_err(|e| AppError::Internal(format!("failed to index profile_cache: {e}")))?;

        // Clean up any legacy PAT rows stored in OAuth `sessions` by an intermediate dev schema
        // (`session_kind = 'pat'`) before `get_session` can read them, ensuring PAT credentials
        // stay strictly isolated inside `pat_sessions` and subject to PAT pool limits.
        let mut has_legacy_session_kind = false;
        {
            let mut stmt = conn.prepare("PRAGMA table_info(sessions)").map_err(|e| {
                AppError::Internal(format!("failed to inspect sessions schema: {e}"))
            })?;
            let cols = stmt
                .query_map([], |row| row.get::<_, String>(1))
                .map_err(|e| AppError::Internal(format!("failed to read sessions schema: {e}")))?;
            for col in cols {
                if col
                    .map_err(|e| AppError::Internal(format!("schema column error: {e}")))?
                    .eq_ignore_ascii_case("session_kind")
                {
                    has_legacy_session_kind = true;
                    break;
                }
            }
        }

        // Prune expired rows and rebalance all four cache pools (public/private profiles and repos)
        // against the configured limits on startup so upgraded volumes immediately respect the
        // combined ceiling and maximize free headroom before any legacy auto_vacuum rebuild.
        let now_secs = Utc::now().timestamp();
        let cutoff = now_secs.saturating_sub(ttl_secs as i64);
        {
            let tx = conn.transaction().map_err(|e| {
                AppError::Internal(format!("failed to begin startup rebalance tx: {e}"))
            })?;
            if has_legacy_session_kind {
                tx.execute("DELETE FROM sessions WHERE session_kind = 'pat'", [])
                    .map_err(|e| {
                        AppError::Internal(format!(
                            "failed to remove legacy PAT rows from sessions: {e}"
                        ))
                    })?;
            }
            tx.execute(
                "DELETE FROM sessions WHERE expires_at <= ?1",
                params![now_secs],
            )
            .map_err(|e| {
                AppError::Internal(format!("failed to prune expired startup sessions: {e}"))
            })?;
            tx.execute(
                "DELETE FROM pat_sessions WHERE expires_at <= ?1",
                params![now_secs],
            )
            .map_err(|e| {
                AppError::Internal(format!("failed to prune expired startup PAT sessions: {e}"))
            })?;
            tx.execute(
                "DELETE FROM profile_cache WHERE scanned_at < ?1",
                params![cutoff],
            )
            .map_err(|e| {
                AppError::Internal(format!("failed to prune expired startup profiles: {e}"))
            })?;
            tx.execute(
                "DELETE FROM repo_cache WHERE scanned_at < ?1",
                params![cutoff],
            )
            .map_err(|e| {
                AppError::Internal(format!("failed to prune expired startup repos: {e}"))
            })?;

            for is_public in [true, false] {
                let (max_rows, max_bytes) = limits.profile_pool(is_public);
                rebalance_profile_pool(&tx, is_public, max_rows, max_bytes)?;
                let (max_r_rows, max_r_bytes) = limits.repo_pool(is_public);
                rebalance_repo_pool(&tx, is_public, max_r_rows, max_r_bytes)?;
            }
            tx.commit().map_err(|e| {
                AppError::Internal(format!("failed to commit startup rebalance tx: {e}"))
            })?;
        }

        // Best-effort one-time migration of pre-existing mode-0 databases after pruning/rebalancing.
        // Kept non-fatal so tight disk headroom or concurrent access cannot block service startup,
        // /health, authentication, or future cleanup recovery.
        match conn.query_row("PRAGMA auto_vacuum", [], |row| row.get::<_, i64>(0)) {
            Ok(2) => {}
            Ok(mode) => {
                if let Err(err) = conn.execute_batch("PRAGMA auto_vacuum = INCREMENTAL; VACUUM;") {
                    warn!(
                        auto_vacuum_mode = mode,
                        error = %err,
                        "Deferred legacy SQLite auto_vacuum migration; continuing startup with reusable freelist pages"
                    );
                }
            }
            Err(err) => {
                warn!(error = %err, "Failed to read SQLite auto_vacuum mode on startup");
            }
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
            pat_fence: Arc::new(Mutex::new(PatFenceState::default())),
            degraded: Mutex::new(DegradedStore::default()),
            ttl_secs,
            limits,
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
    /// Does not preemptively veto earlier in-flight scans until a newer scan actually publishes
    /// (or an authenticated owner explicitly withdraws public cache via `invalidate_public_profiles`).
    #[must_use]
    pub fn begin_scan(
        &self,
        username: &str,
        scope: &CacheScope,
        options: ScanOptions,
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
        self.get_profile_inner(username, scope, options, now_secs, true)
    }

    fn get_profile_inner(
        &self,
        username: &str,
        scope: &CacheScope,
        options: ScanOptions,
        now_secs: i64,
        allow_degraded: bool,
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

        if let Some((payload_json, scanned_at)) = row {
            if now_secs.saturating_sub(scanned_at) <= self.ttl_secs as i64 {
                let parsed: ProfileScanResult = serde_json::from_str(&payload_json)
                    .map_err(|e| AppError::Internal(format!("corrupt cached profile json: {e}")))?;
                return Ok(Some(parsed));
            }
            let _ = conn.execute(
                "DELETE FROM profile_cache WHERE username_lower = ?1 AND scope = ?2 AND options_key = ?3",
                params![user_key, scope_key, opt_key],
            );
        }

        if !allow_degraded {
            return Ok(None);
        }

        let is_public = scope_key == "public";
        let degraded_ttl = DEGRADED_CACHE_TTL_SECS.min(self.ttl_secs as i64);
        let deg_key = (user_key, scope_key, opt_key);
        let mut degraded = self
            .degraded
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let pool = degraded.pool_mut(is_public);
        let Some(entry) = pool.entries.get(&deg_key) else {
            return Ok(None);
        };
        if now_secs.saturating_sub(entry.scanned_at) > degraded_ttl {
            pool.remove(&deg_key);
            return Ok(None);
        }
        Ok(Some(entry.result.clone()))
    }

    /// Reads the canonical default public full-scan snapshot (`forks=false, archived=false, limit=30`)
    /// used by `/api/badge/{username}.svg`. Never serves degraded metadata snapshots or filtered variants.
    pub fn get_latest_public_profile(
        &self,
        username: &str,
        now_secs: i64,
    ) -> Result<Option<ProfileScanResult>, AppError> {
        self.get_profile_inner(
            username,
            &CacheScope::Public,
            ScanOptions::canonical_badge(),
            now_secs,
            false,
        )
    }

    pub fn set_profile(
        &self,
        username: &str,
        scope: &CacheScope,
        options: ScanOptions,
        result: &ProfileScanResult,
        now_secs: i64,
    ) -> Result<(), AppError> {
        let lease = self.begin_scan(username, scope, options);
        let _ = self.set_profile_with_lease(&lease, result, now_secs)?;
        Ok(())
    }

    /// Writes a profile snapshot using the cache-owned monotonic generation lease while enforcing
    /// the hard profile cache row/byte budget so scan data can never exhaust disk reserved for sessions.
    /// Returns `Ok(true)` if published or `Ok(false)` if fenced or larger than the cache budget.
    pub fn set_profile_with_lease(
        &self,
        lease: &ScanLease,
        result: &ProfileScanResult,
        now_secs: i64,
    ) -> Result<bool, AppError> {
        let payload_json = serde_json::to_string(result)
            .map_err(|e| AppError::Internal(format!("failed to serialize profile: {e}")))?;
        let is_public = lease.scope_key == "public";
        let (max_pool_rows, max_pool_bytes) = self.limits.profile_pool(is_public);
        let new_bytes = payload_json.len() as u64;
        if max_pool_rows == 0 || new_bytes > max_pool_bytes {
            return Ok(false);
        }

        // Strict lock ordering across CacheStore: always acquire `conn` before `fence`.
        let mut conn = self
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

        let cutoff = now_secs.saturating_sub(self.ttl_secs as i64);
        let degraded_cutoff =
            now_secs.saturating_sub(DEGRADED_CACHE_TTL_SECS.min(self.ttl_secs as i64));

        // Degraded metadata snapshots live strictly in bounded process-local memory with
        // isolated public/private pools (zero SQLite disk growth, zero rollback interaction,
        // invisible to canonical SVG badges, never downgrading fresh full scans, and never
        // advancing `variant_min_gen` so in-flight full scans always win).
        if result.degraded {
            if let Some(entry) = fence.entries.get(&key)
                && entry
                    .degraded_variant_min_gen
                    .get(&lease.options_key)
                    .is_some_and(|&min_g| lease.generation < min_g)
            {
                return Ok(false);
            }

            let existing_full_ts: Option<i64> = conn
                .query_row(
                    "SELECT scanned_at FROM profile_cache
                     WHERE username_lower = ?1 AND scope = ?2 AND options_key = ?3",
                    params![lease.username_lower, lease.scope_key, lease.options_key],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| {
                    AppError::Internal(format!("failed to inspect existing profile cache: {e}"))
                })?;

            if existing_full_ts
                .is_some_and(|ts| now_secs.saturating_sub(ts) <= self.ttl_secs as i64)
            {
                return Ok(false);
            }

            let (max_deg_rows, max_deg_bytes) = if is_public {
                (
                    max_pool_rows.min(MAX_PUBLIC_DEGRADED_ROWS),
                    max_pool_bytes.min(MAX_PUBLIC_DEGRADED_BYTES),
                )
            } else {
                (
                    max_pool_rows.min(MAX_PRIVATE_DEGRADED_ROWS),
                    max_pool_bytes.min(MAX_PRIVATE_DEGRADED_BYTES),
                )
            };
            let deg_key = (
                lease.username_lower.clone(),
                lease.scope_key.clone(),
                lease.options_key.clone(),
            );
            let mut degraded = self
                .degraded
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let inserted = degraded.pool_mut(is_public).insert(
                deg_key,
                DegradedEntry {
                    result: result.clone(),
                    bytes: new_bytes,
                    scanned_at: now_secs,
                    generation: lease.generation,
                },
                max_deg_rows,
                max_deg_bytes,
                degraded_cutoff,
            );
            if inserted && let Some(entry) = fence.entries.get_mut(&key) {
                let min_deg = entry
                    .degraded_variant_min_gen
                    .entry(lease.options_key.clone())
                    .or_insert(0);
                if lease.generation > *min_deg {
                    *min_deg = lease.generation;
                }
            }
            return Ok(inserted);
        }

        let gen_i64 = i64::try_from(lease.generation).unwrap_or(i64::MAX);
        let tx = conn
            .transaction()
            .map_err(|e| AppError::Internal(format!("failed to begin profile cache tx: {e}")))?;

        tx.execute(
            "DELETE FROM profile_cache WHERE scanned_at < ?1",
            params![cutoff],
        )
        .map_err(|e| AppError::Internal(format!("failed to prune expired profiles: {e}")))?;

        let pool_sql = if is_public {
            "scope = 'public'"
        } else {
            "scope != 'public'"
        };
        let usage_sql = format!(
            "SELECT COUNT(*), COALESCE(SUM(LENGTH(CAST(payload_json AS BLOB))), 0)
             FROM profile_cache
             WHERE {pool_sql}
               AND NOT (username_lower = ?1 AND scope = ?2 AND options_key = ?3)"
        );
        let victim_sql = format!(
            "SELECT rowid, LENGTH(CAST(payload_json AS BLOB))
             FROM profile_cache
             WHERE {pool_sql}
               AND NOT (username_lower = ?1 AND scope = ?2 AND options_key = ?3)
             ORDER BY scanned_at ASC, generation ASC
             LIMIT 1"
        );

        let (mut count, mut bytes): (u64, u64) = tx
            .query_row(
                &usage_sql,
                params![lease.username_lower, lease.scope_key, lease.options_key],
                |r| {
                    Ok((
                        u64::try_from(r.get::<_, i64>(0)?).unwrap_or(0),
                        u64::try_from(r.get::<_, i64>(1)?).unwrap_or(0),
                    ))
                },
            )
            .map_err(|e| {
                AppError::Internal(format!("failed to inspect profile cache usage: {e}"))
            })?;

        let max_rows = max_pool_rows as u64;
        while count >= max_rows || bytes.saturating_add(new_bytes) > max_pool_bytes {
            let victim: Option<(i64, i64)> = tx
                .query_row(
                    &victim_sql,
                    params![lease.username_lower, lease.scope_key, lease.options_key],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .map_err(|e| {
                    AppError::Internal(format!("failed to select profile eviction victim: {e}"))
                })?;
            let Some((victim_rowid, victim_bytes)) = victim else {
                break;
            };
            tx.execute(
                "DELETE FROM profile_cache WHERE rowid = ?1",
                params![victim_rowid],
            )
            .map_err(|e| AppError::Internal(format!("failed to evict profile cache row: {e}")))?;
            count = count.saturating_sub(1);
            bytes = bytes.saturating_sub(u64::try_from(victim_bytes).unwrap_or(0));
        }

        tx.execute(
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

        tx.commit()
            .map_err(|e| AppError::Internal(format!("failed to commit profile cache tx: {e}")))?;

        let deg_key = (
            lease.username_lower.clone(),
            lease.scope_key.clone(),
            lease.options_key.clone(),
        );
        self.degraded
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .pool_mut(is_public)
            .remove(&deg_key);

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
        let is_public = lease.scope_key == "public";
        let (max_pool_rows, max_pool_bytes) = self.limits.repo_pool(is_public);
        let new_bytes = (langs_json.len() + techs_json.len()) as u64;
        if max_pool_rows == 0 || new_bytes > max_pool_bytes {
            return Ok(false);
        }

        // Strict lock ordering across CacheStore: always acquire `conn` before `fence`.
        let mut conn = self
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
        drop(fence);

        let cutoff = now_secs.saturating_sub(self.ttl_secs as i64);
        let tx = conn
            .transaction()
            .map_err(|e| AppError::Internal(format!("failed to begin repo cache tx: {e}")))?;

        tx.execute(
            "DELETE FROM repo_cache WHERE scanned_at < ?1",
            params![cutoff],
        )
        .map_err(|e| AppError::Internal(format!("failed to prune expired repos: {e}")))?;

        let pool_sql = if is_public {
            "visibility_scope = 'public'"
        } else {
            "visibility_scope != 'public'"
        };
        let usage_sql = format!(
            "SELECT COUNT(*), COALESCE(SUM(LENGTH(CAST(languages_json AS BLOB)) + LENGTH(CAST(technologies_json AS BLOB))), 0)
             FROM repo_cache
             WHERE {pool_sql}
               AND NOT (owner_lower = ?1 AND repo_lower = ?2 AND visibility_scope = ?3 AND cache_ref = ?4)"
        );
        let victim_sql = format!(
            "SELECT rowid, LENGTH(CAST(languages_json AS BLOB)) + LENGTH(CAST(technologies_json AS BLOB))
             FROM repo_cache
             WHERE {pool_sql}
               AND NOT (owner_lower = ?1 AND repo_lower = ?2 AND visibility_scope = ?3 AND cache_ref = ?4)
             ORDER BY scanned_at ASC
             LIMIT 1"
        );

        let (mut count, mut bytes): (u64, u64) = tx
            .query_row(
                &usage_sql,
                params![lease.username_lower, repo_key, lease.scope_key, cache_ref],
                |r| {
                    Ok((
                        u64::try_from(r.get::<_, i64>(0)?).unwrap_or(0),
                        u64::try_from(r.get::<_, i64>(1)?).unwrap_or(0),
                    ))
                },
            )
            .map_err(|e| AppError::Internal(format!("failed to inspect repo cache usage: {e}")))?;

        let max_rows = max_pool_rows as u64;
        while count >= max_rows || bytes.saturating_add(new_bytes) > max_pool_bytes {
            let victim: Option<(i64, i64)> = tx
                .query_row(
                    &victim_sql,
                    params![lease.username_lower, repo_key, lease.scope_key, cache_ref],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .map_err(|e| {
                    AppError::Internal(format!("failed to select repo eviction victim: {e}"))
                })?;
            let Some((victim_rowid, victim_bytes)) = victim else {
                break;
            };
            tx.execute(
                "DELETE FROM repo_cache WHERE rowid = ?1",
                params![victim_rowid],
            )
            .map_err(|e| AppError::Internal(format!("failed to evict repo cache row: {e}")))?;
            count = count.saturating_sub(1);
            bytes = bytes.saturating_sub(u64::try_from(victim_bytes).unwrap_or(0));
        }

        tx.execute(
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

        tx.commit()
            .map_err(|e| AppError::Internal(format!("failed to commit repo cache tx: {e}")))?;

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

        let deleted_degraded = self
            .degraded
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .public
            .remove_user_public(&user_key);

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
            deleted_profiles: deleted_profiles + deleted_degraded,
            deleted_repos,
        })
    }

    /// Removes expired profile and repo cache snapshots and reclaims free pages / WAL space.
    pub fn purge_expired_cache(&self, now_secs: i64) -> Result<(usize, usize), AppError> {
        let cutoff = now_secs.saturating_sub(self.ttl_secs as i64);
        let degraded_cutoff =
            now_secs.saturating_sub(DEGRADED_CACHE_TTL_SECS.min(self.ttl_secs as i64));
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
        conn.execute_batch("PRAGMA incremental_vacuum(256); PRAGMA wal_checkpoint(PASSIVE);")
            .map_err(|e| AppError::Internal(format!("failed to reclaim SQLite free pages: {e}")))?;

        let mut degraded = self
            .degraded
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let before_deg = degraded.public.entries.len() + degraded.private.entries.len();
        degraded.public.prune_expired(degraded_cutoff);
        degraded.private.prune_expired(degraded_cutoff);
        let after_deg = degraded.public.entries.len() + degraded.private.entries.len();

        Ok((profiles + before_deg.saturating_sub(after_deg), repos))
    }

    /// Removes all expired sessions independently of session lookup so tokens do not linger,
    /// advancing the PAT ordering fence for any expired PAT logins while attempts are in flight.
    pub fn purge_expired_sessions(&self, now_secs: i64) -> Result<usize, AppError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let expired_pat_logins = collect_expired_pat_logins(&conn, now_secs)?;
        let removed_oauth = conn
            .execute(
                "DELETE FROM sessions WHERE expires_at <= ?1",
                params![now_secs],
            )
            .map_err(|e| AppError::Internal(format!("failed to purge expired sessions: {e}")))?;
        let removed_pat = conn
            .execute(
                "DELETE FROM pat_sessions WHERE expires_at <= ?1",
                params![now_secs],
            )
            .map_err(|e| {
                AppError::Internal(format!("failed to purge expired PAT sessions: {e}"))
            })?;
        if !expired_pat_logins.is_empty() {
            let mut pat_fence = self
                .pat_fence
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            pat_fence.advance_for_logins(expired_pat_logins.iter().map(String::as_str));
        }
        Ok(removed_oauth + removed_pat)
    }

    pub fn save_session(&self, session: &StoredSession, now_secs: i64) -> Result<(), AppError> {
        let mut conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tx = conn
            .transaction()
            .map_err(|e| AppError::Internal(format!("failed to begin session tx: {e}")))?;
        tx.execute(
            "DELETE FROM sessions WHERE expires_at <= ?1",
            params![now_secs],
        )
        .map_err(|e| AppError::Internal(format!("failed to purge expired sessions: {e}")))?;
        tx.execute(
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
        tx.commit()
            .map_err(|e| AppError::Internal(format!("failed to commit session tx: {e}")))?;
        Ok(())
    }

    /// Acquires an RAII ordering lease before outbound GitHub PAT validation so stale or
    /// cancelled earlier attempts cannot establish a session after a newer login, logout, or expiry.
    #[must_use]
    pub fn begin_pat_attempt(&self) -> PatAttemptLease {
        let mut fence = self
            .pat_fence
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        fence.next_seq = fence.next_seq.saturating_add(1);
        fence.active_attempts = fence.active_attempts.saturating_add(1);
        PatAttemptLease {
            fence: Arc::clone(&self.pat_fence),
            seq: fence.next_seq,
        }
    }

    /// Stores a public PAT-backed session in the isolated `pat_sessions` SQLite table.
    /// - Refuses stale attempts (`lease.seq <= min_seq_by_login[login]`) independently of row
    ///   deletion/logout/expiry while overlapping attempts remain in flight.
    /// - Replaces any prior PAT row for the same GitHub login.
    /// - Enforces `limits.max_pat_sessions` by rejecting new distinct accounts with `503`
    ///   when full (after purging expired rows) instead of terminating another user's active session.
    pub fn save_pat_session(
        &self,
        lease: &PatAttemptLease,
        session: &StoredSession,
        now_secs: i64,
    ) -> Result<bool, AppError> {
        let login_lower = session.login.to_ascii_lowercase();
        // Strict lock ordering across CacheStore: always acquire `conn` before `pat_fence`.
        let mut conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut pat_fence = self
            .pat_fence
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        if pat_fence
            .min_seq_by_login
            .get(&login_lower)
            .is_some_and(|&min_s| lease.seq <= min_s)
        {
            return Ok(false);
        }

        let tx = conn
            .transaction()
            .map_err(|e| AppError::Internal(format!("failed to begin PAT session tx: {e}")))?;
        let expired_other_logins: Vec<String> = collect_expired_pat_logins(&tx, now_secs)?
            .into_iter()
            .filter(|l| l != &login_lower)
            .collect();
        let expired_deleted = tx
            .execute(
                "DELETE FROM pat_sessions WHERE expires_at <= ?1",
                params![now_secs],
            )
            .map_err(|e| {
                AppError::Internal(format!("failed to purge expired PAT sessions: {e}"))
            })?;

        let existing_for_login: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM pat_sessions WHERE lower(login) = ?1",
                params![login_lower],
                |r| r.get(0),
            )
            .map_err(|e| AppError::Internal(format!("failed to inspect PAT session slot: {e}")))?;
        if existing_for_login == 0 {
            let active_pat_count: i64 = tx
                .query_row("SELECT COUNT(*) FROM pat_sessions", [], |r| r.get(0))
                .map_err(|e| AppError::Internal(format!("failed to count PAT sessions: {e}")))?;
            let cap = self.limits.max_pat_sessions.max(1);
            if usize::try_from(active_pat_count.max(0)).unwrap_or(usize::MAX) >= cap {
                tx.commit().map_err(|e| {
                    AppError::Internal(format!("failed to commit PAT cleanup tx: {e}"))
                })?;
                if !expired_other_logins.is_empty() {
                    pat_fence.advance_for_logins(expired_other_logins.iter().map(String::as_str));
                }
                drop(pat_fence);
                if expired_deleted > 0 {
                    let _ = conn.execute_batch("PRAGMA incremental_vacuum(8);");
                }
                return Err(AppError::ServiceUnavailable(
                    "Active GitHub token session capacity is full. Please sign in with GitHub OAuth or retry shortly."
                        .to_string(),
                ));
            }
        }

        let replaced_deleted = tx
            .execute(
                "DELETE FROM pat_sessions WHERE lower(login) = ?1",
                params![login_lower],
            )
            .map_err(|e| AppError::Internal(format!("failed to replace prior PAT session: {e}")))?;
        tx.execute(
            "INSERT INTO pat_sessions (session_id, login, avatar_url, access_token, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                session.session_id,
                session.login,
                session.avatar_url,
                session.access_token,
                session.expires_at,
            ],
        )
        .map_err(|e| AppError::Internal(format!("failed to store PAT session: {e}")))?;
        tx.commit()
            .map_err(|e| AppError::Internal(format!("failed to commit PAT session tx: {e}")))?;

        if !expired_other_logins.is_empty() {
            pat_fence.advance_for_logins(expired_other_logins.iter().map(String::as_str));
        }
        let entry = pat_fence.min_seq_by_login.entry(login_lower).or_insert(0);
        if lease.seq > *entry {
            *entry = lease.seq;
        }
        drop(pat_fence);

        if expired_deleted > 0 || replaced_deleted > 0 {
            let _ = conn.execute_batch("PRAGMA incremental_vacuum(8);");
        }
        Ok(true)
    }

    pub fn get_session(
        &self,
        session_id: &str,
        now_secs: i64,
    ) -> Result<Option<StoredSession>, AppError> {
        Ok(self
            .get_session_with_kind(session_id, now_secs)?
            .map(|(sess, _)| sess))
    }

    /// Returns `(session, is_pat_session)` so callers enforcing OAuth-only actions (such as
    /// public cache withdrawal) can distinguish OAuth sessions from quota-only PAT sessions.
    pub fn get_session_with_kind(
        &self,
        session_id: &str,
        now_secs: i64,
    ) -> Result<Option<(StoredSession, bool)>, AppError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let oauth_row: Option<(String, String, String, i64, String, i64)> = conn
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

        if let Some((session_id, login, avatar_url, has_private_scope, access_token, expires_at)) =
            oauth_row
        {
            if expires_at <= now_secs {
                let _ = conn.execute(
                    "DELETE FROM sessions WHERE session_id = ?1",
                    params![session_id],
                );
                return Ok(None);
            }
            return Ok(Some((
                StoredSession {
                    session_id,
                    login,
                    avatar_url,
                    has_private_scope: has_private_scope != 0,
                    access_token,
                    expires_at,
                },
                false,
            )));
        }

        let pat_row: Option<(String, String, String, String, i64)> = conn
            .query_row(
                "SELECT session_id, login, avatar_url, access_token, expires_at
                 FROM pat_sessions WHERE session_id = ?1",
                params![session_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()
            .map_err(|e| AppError::Internal(format!("PAT session query failed: {e}")))?;

        let Some((session_id, login, avatar_url, access_token, expires_at)) = pat_row else {
            return Ok(None);
        };

        if expires_at <= now_secs {
            let _ = conn.execute(
                "DELETE FROM pat_sessions WHERE session_id = ?1",
                params![session_id],
            );
            let mut pat_fence = self
                .pat_fence
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            pat_fence.advance_for_logins([login.as_str()]);
            return Ok(None);
        }

        Ok(Some((
            StoredSession {
                session_id,
                login,
                avatar_url,
                has_private_scope: false,
                access_token,
                expires_at,
            },
            true,
        )))
    }

    pub fn delete_session(&self, session_id: &str) -> Result<(), AppError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let pat_login: Option<String> = conn
            .query_row(
                "SELECT login FROM pat_sessions WHERE session_id = ?1",
                params![session_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| AppError::Internal(format!("failed to look up PAT session: {e}")))?;
        conn.execute(
            "DELETE FROM sessions WHERE session_id = ?1",
            params![session_id],
        )
        .map_err(|e| AppError::Internal(format!("failed to delete session: {e}")))?;
        conn.execute(
            "DELETE FROM pat_sessions WHERE session_id = ?1",
            params![session_id],
        )
        .map_err(|e| AppError::Internal(format!("failed to delete PAT session: {e}")))?;

        if let Some(login) = pat_login {
            let mut pat_fence = self
                .pat_fence
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            pat_fence.advance_for_logins([login.as_str()]);
        }
        Ok(())
    }
}

fn collect_expired_pat_logins(conn: &Connection, now_secs: i64) -> Result<Vec<String>, AppError> {
    let mut stmt = conn
        .prepare("SELECT DISTINCT lower(login) FROM pat_sessions WHERE expires_at <= ?1")
        .map_err(|e| AppError::Internal(format!("failed to query expired PAT logins: {e}")))?;
    let rows = stmt
        .query_map(params![now_secs], |r| r.get::<_, String>(0))
        .map_err(|e| AppError::Internal(format!("failed to read expired PAT logins: {e}")))?;
    let mut logins = Vec::new();
    for row in rows {
        logins.push(
            row.map_err(|e| AppError::Internal(format!("expired PAT login decode error: {e}")))?,
        );
    }
    Ok(logins)
}

fn rebalance_profile_pool(
    tx: &Transaction<'_>,
    is_public: bool,
    max_rows: usize,
    max_bytes: u64,
) -> Result<(), AppError> {
    let pool_sql = if is_public {
        "scope = 'public'"
    } else {
        "scope != 'public'"
    };
    let usage_sql = format!(
        "SELECT COUNT(*), COALESCE(SUM(LENGTH(CAST(payload_json AS BLOB))), 0)
         FROM profile_cache WHERE {pool_sql}"
    );
    let victim_sql = format!(
        "SELECT rowid, LENGTH(CAST(payload_json AS BLOB))
         FROM profile_cache WHERE {pool_sql}
         ORDER BY scanned_at ASC, generation ASC LIMIT 1"
    );
    let (mut count, mut bytes): (u64, u64) = tx
        .query_row(&usage_sql, [], |r| {
            Ok((
                u64::try_from(r.get::<_, i64>(0)?).unwrap_or(0),
                u64::try_from(r.get::<_, i64>(1)?).unwrap_or(0),
            ))
        })
        .map_err(|e| AppError::Internal(format!("failed to inspect startup profile pool: {e}")))?;

    let max_rows = max_rows as u64;
    while count > max_rows || bytes > max_bytes {
        let victim: Option<(i64, i64)> = tx
            .query_row(&victim_sql, [], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()
            .map_err(|e| {
                AppError::Internal(format!("failed to select startup profile victim: {e}"))
            })?;
        let Some((victim_rowid, victim_bytes)) = victim else {
            break;
        };
        tx.execute(
            "DELETE FROM profile_cache WHERE rowid = ?1",
            params![victim_rowid],
        )
        .map_err(|e| AppError::Internal(format!("failed to trim startup profile pool: {e}")))?;
        count = count.saturating_sub(1);
        bytes = bytes.saturating_sub(u64::try_from(victim_bytes).unwrap_or(0));
    }
    Ok(())
}

fn rebalance_repo_pool(
    tx: &Transaction<'_>,
    is_public: bool,
    max_rows: usize,
    max_bytes: u64,
) -> Result<(), AppError> {
    let pool_sql = if is_public {
        "visibility_scope = 'public'"
    } else {
        "visibility_scope != 'public'"
    };
    let usage_sql = format!(
        "SELECT COUNT(*), COALESCE(SUM(LENGTH(CAST(languages_json AS BLOB)) + LENGTH(CAST(technologies_json AS BLOB))), 0)
         FROM repo_cache WHERE {pool_sql}"
    );
    let victim_sql = format!(
        "SELECT rowid, LENGTH(CAST(languages_json AS BLOB)) + LENGTH(CAST(technologies_json AS BLOB))
         FROM repo_cache WHERE {pool_sql}
         ORDER BY scanned_at ASC LIMIT 1"
    );
    let (mut count, mut bytes): (u64, u64) = tx
        .query_row(&usage_sql, [], |r| {
            Ok((
                u64::try_from(r.get::<_, i64>(0)?).unwrap_or(0),
                u64::try_from(r.get::<_, i64>(1)?).unwrap_or(0),
            ))
        })
        .map_err(|e| AppError::Internal(format!("failed to inspect startup repo pool: {e}")))?;

    let max_rows = max_rows as u64;
    while count > max_rows || bytes > max_bytes {
        let victim: Option<(i64, i64)> = tx
            .query_row(&victim_sql, [], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()
            .map_err(|e| {
                AppError::Internal(format!("failed to select startup repo victim: {e}"))
            })?;
        let Some((victim_rowid, victim_bytes)) = victim else {
            break;
        };
        tx.execute(
            "DELETE FROM repo_cache WHERE rowid = ?1",
            params![victim_rowid],
        )
        .map_err(|e| AppError::Internal(format!("failed to trim startup repo pool: {e}")))?;
        count = count.saturating_sub(1);
        bytes = bytes.saturating_sub(u64::try_from(victim_bytes).unwrap_or(0));
    }
    Ok(())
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
            degraded: false,
            notice: None,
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
    fn ordered_generation_prevents_stale_overwrite_without_failed_refresh_veto() {
        let store = CacheStore::open(":memory:", 3600).unwrap();
        let opts = ScanOptions {
            include_private: false,
            include_forks: false,
            include_archived: false,
            limit: 30,
        };

        // 1. Scan A (gen 1) and Scan B (gen 2) start in the exact same millisecond.
        let lease_a = store.begin_scan("alice", &CacheScope::Public, opts);
        let lease_b = store.begin_scan("alice", &CacheScope::Public, opts);
        assert!(lease_b.generation() > lease_a.generation());

        let mut stale = sample_result("alice", "public");
        stale.technologies = BTreeMap::from([("stale-tech".to_string(), 1)]);
        let mut fresh = sample_result("alice", "public");
        fresh.technologies = BTreeMap::from([("fresh-tech".to_string(), 1)]);

        // When newer scan B publishes first (even if clock rolls backward), older scan A is fenced.
        assert!(
            store
                .set_profile_with_lease(&lease_b, &fresh, 4_000)
                .unwrap()
        );
        assert!(
            !store
                .set_profile_with_lease(&lease_a, &stale, 5_000)
                .unwrap()
        );

        let stored = store
            .get_profile("alice", &CacheScope::Public, opts, 4_010)
            .unwrap()
            .unwrap();
        assert!(stored.technologies.contains_key("fresh-tech"));

        drop(lease_a);
        drop(lease_b);
        assert_eq!(store.active_fence_entries(), 0);

        // 2. If a newer rescan C starts and FAILS (drops without publishing), an earlier healthy
        // scan D MUST NOT be vetoed from publishing its completed snapshot.
        let lease_d = store.begin_scan("bob", &CacheScope::Public, opts);
        let lease_c_failed = store.begin_scan("bob", &CacheScope::Public, opts);
        drop(lease_c_failed);
        assert!(
            store
                .set_profile_with_lease(&lease_d, &sample_result("bob", "public"), 4_000)
                .unwrap()
        );
        assert!(
            store
                .get_profile("bob", &CacheScope::Public, opts, 4_010)
                .unwrap()
                .is_some()
        );
        drop(lease_d);
        assert_eq!(store.active_fence_entries(), 0);
    }

    #[test]
    fn badge_lookup_uses_canonical_public_variant_ignoring_narrow_or_expired_variants() {
        let store = CacheStore::open(":memory:", 60).unwrap();
        let canonical = ScanOptions::canonical_badge();
        let narrow = ScanOptions {
            include_private: false,
            include_forks: false,
            include_archived: false,
            limit: 1,
        };
        let forks_expired = ScanOptions {
            include_private: false,
            include_forks: true,
            include_archived: false,
            limit: 30,
        };

        // 1. A narrow anonymous scan alone does NOT become the embedded badge representation.
        let narrow_only = store.begin_scan("bob", &CacheScope::Public, narrow);
        store
            .set_profile_with_lease(&narrow_only, &sample_result("bob", "public"), 200)
            .unwrap();
        assert!(
            store
                .get_latest_public_profile("bob", 210)
                .unwrap()
                .is_none()
        );

        // 2. Canonical scan (gen 1) is NOT displaced by a newer narrow scan (gen 2) or expired variant (gen 3).
        let lease_canonical = store.begin_scan("alice", &CacheScope::Public, canonical);
        let lease_narrow = store.begin_scan("alice", &CacheScope::Public, narrow);
        let lease_expired = store.begin_scan("alice", &CacheScope::Public, forks_expired);

        let mut res_canonical = sample_result("alice", "public");
        res_canonical.technologies = BTreeMap::from([("canonical-broad".to_string(), 10)]);
        let mut res_narrow = sample_result("alice", "public");
        res_narrow.technologies = BTreeMap::from([("narrow-hijack".to_string(), 1)]);
        let mut res_expired = sample_result("alice", "public");
        res_expired.technologies = BTreeMap::from([("expired-variant".to_string(), 1)]);

        store
            .set_profile_with_lease(&lease_canonical, &res_canonical, 200)
            .unwrap();
        store
            .set_profile_with_lease(&lease_narrow, &res_narrow, 205)
            .unwrap();
        store
            .set_profile_with_lease(&lease_expired, &res_expired, 100)
            .unwrap();

        let latest = store
            .get_latest_public_profile("alice", 210)
            .unwrap()
            .expect("canonical public variant must be returned");
        assert!(latest.technologies.contains_key("canonical-broad"));
        assert!(!latest.technologies.contains_key("narrow-hijack"));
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
        let older_lease = store.begin_scan("alice", &CacheScope::Public, opts);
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
        let newer_lease = store.begin_scan("alice", &CacheScope::Public, opts);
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
    fn enforces_hard_cache_budget_with_isolated_public_and_private_pools() {
        let limits = CacheLimits {
            max_public_profile_rows: 2,
            max_public_profile_bytes: 2048,
            max_private_profile_rows: 2,
            max_private_profile_bytes: 2048,
            max_public_repo_rows: 2,
            max_public_repo_bytes: 512,
            max_private_repo_rows: 2,
            max_private_repo_bytes: 512,
            max_pat_sessions: 256,
        };
        let store = CacheStore::open_with_limits(":memory:", 3600, limits).unwrap();
        let opts = ScanOptions {
            include_private: false,
            include_forks: false,
            include_archived: false,
            limit: 30,
        };
        let priv_opts = ScanOptions {
            include_private: true,
            include_forks: false,
            include_archived: false,
            limit: 30,
        };

        // Seed an authenticated owner's private snapshot FIRST (oldest timestamp t=50).
        let priv_scope = CacheScope::PrivateOwner("owner".to_string());
        let priv_lease = store.begin_scan("owner", &priv_scope, priv_opts);
        assert!(
            store
                .set_profile_with_lease(&priv_lease, &sample_result("owner", "private"), 50)
                .unwrap()
        );
        assert!(
            store
                .set_repo_with_lease(
                    &priv_lease,
                    "secret-repo",
                    "sha-priv",
                    &CachedRepoScan {
                        languages: BTreeMap::from([("Rust".to_string(), 100)]),
                        technologies: vec!["axum".to_string()],
                    },
                    50,
                )
                .unwrap()
        );

        // Flood public pool with 4 profiles & repos: public pool caps at 2 (evicting u1, u2),
        // while owner's older private profile & repo remain 100% untouched!
        for (idx, user) in ["u1", "u2", "u3", "u4"].iter().enumerate() {
            let lease = store.begin_scan(user, &CacheScope::Public, opts);
            assert!(
                store
                    .set_profile_with_lease(
                        &lease,
                        &sample_result(user, "public"),
                        100 + idx as i64
                    )
                    .unwrap()
            );
            assert!(
                store
                    .set_repo_with_lease(
                        &lease,
                        "repo",
                        "sha",
                        &CachedRepoScan {
                            languages: BTreeMap::from([("Rust".to_string(), 100)]),
                            technologies: vec!["axum".to_string()],
                        },
                        100 + idx as i64,
                    )
                    .unwrap()
            );
        }

        // Private owner's older entries MUST NOT be displaced by public cache churn.
        assert!(
            store
                .get_profile("owner", &priv_scope, priv_opts, 110)
                .unwrap()
                .is_some()
        );
        assert!(
            store
                .get_repo("owner", "secret-repo", &priv_scope, "sha-priv", 110)
                .unwrap()
                .is_some()
        );

        // Public pool stays strictly capped at 2 rows.
        assert!(
            store
                .get_profile("u1", &CacheScope::Public, opts, 110)
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .get_profile("u2", &CacheScope::Public, opts, 110)
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .get_profile("u3", &CacheScope::Public, opts, 110)
                .unwrap()
                .is_some()
        );
        assert!(
            store
                .get_profile("u4", &CacheScope::Public, opts, 110)
                .unwrap()
                .is_some()
        );

        // Single payload exceeding max_public_profile_bytes is rejected cleanly without evicting cache.
        let mut huge = sample_result("huge", "public");
        huge.profile.bio = Some("x".repeat(3000));
        let huge_lease = store.begin_scan("huge", &CacheScope::Public, opts);
        assert!(
            !store
                .set_profile_with_lease(&huge_lease, &huge, 120)
                .unwrap()
        );
        assert!(
            store
                .get_profile("u3", &CacheScope::Public, opts, 125)
                .unwrap()
                .is_some()
        );

        // Session lifecycle remains completely functional under full cache budget saturation.
        let sess = StoredSession {
            session_id: "budget_sess".to_string(),
            login: "alice".to_string(),
            avatar_url: String::new(),
            has_private_scope: false,
            access_token: "gho_ok".to_string(),
            expires_at: 5000,
        };
        store.save_session(&sess, 125).unwrap();
        assert!(store.get_session("budget_sess", 125).unwrap().is_some());
        store.delete_session("budget_sess").unwrap();
        assert!(store.get_session("budget_sess", 125).unwrap().is_none());
    }

    #[test]
    fn migrates_legacy_mode_zero_db_to_incremental_auto_vacuum_preserving_data() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("legacy.db");
        let db_str = db_path.to_str().unwrap();
        let now = Utc::now().timestamp();

        // Simulate a pre-existing database created with auto_vacuum = NONE (mode 0) and no generation column.
        {
            let raw = Connection::open(&db_path).unwrap();
            raw.execute_batch(
                "PRAGMA auto_vacuum = NONE;
                 CREATE TABLE profile_cache (
                   username_lower TEXT NOT NULL,
                   scope TEXT NOT NULL,
                   options_key TEXT NOT NULL,
                   payload_json TEXT NOT NULL,
                   scanned_at INTEGER NOT NULL,
                   PRIMARY KEY (username_lower, scope, options_key)
                 );
                 CREATE TABLE sessions (
                   session_id TEXT PRIMARY KEY,
                   login TEXT NOT NULL,
                   avatar_url TEXT NOT NULL,
                   has_private_scope INTEGER NOT NULL,
                   access_token TEXT NOT NULL,
                   expires_at INTEGER NOT NULL
                 );",
            )
            .unwrap();
            let opts = ScanOptions {
                include_private: false,
                include_forks: false,
                include_archived: false,
                limit: 30,
            };
            let payload = serde_json::to_string(&sample_result("legacy", "public")).unwrap();
            raw.execute(
                "INSERT INTO profile_cache VALUES ('legacy', 'public', ?1, ?2, ?3)",
                params![opts.options_key(), payload, now - 60],
            )
            .unwrap();
            raw.execute(
                "INSERT INTO profile_cache VALUES ('expired', 'public', ?1, ?2, ?3)",
                params![opts.options_key(), payload, now - 10_000],
            )
            .unwrap();
            raw.execute(
                "INSERT INTO sessions VALUES ('s1', 'alice', '', 0, 'tok', ?1)",
                params![now + 3600],
            )
            .unwrap();
            let mode: i64 = raw
                .query_row("PRAGMA auto_vacuum", [], |r| r.get(0))
                .unwrap();
            assert_eq!(mode, 0);
        }

        // Opening via CacheStore prunes expired rows first, then migrates auto_vacuum to mode 2
        // while preserving all valid cache and session rows.
        let store = CacheStore::open(db_str, 3600).unwrap();
        {
            let conn = store.conn.lock().unwrap();
            let mode: i64 = conn
                .query_row("PRAGMA auto_vacuum", [], |r| r.get(0))
                .unwrap();
            assert_eq!(mode, 2);

            // Assert directly on SQLite that startup pruning deleted the expired row
            // (independent of lookup-time TTL filtering in get_profile).
            let expired_rows: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM profile_cache WHERE username_lower = 'expired'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(expired_rows, 0);

            // Confirm partial indexes serve both public and private pool victim queries.
            let plan = |sql: &str| -> String {
                let mut stmt = conn.prepare(sql).unwrap();
                stmt.query_map([], |r| r.get::<_, String>(3))
                    .unwrap()
                    .filter_map(Result::ok)
                    .collect::<Vec<_>>()
                    .join(" | ")
            };
            let priv_prof_plan = plan(
                "EXPLAIN QUERY PLAN SELECT rowid, LENGTH(CAST(payload_json AS BLOB))
                 FROM profile_cache WHERE scope != 'public'
                 ORDER BY scanned_at ASC, generation ASC LIMIT 1",
            );
            assert!(
                priv_prof_plan.contains("idx_profile_cache_private_eviction"),
                "expected private profile partial index, got: {priv_prof_plan}"
            );
            let pub_prof_plan = plan(
                "EXPLAIN QUERY PLAN SELECT rowid, LENGTH(CAST(payload_json AS BLOB))
                 FROM profile_cache WHERE scope = 'public'
                 ORDER BY scanned_at ASC, generation ASC LIMIT 1",
            );
            assert!(
                pub_prof_plan.contains("idx_profile_cache_public_eviction"),
                "expected public profile partial index, got: {pub_prof_plan}"
            );
            let priv_repo_plan = plan(
                "EXPLAIN QUERY PLAN SELECT rowid, LENGTH(CAST(languages_json AS BLOB)) + LENGTH(CAST(technologies_json AS BLOB))
                 FROM repo_cache WHERE visibility_scope != 'public'
                 ORDER BY scanned_at ASC LIMIT 1",
            );
            assert!(
                priv_repo_plan.contains("idx_repo_cache_private_scanned_at"),
                "expected private repo partial index, got: {priv_repo_plan}"
            );
            let pub_repo_plan = plan(
                "EXPLAIN QUERY PLAN SELECT rowid, LENGTH(CAST(languages_json AS BLOB)) + LENGTH(CAST(technologies_json AS BLOB))
                 FROM repo_cache WHERE visibility_scope = 'public'
                 ORDER BY scanned_at ASC LIMIT 1",
            );
            assert!(
                pub_repo_plan.contains("idx_repo_cache_public_scanned_at"),
                "expected public repo partial index, got: {pub_repo_plan}"
            );
        }

        let opts = ScanOptions {
            include_private: false,
            include_forks: false,
            include_archived: false,
            limit: 30,
        };
        assert!(
            store
                .get_profile("legacy", &CacheScope::Public, opts, now)
                .unwrap()
                .is_some()
        );
        assert!(
            store
                .get_profile("expired", &CacheScope::Public, opts, now)
                .unwrap()
                .is_none()
        );
        assert!(store.get_session("s1", now).unwrap().is_some());
    }

    #[test]
    fn rebalances_all_four_cache_pools_on_startup_upgrade() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("rebalance.db");
        let db_str = db_path.to_str().unwrap();
        let now = Utc::now().timestamp();

        let opts_pub = ScanOptions {
            include_private: false,
            include_forks: false,
            include_archived: false,
            limit: 30,
        };
        let opts_priv = ScanOptions {
            include_private: true,
            include_forks: false,
            include_archived: false,
            limit: 30,
        };

        // Populate 4 non-expired rows in EACH of the 4 pools under default limits.
        {
            let store = CacheStore::open(db_str, 86_400).unwrap();
            for (idx, user) in ["p1", "p2", "p3", "p4"].iter().enumerate() {
                let ts = now - 400 + (idx as i64) * 50;
                let pub_lease = store.begin_scan(user, &CacheScope::Public, opts_pub);
                store
                    .set_profile_with_lease(&pub_lease, &sample_result(user, "public"), ts)
                    .unwrap();
                store
                    .set_repo_with_lease(
                        &pub_lease,
                        "repo",
                        "sha",
                        &CachedRepoScan {
                            languages: BTreeMap::from([("Rust".to_string(), 100)]),
                            technologies: vec!["axum".to_string()],
                        },
                        ts,
                    )
                    .unwrap();

                let priv_scope = CacheScope::PrivateOwner((*user).to_string());
                let priv_lease = store.begin_scan(user, &priv_scope, opts_priv);
                store
                    .set_profile_with_lease(&priv_lease, &sample_result(user, "private"), ts)
                    .unwrap();
                store
                    .set_repo_with_lease(
                        &priv_lease,
                        "secret",
                        "sha",
                        &CachedRepoScan {
                            languages: BTreeMap::from([("Rust".to_string(), 100)]),
                            technologies: vec!["axum".to_string()],
                        },
                        ts,
                    )
                    .unwrap();
            }
        }

        // Reopen with stricter limits (max 2 rows per pool) -> startup MUST trim all 4 pools immediately.
        let strict = CacheLimits {
            max_public_profile_rows: 2,
            max_public_profile_bytes: 1_000_000,
            max_private_profile_rows: 2,
            max_private_profile_bytes: 1_000_000,
            max_public_repo_rows: 2,
            max_public_repo_bytes: 1_000_000,
            max_private_repo_rows: 2,
            max_private_repo_bytes: 1_000_000,
            max_pat_sessions: 256,
        };
        let upgraded = CacheStore::open_with_limits(db_str, 86_400, strict).unwrap();

        for oldest in ["p1", "p2"] {
            assert!(
                upgraded
                    .get_profile(oldest, &CacheScope::Public, opts_pub, now)
                    .unwrap()
                    .is_none()
            );
            assert!(
                upgraded
                    .get_repo(oldest, "repo", &CacheScope::Public, "sha", now)
                    .unwrap()
                    .is_none()
            );
            let priv_scope = CacheScope::PrivateOwner(oldest.to_string());
            assert!(
                upgraded
                    .get_profile(oldest, &priv_scope, opts_priv, now)
                    .unwrap()
                    .is_none()
            );
            assert!(
                upgraded
                    .get_repo(oldest, "secret", &priv_scope, "sha", now)
                    .unwrap()
                    .is_none()
            );
        }
        for newest in ["p3", "p4"] {
            assert!(
                upgraded
                    .get_profile(newest, &CacheScope::Public, opts_pub, now)
                    .unwrap()
                    .is_some()
            );
            assert!(
                upgraded
                    .get_repo(newest, "repo", &CacheScope::Public, "sha", now)
                    .unwrap()
                    .is_some()
            );
            let priv_scope = CacheScope::PrivateOwner(newest.to_string());
            assert!(
                upgraded
                    .get_profile(newest, &priv_scope, opts_priv, now)
                    .unwrap()
                    .is_some()
            );
            assert!(
                upgraded
                    .get_repo(newest, "secret", &priv_scope, "sha", now)
                    .unwrap()
                    .is_some()
            );
        }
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
        let lease = store.begin_scan("alice", &CacheScope::Public, opts);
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

    #[test]
    fn pat_sessions_are_deduplicated_and_bounded_independently_of_oauth() {
        let limits = CacheLimits {
            max_pat_sessions: 2,
            ..CacheLimits::default()
        };
        let store = CacheStore::open_with_limits(":memory:", 3600, limits).unwrap();
        let now = 1_000;

        // OAuth session must never be touched or evicted by PAT writes.
        store
            .save_session(
                &StoredSession {
                    session_id: "oauth_alice".to_string(),
                    login: "alice".to_string(),
                    avatar_url: String::new(),
                    has_private_scope: true,
                    access_token: "gho_oauth".to_string(),
                    expires_at: now + 3600,
                },
                now,
            )
            .unwrap();

        // 1. Stale earlier attempt A arriving AFTER newer attempt B saved AND logged out MUST
        //    still be rejected even though B's row was already deleted!
        let lease_a = store.begin_pat_attempt();
        let lease_b = store.begin_pat_attempt();
        assert!(
            store
                .save_pat_session(
                    &lease_b,
                    &StoredSession {
                        session_id: "pat_alice_b".to_string(),
                        login: "alice".to_string(),
                        avatar_url: String::new(),
                        has_private_scope: false,
                        access_token: "ghp_two".to_string(),
                        expires_at: now + 200,
                    },
                    now,
                )
                .unwrap()
        );
        drop(lease_b);
        store.delete_session("pat_alice_b").unwrap();
        assert!(store.get_session("pat_alice_b", now).unwrap().is_none());

        assert!(
            !store
                .save_pat_session(
                    &lease_a,
                    &StoredSession {
                        session_id: "pat_alice_a".to_string(),
                        login: "Alice".to_string(),
                        avatar_url: String::new(),
                        has_private_scope: false,
                        access_token: "ghp_one".to_string(),
                        expires_at: now + 100,
                    },
                    now,
                )
                .unwrap()
        );
        drop(lease_a);
        assert!(store.get_session("pat_alice_a", now).unwrap().is_none());
        assert!(store.pat_fence.lock().unwrap().min_seq_by_login.is_empty());

        // 2. Reaching max_pat_sessions = 2 rejects a third distinct account with 503 instead
        //    of terminating another user's unexpired PAT session, while OAuth stays untouched,
        //    and PAT rows never enter the legacy OAuth `sessions` table.
        let lease_1 = store.begin_pat_attempt();
        let lease_2 = store.begin_pat_attempt();
        let lease_3 = store.begin_pat_attempt();
        assert!(
            store
                .save_pat_session(
                    &lease_1,
                    &StoredSession {
                        session_id: "pat_alice_live".to_string(),
                        login: "alice".to_string(),
                        avatar_url: String::new(),
                        has_private_scope: false,
                        access_token: "ghp_alice".to_string(),
                        expires_at: now + 300,
                    },
                    now,
                )
                .unwrap()
        );
        assert!(
            store
                .save_pat_session(
                    &lease_2,
                    &StoredSession {
                        session_id: "pat_bob".to_string(),
                        login: "bob".to_string(),
                        avatar_url: String::new(),
                        has_private_scope: false,
                        access_token: "ghp_bob".to_string(),
                        expires_at: now + 300,
                    },
                    now,
                )
                .unwrap()
        );
        assert!(matches!(
            store.save_pat_session(
                &lease_3,
                &StoredSession {
                    session_id: "pat_carol".to_string(),
                    login: "carol".to_string(),
                    avatar_url: String::new(),
                    has_private_scope: false,
                    access_token: "ghp_carol".to_string(),
                    expires_at: now + 400,
                },
                now,
            ),
            Err(AppError::ServiceUnavailable(_))
        ));
        drop(lease_1);
        drop(lease_2);
        drop(lease_3);

        assert!(store.get_session("pat_alice_live", now).unwrap().is_some());
        assert!(store.get_session("pat_bob", now).unwrap().is_some());
        assert!(store.get_session("pat_carol", now).unwrap().is_none());
        assert!(store.get_session("oauth_alice", now).unwrap().is_some());

        // Legacy `sessions` table holds strictly the 1 OAuth row (zero PAT rows visible on rollback).
        let legacy_sessions_count: i64 = store
            .conn
            .lock()
            .unwrap()
            .query_row("SELECT COUNT(*) FROM sessions", [], |r| r.get(0))
            .unwrap();
        assert_eq!(legacy_sessions_count, 1);

        // 3. Bulk purge_expired_sessions fences an in-flight attempt started before expiry
        //    identically to get_session.
        let lease_pre_expiry = store.begin_pat_attempt();
        assert_eq!(store.purge_expired_sessions(now + 350).unwrap(), 2);
        assert!(
            !store
                .save_pat_session(
                    &lease_pre_expiry,
                    &StoredSession {
                        session_id: "pat_alice_after_purge".to_string(),
                        login: "alice".to_string(),
                        avatar_url: String::new(),
                        has_private_scope: false,
                        access_token: "ghp_stale".to_string(),
                        expires_at: now + 900,
                    },
                    now + 351,
                )
                .unwrap()
        );
        drop(lease_pre_expiry);

        // 4. Startup cleans legacy PAT rows left in OAuth `sessions` by an intermediate dev schema.
        let tmp = tempfile::tempdir().unwrap();
        let legacy_db = tmp.path().join("legacy_pat_kind.db");
        let legacy_path = legacy_db.to_str().unwrap();
        {
            let raw = Connection::open(legacy_path).unwrap();
            let future = Utc::now().timestamp() + 3600;
            raw.execute_batch(
                "CREATE TABLE sessions (
                   session_id TEXT PRIMARY KEY,
                   login TEXT NOT NULL,
                   avatar_url TEXT NOT NULL,
                   has_private_scope INTEGER NOT NULL,
                   access_token TEXT NOT NULL,
                   expires_at INTEGER NOT NULL,
                   session_kind TEXT NOT NULL DEFAULT 'oauth'
                 );",
            )
            .unwrap();
            raw.execute(
                "INSERT INTO sessions VALUES ('oauth_keep', 'alice', '', 0, 'gho_1', ?1, 'oauth')",
                params![future],
            )
            .unwrap();
            raw.execute(
                "INSERT INTO sessions VALUES ('legacy_pat_drop', 'bob', '', 0, 'ghp_1', ?1, 'pat')",
                params![future],
            )
            .unwrap();
        }
        let cleaned = CacheStore::open(legacy_path, 3600).unwrap();
        let check_now = Utc::now().timestamp();
        assert!(
            cleaned
                .get_session("oauth_keep", check_now)
                .unwrap()
                .is_some()
        );
        assert!(
            cleaned
                .get_session("legacy_pat_drop", check_now)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn preserves_degraded_publication_order_after_eviction_without_blocking_full_upgrade() {
        let limits = CacheLimits {
            max_public_profile_rows: 1,
            ..CacheLimits::default()
        };
        let store = CacheStore::open_with_limits(":memory:", 3600, limits).unwrap();
        let opts = ScanOptions::canonical_badge();
        let now = 1_000;

        // 1. Start overlapping scans A (gen 1) and B (gen 2) for the same profile.
        let lease_a = store.begin_scan("alice", &CacheScope::Public, opts);
        let lease_b = store.begin_scan("alice", &CacheScope::Public, opts);
        assert!(lease_b.generation() > lease_a.generation());

        let mut deg_b = sample_result("alice", "public");
        deg_b.degraded = true;
        deg_b.scanned_at = 2_000;

        let mut deg_a = sample_result("alice", "public");
        deg_a.degraded = true;
        deg_a.scanned_at = 1_000;

        let mut deg_c = sample_result("carol", "public");
        deg_c.degraded = true;
        deg_c.scanned_at = 3_000;

        // 2. Publish B's degraded snapshot.
        assert!(
            store
                .set_profile_with_lease(&lease_b, &deg_b, now + 1)
                .unwrap()
        );

        // 3. Publish another user's degraded snapshot, evicting B from the 1-row degraded pool.
        let lease_c = store.begin_scan("carol", &CacheScope::Public, opts);
        assert!(
            store
                .set_profile_with_lease(&lease_c, &deg_c, now + 2)
                .unwrap()
        );
        assert!(
            store
                .get_profile("alice", &CacheScope::Public, opts, now + 2)
                .unwrap()
                .is_none()
        );

        // 4. Older degraded scan A MUST still be rejected despite B's eviction.
        assert!(
            !store
                .set_profile_with_lease(&lease_a, &deg_a, now + 3)
                .unwrap()
        );
        assert!(
            store
                .get_profile("alice", &CacheScope::Public, opts, now + 3)
                .unwrap()
                .is_none()
        );

        // 5. Older full scan A MUST STILL be allowed to publish and upgrade degraded state!
        let mut full_a = sample_result("alice", "public");
        full_a.degraded = false;
        assert!(
            store
                .set_profile_with_lease(&lease_a, &full_a, now + 4)
                .unwrap()
        );
        let published = store
            .get_profile("alice", &CacheScope::Public, opts, now + 4)
            .unwrap()
            .unwrap();
        assert!(!published.degraded);
    }
}
