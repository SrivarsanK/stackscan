use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use chrono::Utc;
use sha2::{Digest, Sha256};
use tokio::sync::{Semaphore, mpsc};

use crate::cache::{CacheScope, CacheStore, CachedRepoScan, ScanLease};
use crate::detector::{
    demo_profile_result, detect_technologies, detect_technologies_from_metadata,
    select_manifest_paths,
};
use crate::error::AppError;
use crate::github::GitHubClient;
use crate::models::{
    GitHubRateLimit, GitHubRepoSummary, ProfileScanResult, ScanOptions, ScanSseEvent, ScannedRepo,
};

/// Minimum remaining GitHub core API calls kept in reserve before switching uncached
/// repositories to zero-cost metadata mode (primary language + repository topics).
pub const RATE_LIMIT_DEGRADE_THRESHOLD: u32 = 12;
const CALLS_FOR_LANG_AND_TREE: u32 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum CredentialKey {
    Anonymous,
    TokenHash([u8; 32]),
}

impl CredentialKey {
    fn from_token(token: Option<&str>) -> Self {
        match token {
            Some(tok) => {
                let digest = Sha256::digest(tok.as_bytes());
                let mut hash = [0u8; 32];
                hash.copy_from_slice(&digest);
                Self::TokenHash(hash)
            }
            None => Self::Anonymous,
        }
    }
}

struct SharedCredentialQuota {
    active_scans: usize,
    remaining: u32,
    in_flight_reserved: u32,
    reset: i64,
    initialized: bool,
}

/// Process-wide per-credential quota coordinator so overlapping scans sharing the same
/// anonymous/PAT/OAuth credential reserve against one shared budget without breaching headroom.
#[derive(Default)]
pub struct QuotaCoordinator {
    buckets: Mutex<HashMap<CredentialKey, SharedCredentialQuota>>,
}

impl QuotaCoordinator {
    fn begin_scan(
        self: &Arc<Self>,
        token: Option<&str>,
        sample: Option<GitHubRateLimit>,
        threshold: u32,
    ) -> SharedScanBudget {
        let key = CredentialKey::from_token(token);
        let mut map = self
            .buckets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = map.entry(key).or_insert(SharedCredentialQuota {
            active_scans: 0,
            remaining: u32::MAX,
            in_flight_reserved: 0,
            reset: 0,
            initialized: false,
        });
        entry.active_scans += 1;

        if let Some(rl) = sample {
            if !entry.initialized {
                entry.initialized = true;
                entry.reset = rl.reset;
                entry.remaining = rl.remaining.saturating_sub(entry.in_flight_reserved);
            } else if rl.reset > 0 && entry.reset > 0 && rl.reset < entry.reset {
                // Delayed sample from an older GitHub reset window: ignore completely so it
                // never reduces or overwrites the replenished window's balance.
            } else if rl.reset > 0 && entry.reset > 0 && rl.reset > entry.reset {
                // Newer GitHub core reset window: refresh remaining while preserving active reservations.
                entry.reset = rl.reset;
                entry.remaining = rl.remaining.saturating_sub(entry.in_flight_reserved);
            } else {
                // Same reset window (or unknown reset=0): never inflate remaining and never
                // discard outstanding reservations.
                let effective = rl.remaining.saturating_sub(entry.in_flight_reserved);
                entry.remaining = entry.remaining.min(effective);
                if rl.reset > entry.reset {
                    entry.reset = rl.reset;
                }
            }
        }

        SharedScanBudget {
            coordinator: Arc::clone(self),
            key,
            threshold,
            degraded: AtomicBool::new(false),
        }
    }

    fn release_reservation(&self, key: CredentialKey, cost: u32) {
        let mut map = self
            .buckets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(entry) = map.get_mut(&key) {
            entry.in_flight_reserved = entry.in_flight_reserved.saturating_sub(cost);
            if entry.active_scans == 0 && entry.in_flight_reserved == 0 {
                map.remove(&key);
            }
        }
    }
}

/// RAII reservation released automatically when an outbound GitHub HTTP batch completes or cancels.
struct QuotaReservation {
    coordinator: Arc<QuotaCoordinator>,
    key: CredentialKey,
    cost: u32,
}

impl Drop for QuotaReservation {
    fn drop(&mut self) {
        self.coordinator.release_reservation(self.key, self.cost);
    }
}

/// Per-scan handle into a credential's shared quota bucket.
struct SharedScanBudget {
    coordinator: Arc<QuotaCoordinator>,
    key: CredentialKey,
    threshold: u32,
    degraded: AtomicBool,
}

impl SharedScanBudget {
    fn is_low(&self) -> bool {
        self.remaining() <= self.threshold
    }

    fn is_degraded(&self) -> bool {
        self.degraded.load(Ordering::SeqCst)
    }

    fn remaining(&self) -> u32 {
        let map = self
            .coordinator
            .buckets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        map.get(&self.key).map_or(0, |e| e.remaining)
    }

    /// Marks this scan degraded and classifies the shared balance impact using the GitHub
    /// response's `X-RateLimit-Reset` metadata (never a stale reservation window): a failure
    /// from the current or newer window (or without reset metadata) zeroes the shared balance,
    /// while a genuinely delayed failure from an older reset window preserves the newer balance.
    fn mark_rate_limited(&self, response_reset: Option<i64>) {
        self.degraded.store(true, Ordering::SeqCst);
        let mut map = self
            .coordinator
            .buckets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(entry) = map.get_mut(&self.key) {
            let from_older_window = matches!(
                response_reset,
                Some(resp_reset) if resp_reset > 0 && entry.reset > 0 && resp_reset < entry.reset
            );
            if !from_older_window {
                entry.remaining = 0;
                if let Some(resp_reset) = response_reset
                    && resp_reset > entry.reset
                {
                    entry.reset = resp_reset;
                }
            }
        }
    }

    /// Atomically reserves `cost` API calls against the credential's shared headroom.
    /// Returns `None` and marks the scan degraded when reserving would breach `threshold`.
    fn try_reserve(&self, cost: u32) -> Option<QuotaReservation> {
        if self.is_degraded() {
            return None;
        }
        let mut map = self
            .coordinator
            .buckets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(entry) = map.get_mut(&self.key) else {
            self.degraded.store(true, Ordering::SeqCst);
            return None;
        };
        if entry.remaining <= self.threshold
            || entry.remaining.saturating_sub(cost) < self.threshold
        {
            self.degraded.store(true, Ordering::SeqCst);
            return None;
        }
        entry.remaining -= cost;
        entry.in_flight_reserved = entry.in_flight_reserved.saturating_add(cost);
        Some(QuotaReservation {
            coordinator: Arc::clone(&self.coordinator),
            key: self.key,
            cost,
        })
    }
}

impl Drop for SharedScanBudget {
    fn drop(&mut self) {
        let mut map = self
            .coordinator
            .buckets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(entry) = map.get_mut(&self.key) {
            entry.active_scans = entry.active_scans.saturating_sub(1);
            if entry.active_scans == 0 && entry.in_flight_reserved == 0 {
                map.remove(&self.key);
            }
        }
    }
}

pub struct ScanContext {
    pub github: Arc<dyn GitHubClient>,
    pub cache: Arc<CacheStore>,
    pub quota_coordinator: Arc<QuotaCoordinator>,
    pub max_concurrency: usize,
}

impl ScanContext {
    pub async fn run_profile_scan(
        &self,
        username: &str,
        options: ScanOptions,
        scope: CacheScope,
        token: Option<String>,
        bypass_repo_cache: bool,
        tx: mpsc::Sender<ScanSseEvent>,
    ) -> Result<ProfileScanResult, AppError> {
        if username.eq_ignore_ascii_case("demo") && !options.include_private {
            return self.run_demo_scan(options, &tx).await;
        }

        let lease = Arc::new(self.cache.begin_scan(username, &scope, options));

        let is_self_private = matches!(scope, CacheScope::PrivateOwner(_));
        let _ = tx
            .send(ScanSseEvent::Status {
                message: format!("Fetching GitHub profile for @{username}..."),
            })
            .await;

        let profile = self
            .github
            .get_user_profile(username, token.as_deref())
            .await?;

        let _ = tx
            .send(ScanSseEvent::Status {
                message: if is_self_private {
                    "Listing owner public and private repositories...".to_string()
                } else {
                    "Listing public repositories...".to_string()
                },
            })
            .await;

        let repos = self
            .github
            .get_user_repos(username, options, is_self_private, token.as_deref())
            .await?;

        let total_repos = repos.len();
        let _ = tx
            .send(ScanSseEvent::Start {
                profile: profile.clone(),
                total_repos,
            })
            .await;

        if total_repos == 0 {
            let store_now = Utc::now();
            let empty_result = ProfileScanResult {
                profile,
                languages: BTreeMap::new(),
                technologies: BTreeMap::new(),
                repos: Vec::new(),
                scanned_at: store_now.timestamp_millis(),
                scope: scope_label(&scope),
                demo: false,
                degraded: false,
                notice: None,
            };
            let _ =
                self.cache
                    .set_profile_with_lease(&lease, &empty_result, store_now.timestamp())?;
            let _ = tx
                .send(ScanSseEvent::Done(Box::new(empty_result.clone())))
                .await;
            return Ok(empty_result);
        }

        let initial_sample = self.github.get_rate_limit(token.as_deref()).await.ok();
        let budget = Arc::new(self.quota_coordinator.begin_scan(
            token.as_deref(),
            initial_sample,
            RATE_LIMIT_DEGRADE_THRESHOLD,
        ));
        if budget.is_low() {
            let _ = tx
                .send(ScanSseEvent::Status {
                    message: format!(
                        "GitHub API rate limit is low ({} remaining). Using fast metadata mode for uncached repos...",
                        budget.remaining()
                    ),
                })
                .await;
        }

        let semaphore = Arc::new(Semaphore::new(self.max_concurrency.max(1)));
        let completed = Arc::new(AtomicUsize::new(0));
        let mut handles = Vec::with_capacity(total_repos);

        for repo in repos {
            let sem = Arc::clone(&semaphore);
            let github = Arc::clone(&self.github);
            let cache = Arc::clone(&self.cache);
            let completed = Arc::clone(&completed);
            let tx_task = tx.clone();
            let owner = username.to_string();
            let token_task = token.clone();
            let repo_scope = scope.clone();
            let lease_task = Arc::clone(&lease);
            let budget_task = Arc::clone(&budget);

            let handle = tokio::spawn(async move {
                let Ok(_permit) = sem.acquire_owned().await else {
                    return ScannedRepo {
                        name: repo.name,
                        html_url: repo.html_url,
                        language: repo.language,
                        private: repo.private,
                        stargazers_count: repo.stargazers_count,
                        updated_at: repo.updated_at,
                        languages: BTreeMap::new(),
                        technologies: Vec::new(),
                        error: Some("scanner semaphore closed".to_string()),
                    };
                };

                let scanned = scan_single_repo(
                    github.as_ref(),
                    cache.as_ref(),
                    &owner,
                    &repo,
                    &repo_scope,
                    &lease_task,
                    &budget_task,
                    token_task.as_deref(),
                    bypass_repo_cache,
                    &tx_task,
                )
                .await;

                let current = completed.fetch_add(1, Ordering::SeqCst) + 1;
                let _ = tx_task
                    .send(ScanSseEvent::Progress {
                        current,
                        total: total_repos,
                        repo_name: scanned.name.clone(),
                        languages: scanned.languages.clone(),
                        technologies: scanned.technologies.clone(),
                    })
                    .await;

                scanned
            });

            handles.push(handle);
        }

        let mut scanned_repos = Vec::with_capacity(total_repos);
        let mut any_incomplete = false;
        for handle in handles {
            match handle.await {
                Ok(repo_result) => {
                    if repo_result.error.is_some() {
                        any_incomplete = true;
                    }
                    scanned_repos.push(repo_result);
                }
                Err(_) => {
                    any_incomplete = true;
                }
            }
        }

        let _ = tx
            .send(ScanSseEvent::Status {
                message: "Aggregating detected technologies...".to_string(),
            })
            .await;

        let mut aggregated_langs: BTreeMap<String, u64> = BTreeMap::new();
        let mut aggregated_techs: BTreeMap<String, u64> = BTreeMap::new();

        for repo in &scanned_repos {
            for (lang, bytes) in &repo.languages {
                *aggregated_langs.entry(lang.clone()).or_insert(0) += *bytes;
            }
            for tech in &repo.technologies {
                *aggregated_techs.entry(tech.clone()).or_insert(0) += 1;
            }
        }

        let degraded = budget.is_degraded();
        let notice = degraded.then(|| {
            "GitHub API rate limit was nearly reached, so uncached repositories used fast metadata mode (languages and topics). Sign in with GitHub for a full deep manifest scan at 5,000 req/hr.".to_string()
        });

        let store_now = Utc::now();
        let final_result = ProfileScanResult {
            profile,
            languages: aggregated_langs,
            technologies: aggregated_techs,
            repos: scanned_repos,
            scanned_at: store_now.timestamp_millis(),
            scope: scope_label(&scope),
            demo: false,
            degraded,
            notice,
        };

        // Only publish the requested variant when every repository completed without fetch errors.
        // Older scans or scans superseded by an owner withdrawal are fenced by `lease`.
        // Degraded metadata snapshots are cached with a short TTL and never overwrite full scans.
        if !any_incomplete {
            let _ =
                self.cache
                    .set_profile_with_lease(&lease, &final_result, store_now.timestamp())?;
        }

        let _ = tx
            .send(ScanSseEvent::Done(Box::new(final_result.clone())))
            .await;

        Ok(final_result)
    }

    async fn run_demo_scan(
        &self,
        options: ScanOptions,
        tx: &mpsc::Sender<ScanSseEvent>,
    ) -> Result<ProfileScanResult, AppError> {
        let store_now = Utc::now();
        let demo = demo_profile_result(store_now.timestamp_millis());
        let _ = tx
            .send(ScanSseEvent::Status {
                message: "Loading built-in StackScan demo profile...".to_string(),
            })
            .await;
        let _ = tx
            .send(ScanSseEvent::Start {
                profile: demo.profile.clone(),
                total_repos: demo.repos.len(),
            })
            .await;

        for (idx, repo) in demo.repos.iter().enumerate() {
            let _ = tx
                .send(ScanSseEvent::Progress {
                    current: idx + 1,
                    total: demo.repos.len(),
                    repo_name: repo.name.clone(),
                    languages: repo.languages.clone(),
                    technologies: repo.technologies.clone(),
                })
                .await;
        }

        self.cache.set_profile(
            "demo",
            &CacheScope::Public,
            options,
            &demo,
            store_now.timestamp(),
        )?;
        let _ = tx.send(ScanSseEvent::Done(Box::new(demo.clone()))).await;
        Ok(demo)
    }
}

#[allow(clippy::too_many_arguments)]
async fn scan_single_repo(
    github: &dyn GitHubClient,
    cache: &CacheStore,
    owner: &str,
    repo: &GitHubRepoSummary,
    scope: &CacheScope,
    lease: &ScanLease,
    budget: &SharedScanBudget,
    token: Option<&str>,
    bypass_repo_cache: bool,
    tx: &mpsc::Sender<ScanSseEvent>,
) -> ScannedRepo {
    let cache_ref = repo.pushed_at.as_deref().unwrap_or(&repo.updated_at);

    if !bypass_repo_cache
        && let Ok(Some(cached)) =
            cache.get_repo(owner, &repo.name, scope, cache_ref, Utc::now().timestamp())
    {
        return ScannedRepo {
            name: repo.name.clone(),
            html_url: repo.html_url.clone(),
            language: repo.language.clone(),
            private: repo.private,
            stargazers_count: repo.stargazers_count,
            updated_at: repo.updated_at.clone(),
            languages: cached.languages,
            technologies: cached.technologies,
            error: None,
        };
    }

    let Some(lang_tree_reservation) = budget.try_reserve(CALLS_FOR_LANG_AND_TREE) else {
        let _ = tx
            .send(ScanSseEvent::Status {
                message: format!("Scanning {} (fast metadata mode)...", repo.name),
            })
            .await;
        return metadata_only_repo_scan(repo, None);
    };

    let _ = tx
        .send(ScanSseEvent::Status {
            message: format!("Scanning {}...", repo.name),
        })
        .await;

    let (langs_res, tree_res) = tokio::join!(
        github.get_repo_languages(owner, &repo.name, token),
        github.get_repo_tree_paths(owner, &repo.name, &repo.default_branch, token),
    );
    drop(lang_tree_reservation);

    let languages = match langs_res {
        Ok(l) => l,
        Err(AppError::RateLimited { reset, .. }) => {
            budget.mark_rate_limited(reset);
            let mut degraded_repo = metadata_only_repo_scan(repo, None);
            // Never mask an independent non-rate-limit error (e.g. 403 permission denial)
            // returned by the concurrent tree request as a quota-only degraded scan.
            if let Err(tree_err) = tree_res {
                match tree_err {
                    AppError::RateLimited {
                        reset: tree_reset, ..
                    } => {
                        budget.mark_rate_limited(tree_reset);
                    }
                    other => {
                        degraded_repo.error = Some(other.public_message());
                    }
                }
            }
            return degraded_repo;
        }
        Err(err) => {
            if let Err(AppError::RateLimited { reset, .. }) = &tree_res {
                budget.mark_rate_limited(*reset);
                let mut degraded_repo = metadata_only_repo_scan(repo, None);
                degraded_repo.error = Some(err.public_message());
                return degraded_repo;
            }
            return ScannedRepo {
                name: repo.name.clone(),
                html_url: repo.html_url.clone(),
                language: repo.language.clone(),
                private: repo.private,
                stargazers_count: repo.stargazers_count,
                updated_at: repo.updated_at.clone(),
                languages: BTreeMap::new(),
                technologies: Vec::new(),
                error: Some(err.public_message()),
            };
        }
    };

    let mut fetch_error: Option<String> = None;
    let mut repo_degraded = false;
    let tree_paths = match tree_res {
        Ok(paths) => paths,
        Err(AppError::RateLimited { reset, .. }) => {
            budget.mark_rate_limited(reset);
            return metadata_only_repo_scan(repo, Some(languages));
        }
        Err(err) => {
            fetch_error = Some(err.public_message());
            Vec::new()
        }
    };

    let manifest_paths = select_manifest_paths(&tree_paths);
    let mut manifests = BTreeMap::new();

    for path in manifest_paths {
        let Some(manifest_reservation) = budget.try_reserve(1) else {
            repo_degraded = true;
            break;
        };
        let manifest_res = github
            .get_manifest_text(owner, &repo.name, &path, token)
            .await;
        drop(manifest_reservation);
        match manifest_res {
            Ok(Some(text)) => {
                manifests.insert(path, text);
            }
            Ok(None) => {
                // Intentionally skipped (missing, binary, or above MAX_MANIFEST_BYTES)
            }
            Err(AppError::RateLimited { reset, .. }) => {
                budget.mark_rate_limited(reset);
                repo_degraded = true;
                break;
            }
            Err(err) => {
                if fetch_error.is_none() {
                    fetch_error = Some(err.public_message());
                }
            }
        }
    }

    // Full scans strictly report technologies detected from repository tree, manifests, and
    // measured languages; degraded repos also merge metadata/topic signals for consistency
    // with metadata-only fallback (and are never written to repo_cache).
    let mut tech_set: BTreeSet<String> = detect_technologies(&tree_paths, &manifests, &languages)
        .into_iter()
        .collect();
    if repo_degraded {
        tech_set.extend(detect_technologies_from_metadata(
            repo.language.as_deref(),
            &repo.topics,
        ));
    }
    let technologies: Vec<String> = tech_set.into_iter().collect();

    if fetch_error.is_none() && !repo_degraded {
        let store_ts = Utc::now().timestamp();
        let _ = cache.set_repo_with_lease(
            lease,
            &repo.name,
            cache_ref,
            &CachedRepoScan {
                languages: languages.clone(),
                technologies: technologies.clone(),
            },
            store_ts,
        );
    }

    ScannedRepo {
        name: repo.name.clone(),
        html_url: repo.html_url.clone(),
        language: repo.language.clone(),
        private: repo.private,
        stargazers_count: repo.stargazers_count,
        updated_at: repo.updated_at.clone(),
        languages,
        technologies,
        error: fetch_error,
    }
}

fn metadata_only_repo_scan(
    repo: &GitHubRepoSummary,
    fetched_languages: Option<BTreeMap<String, u64>>,
) -> ScannedRepo {
    // Never invent synthetic byte counts for unmeasured repositories; keep `languages` strictly
    // measured GitHub byte totals while preserving primary-language presence via `repo.language`
    // and normalized technology slugs.
    let languages = fetched_languages.unwrap_or_default();

    let mut tech_set: BTreeSet<String> =
        detect_technologies_from_metadata(repo.language.as_deref(), &repo.topics)
            .into_iter()
            .collect();
    for tech in detect_technologies(&[], &BTreeMap::new(), &languages) {
        tech_set.insert(tech);
    }

    ScannedRepo {
        name: repo.name.clone(),
        html_url: repo.html_url.clone(),
        language: repo.language.clone(),
        private: repo.private,
        stargazers_count: repo.stargazers_count,
        updated_at: repo.updated_at.clone(),
        languages,
        technologies: tech_set.into_iter().collect(),
        error: None,
    }
}

fn scope_label(scope: &CacheScope) -> String {
    match scope {
        CacheScope::Public => "public".to_string(),
        CacheScope::PrivateOwner(_) => "private".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overlapping_scans_share_credential_quota_without_discarding_inflight_reservations() {
        let coord = Arc::new(QuotaCoordinator::default());
        let sample = GitHubRateLimit {
            limit: 60,
            remaining: 16,
            reset: 50_000,
        };

        // Scan 1 starts with 16 remaining (4 calls above threshold 12) and reserves 2 calls.
        let scan_a = coord.begin_scan(Some("ghp_shared"), Some(sample), 12);
        let res_a = scan_a.try_reserve(2).expect("first 2 calls fit above 12");
        assert_eq!(scan_a.remaining(), 14);

        // Scan 2 starts concurrently for the SAME credential while GitHub still reports 16;
        // coordinator must preserve Scan 1's 2 in-flight reservations instead of resetting to 16.
        let scan_b = coord.begin_scan(Some("ghp_shared"), Some(sample), 12);
        assert_eq!(scan_b.remaining(), 14);
        let res_b = scan_b
            .try_reserve(2)
            .expect("remaining 2 calls reach threshold 12");
        assert_eq!(scan_b.remaining(), 12);

        // Any further reservation from either scan must now be rejected (headroom protected at 12).
        assert!(scan_a.try_reserve(1).is_none());
        assert!(scan_b.try_reserve(1).is_none());
        assert!(scan_a.is_degraded());
        assert!(scan_b.is_degraded());

        // Different credential has an independent quota bucket.
        let other = coord.begin_scan(Some("ghp_other"), Some(sample), 12);
        assert_eq!(other.remaining(), 16);
        assert!(other.try_reserve(2).is_some());

        drop(res_a);
        drop(res_b);
        drop(scan_a);
        drop(scan_b);
        drop(other);
        assert!(coord.buckets.lock().unwrap().is_empty());

        // Delayed pre-reset sample and late old-window rate-limit failure must NOT degrade
        // a newer replenished quota window, while a request reserved in R1 whose response
        // actually executed and rate-limited in R2 MUST zero R2!
        let old_scan = coord.begin_scan(
            Some("ghp_rollover"),
            Some(GitHubRateLimit {
                limit: 60,
                remaining: 15,
                reset: 50_000,
            }),
            12,
        );
        let old_res = old_scan.try_reserve(2).expect("old window allows 2");

        // Newer window arrives with 50 remaining (reset = 60_000), preserving 2 in-flight.
        let new_scan = coord.begin_scan(
            Some("ghp_rollover"),
            Some(GitHubRateLimit {
                limit: 60,
                remaining: 50,
                reset: 60_000,
            }),
            12,
        );
        assert_eq!(new_scan.remaining(), 48);
        drop(old_res);

        // Delayed sample from old window (reset = 50_000, remaining = 0) must be ignored.
        let delayed_scan = coord.begin_scan(
            Some("ghp_rollover"),
            Some(GitHubRateLimit {
                limit: 60,
                remaining: 0,
                reset: 50_000,
            }),
            12,
        );
        assert_eq!(new_scan.remaining(), 48);

        // Late rate-limit response tagged with old window (Some(50_000)) preserves R2 balance.
        old_scan.mark_rate_limited(Some(50_000));
        assert_eq!(new_scan.remaining(), 48);
        assert!(new_scan.try_reserve(2).is_some());

        // Request reserved in R1 whose HTTP response executed in R2 (Some(60_000)) zeroes R2!
        old_scan.mark_rate_limited(Some(60_000));
        assert_eq!(new_scan.remaining(), 0);
        drop(delayed_scan);
        drop(new_scan);
        drop(old_scan);
        assert!(coord.buckets.lock().unwrap().is_empty());
    }
}
