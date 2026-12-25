use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

use chrono::Utc;
use tokio::sync::{Semaphore, mpsc};

use crate::cache::{CacheScope, CacheStore, CachedRepoScan, ScanLease};
use crate::detector::{
    demo_profile_result, detect_from_topics, detect_technologies,
    detect_technologies_from_metadata, select_manifest_paths,
};
use crate::error::AppError;
use crate::github::GitHubClient;
use crate::models::{GitHubRepoSummary, ProfileScanResult, ScanOptions, ScanSseEvent, ScannedRepo};

/// Minimum remaining GitHub core API calls kept in reserve before switching uncached
/// repositories to zero-cost metadata mode (primary language + repository topics).
pub const RATE_LIMIT_DEGRADE_THRESHOLD: u32 = 12;
const CALLS_FOR_LANG_AND_TREE: u32 = 2;

/// Coordinates GitHub core rate-limit headroom across concurrent repository scan tasks.
struct ScanBudget {
    remaining: AtomicU32,
    threshold: u32,
    degraded: AtomicBool,
}

impl ScanBudget {
    fn new(initial_remaining: u32, threshold: u32) -> Self {
        Self {
            remaining: AtomicU32::new(initial_remaining),
            threshold,
            degraded: AtomicBool::new(false),
        }
    }

    fn is_low(&self) -> bool {
        self.remaining.load(Ordering::SeqCst) <= self.threshold
    }

    fn is_degraded(&self) -> bool {
        self.degraded.load(Ordering::SeqCst)
    }

    fn remaining(&self) -> u32 {
        self.remaining.load(Ordering::SeqCst)
    }

    fn mark_degraded(&self) {
        self.degraded.store(true, Ordering::SeqCst);
    }

    /// Atomically reserves `cost` API calls if doing so keeps headroom above `threshold`.
    /// Returns `false` and marks the scan degraded when the reserve would be breached.
    fn try_reserve(&self, cost: u32) -> bool {
        if self.is_degraded() {
            return false;
        }
        let mut current = self.remaining.load(Ordering::SeqCst);
        loop {
            if current <= self.threshold || current.saturating_sub(cost) < self.threshold {
                self.mark_degraded();
                return false;
            }
            let next = current - cost;
            match self
                .remaining
                .compare_exchange(current, next, Ordering::SeqCst, Ordering::SeqCst)
            {
                Ok(_) => return true,
                Err(observed) => current = observed,
            }
        }
    }
}

pub struct ScanContext {
    pub github: Arc<dyn GitHubClient>,
    pub cache: Arc<CacheStore>,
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

        let initial_remaining = match self.github.get_rate_limit(token.as_deref()).await {
            Ok(rl) => rl.remaining,
            Err(_) => u32::MAX,
        };
        let budget = Arc::new(ScanBudget::new(
            initial_remaining,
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
    budget: &ScanBudget,
    token: Option<&str>,
    bypass_repo_cache: bool,
    tx: &mpsc::Sender<ScanSseEvent>,
) -> ScannedRepo {
    let cache_ref = repo.pushed_at.as_deref().unwrap_or(&repo.updated_at);

    if !bypass_repo_cache
        && let Ok(Some(cached)) =
            cache.get_repo(owner, &repo.name, scope, cache_ref, Utc::now().timestamp())
    {
        let technologies = merge_topic_technologies(&cached.technologies, &repo.topics);
        return ScannedRepo {
            name: repo.name.clone(),
            html_url: repo.html_url.clone(),
            language: repo.language.clone(),
            private: repo.private,
            stargazers_count: repo.stargazers_count,
            updated_at: repo.updated_at.clone(),
            languages: cached.languages,
            technologies,
            error: None,
        };
    }

    if !budget.try_reserve(CALLS_FOR_LANG_AND_TREE) {
        let _ = tx
            .send(ScanSseEvent::Status {
                message: format!("Scanning {} (fast metadata mode)...", repo.name),
            })
            .await;
        return metadata_only_repo_scan(repo, None);
    }

    let _ = tx
        .send(ScanSseEvent::Status {
            message: format!("Scanning {}...", repo.name),
        })
        .await;

    let (langs_res, tree_res) = tokio::join!(
        github.get_repo_languages(owner, &repo.name, token),
        github.get_repo_tree_paths(owner, &repo.name, &repo.default_branch, token),
    );

    let languages = match langs_res {
        Ok(l) => l,
        Err(AppError::RateLimited(_)) => {
            budget.mark_degraded();
            let mut degraded_repo = metadata_only_repo_scan(repo, None);
            // Never mask an independent non-rate-limit error (e.g. 403 permission denial)
            // returned by the concurrent tree request as a quota-only degraded scan.
            if let Err(tree_err) = tree_res
                && !matches!(tree_err, AppError::RateLimited(_))
            {
                degraded_repo.error = Some(tree_err.public_message());
            }
            return degraded_repo;
        }
        Err(err) => {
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
        Err(AppError::RateLimited(_)) => {
            budget.mark_degraded();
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
        if !budget.try_reserve(1) {
            repo_degraded = true;
            break;
        }
        match github
            .get_manifest_text(owner, &repo.name, &path, token)
            .await
        {
            Ok(Some(text)) => {
                manifests.insert(path, text);
            }
            Ok(None) => {
                // Intentionally skipped (missing, binary, or above MAX_MANIFEST_BYTES)
            }
            Err(AppError::RateLimited(_)) => {
                budget.mark_degraded();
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

    let file_technologies = detect_technologies(&tree_paths, &manifests, &languages);

    // Cache only file/manifest/language-derived technologies (keyed by pushed_at), then merge
    // live GitHub topics on return so topic edits without a git push never serve stale tags.
    if fetch_error.is_none() && !repo_degraded {
        let store_ts = Utc::now().timestamp();
        let _ = cache.set_repo_with_lease(
            lease,
            &repo.name,
            cache_ref,
            &CachedRepoScan {
                languages: languages.clone(),
                technologies: file_technologies.clone(),
            },
            store_ts,
        );
    }

    let technologies = merge_topic_technologies(&file_technologies, &repo.topics);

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

fn merge_topic_technologies(base_technologies: &[String], topics: &[String]) -> Vec<String> {
    let mut tech_set: BTreeSet<String> = base_technologies.iter().cloned().collect();
    detect_from_topics(topics, &mut tech_set);
    tech_set.into_iter().collect()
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
