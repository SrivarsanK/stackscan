use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use chrono::Utc;
use tokio::sync::{Semaphore, mpsc};

use crate::cache::{CacheScope, CacheStore, CachedRepoScan};
use crate::detector::{demo_profile_result, detect_technologies, select_manifest_paths};
use crate::error::AppError;
use crate::github::GitHubClient;
use crate::models::{GitHubRepoSummary, ProfileScanResult, ScanOptions, ScanSseEvent, ScannedRepo};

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

        let scan_started_ms = Utc::now().timestamp_millis();
        if bypass_repo_cache && matches!(scope, CacheScope::Public) {
            let _ = self
                .cache
                .invalidate_public_profiles(username, scan_started_ms);
        }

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
            };
            self.cache.set_profile_monotonic(
                username,
                &scope,
                options,
                &empty_result,
                scan_started_ms,
                store_now.timestamp(),
            )?;
            let _ = tx
                .send(ScanSseEvent::Done(Box::new(empty_result.clone())))
                .await;
            return Ok(empty_result);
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
            let repo_scope = if repo.private {
                scope.clone()
            } else {
                CacheScope::Public
            };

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

        let store_now = Utc::now();
        let final_result = ProfileScanResult {
            profile,
            languages: aggregated_langs,
            technologies: aggregated_techs,
            repos: scanned_repos,
            scanned_at: store_now.timestamp_millis(),
            scope: scope_label(&scope),
            demo: false,
        };

        // Public refresh already invalidated stale snapshots up front independently of completeness.
        // Only write a fresh snapshot when every repository completed without fetch errors.
        if !any_incomplete {
            self.cache.set_profile_monotonic(
                username,
                &scope,
                options,
                &final_result,
                scan_started_ms,
                store_now.timestamp(),
            )?;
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
    let tree_paths = match tree_res {
        Ok(paths) => paths,
        Err(err) => {
            fetch_error = Some(err.public_message());
            Vec::new()
        }
    };

    let manifest_paths = select_manifest_paths(&tree_paths);
    let mut manifests = BTreeMap::new();

    for path in manifest_paths {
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
            Err(err) => {
                if fetch_error.is_none() {
                    fetch_error = Some(err.public_message());
                }
            }
        }
    }

    let technologies = detect_technologies(&tree_paths, &manifests, &languages);

    // Only persist to repo cache when tree and manifest fetches completed cleanly.
    if fetch_error.is_none() {
        let store_ts = Utc::now().timestamp();
        let _ = cache.set_repo(
            owner,
            &repo.name,
            scope,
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

fn scope_label(scope: &CacheScope) -> String {
    match scope {
        CacheScope::Public => "public".to_string(),
        CacheScope::PrivateOwner(_) => "private".to_string(),
    }
}
