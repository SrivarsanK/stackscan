import { gsap } from 'gsap';
import {
  formatResetCountdown,
  getAuthState,
  getRateLimitState,
  refreshRateLimit,
  renderAuthActionGroup,
} from './auth-ui';
import {
  PURE_LANGUAGES,
  buildProfileUrl,
  getSkillIconId,
  getTechCategory,
  getTechRole,
  type TechRole,
} from './tech-meta';

export interface GitHubProfile {
  login: string;
  name: string | null;
  avatar_url: string;
  bio: string | null;
  public_repos: number;
  html_url: string;
}

export interface ScannedRepo {
  name: string;
  html_url: string;
  language: string | null;
  private: boolean;
  stargazers_count: number;
  updated_at: string;
  languages: Record<string, number>;
  technologies: string[];
  error?: string;
}

export interface ProfileScanResult {
  profile: GitHubProfile;
  languages: Record<string, number>;
  technologies: Record<string, number>;
  repos: ScannedRepo[];
  scannedAt: number;
  scope: string;
  demo: boolean;
  degraded?: boolean;
  notice?: string;
}

const USERNAME_RE = /^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,37}[a-zA-Z0-9])?$/;

function safeHttpsUrl(raw: string): string | null {
  try {
    const parsed = new URL(raw);
    return parsed.protocol === 'https:' ? parsed.toString() : null;
  } catch {
    return null;
  }
}

function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  className?: string,
  text?: string
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function createSkillIcon(tech: string, className: string): HTMLImageElement {
  const img = document.createElement('img');
  img.src = `https://skillicons.dev/icons?i=${encodeURIComponent(getSkillIconId(tech))}&theme=dark`;
  img.alt = tech;
  img.className = className;
  img.loading = 'lazy';
  img.addEventListener('error', () => {
    img.style.display = 'none';
  });
  return img;
}

export function initProfilePage(): void {
  const loaderView = document.getElementById('loader-view');
  const dashboardView = document.getElementById('dashboard-view');
  const loaderHeading = document.getElementById('loader-heading');
  const statusLogs = document.getElementById('status-logs');
  const progressSection = document.getElementById('progress-section');
  const progressBar = document.getElementById('progress-bar');
  const progressText = document.getElementById('progress-text');
  const progressFraction = document.getElementById('progress-fraction');
  const errorCard = document.getElementById('error-card');
  const errorTitle = document.getElementById('error-title');
  const errorDesc = document.getElementById('error-desc');
  const errorActions = document.getElementById('error-actions');

  if (!loaderView || !dashboardView) return;

  const currentUrl = new URL(window.location.href);
  const pathSegment = decodeURIComponent(currentUrl.pathname.replace(/^\/+|\/+$/g, ''));
  const username =
    pathSegment === 'profile' || pathSegment === ''
      ? (currentUrl.searchParams.get('username') ?? '').trim()
      : pathSegment;

  if (!USERNAME_RE.test(username)) {
    showError('Invalid username', 'GitHub usernames must be 1-39 alphanumeric characters or hyphens.');
    return;
  }

  document.title = `${username} | StackScan Tech Profile`;
  if (loaderHeading) loaderHeading.textContent = `Scanning @${username}`;

  const queryParams = new URLSearchParams();
  const includePrivate = currentUrl.searchParams.get('private') === 'true';
  const includeForks = currentUrl.searchParams.get('forks') === 'true';
  const includeArchived = currentUrl.searchParams.get('archived') === 'true';
  const refresh = currentUrl.searchParams.get('refresh') === 'true';
  const rawLimit = currentUrl.searchParams.get('limit');
  const limit = rawLimit
    ? Math.min(50, Math.max(1, Number.parseInt(rawLimit, 10) || 30))
    : 30;

  if (includePrivate) queryParams.set('private', 'true');
  if (includeForks) queryParams.set('forks', 'true');
  if (includeArchived) queryParams.set('archived', 'true');
  if (limit !== 30) queryParams.set('limit', String(limit));

  function addLog(text: string, type: 'info' | 'danger' = 'info'): void {
    if (!statusLogs) return;
    const line = el('div', `log-line ${type}`, `[${new Date().toLocaleTimeString()}] ${text}`);
    statusLogs.appendChild(line);
    statusLogs.scrollTop = statusLogs.scrollHeight;
  }

  function showError(
    title: string,
    message: string,
    options?: { authStatus?: number; isRateLimited?: boolean }
  ): void {
    if (!errorCard || !errorTitle || !errorDesc || !errorActions) return;
    const isRateLimited =
      Boolean(options?.isRateLimited) || message.toLowerCase().includes('rate limit');
    const authStatus = options?.authStatus;
    const returnPath = buildProfileUrl(username, queryParams);

    errorCard.style.display = 'flex';
    const spinner = loaderView?.querySelector('.spinner') as HTMLElement | null;
    if (spinner) spinner.style.display = 'none';
    if (loaderHeading) loaderHeading.textContent = title;
    errorTitle.textContent = title;

    const rl = getRateLimitState();
    const applyDesc = (resetUnix?: number): void => {
      const countdown = isRateLimited && resetUnix ? formatResetCountdown(resetUnix) : '';
      errorDesc.textContent = countdown ? `${message} (${countdown})` : message;
    };
    applyDesc(rl?.reset);
    if (isRateLimited) {
      window.addEventListener(
        'stackscan:rate-limit',
        (ev: Event) => {
          const detail = (ev as CustomEvent<{ reset?: number }>).detail;
          applyDesc(detail?.reset);
        },
        { once: true }
      );
    }

    const renderActions = (): void => {
      errorActions.textContent = '';

      if (authStatus === 401 || authStatus === 403) {
        const auth = getAuthState();
        if (auth?.oauth_enabled) {
          const loginLink = el('a', 'btn btn-primary', 'Login with Private Scope');
          loginLink.href = `/api/auth/login?private=true&return_to=${encodeURIComponent(returnPath)}`;
          errorActions.appendChild(loginLink);
        }

        const publicParams = new URLSearchParams(queryParams);
        publicParams.delete('private');
        const publicLink = el('a', 'btn btn-secondary', 'Scan Public Only');
        publicLink.href = buildProfileUrl(username, publicParams);
        errorActions.appendChild(publicLink);

        if (!auth?.oauth_enabled && !auth?.authenticated) {
          renderAuthActionGroup(errorActions, {
            returnTo: buildProfileUrl(username, publicParams),
            primaryLabel: 'Sign in with GitHub (5,000 req/hr)',
            reason:
              'Private repository scans require GitHub OAuth on the server. You can still connect a read-only token for 5,000 req/hr public scans.',
            autoReloadWithRefresh: false,
          });
        }
        return;
      }

      if (isRateLimited) {
        const auth = getAuthState();
        if (auth?.authenticated) {
          const retryBtn = el('button', 'btn btn-primary', 'Retry');
          retryBtn.type = 'button';
          retryBtn.addEventListener('click', () => {
            window.location.reload();
          });
          errorActions.appendChild(retryBtn);

          renderAuthActionGroup(errorActions, {
            returnTo: returnPath,
            primaryLabel: 'Switch GitHub Token',
            reason:
              'Your current session hit a GitHub API rate limit. Wait for reset or connect another read-only token.',
            autoReloadWithRefresh: true,
          });
        } else {
          renderAuthActionGroup(errorActions, {
            returnTo: returnPath,
            reason:
              'Anonymous scans share a 60 req/hr GitHub IP limit. Sign in with GitHub to unlock 5,000 req/hr and rescan this profile immediately.',
            autoReloadWithRefresh: true,
          });

          const retryBtn = el('button', 'btn btn-secondary', 'Retry');
          retryBtn.type = 'button';
          retryBtn.addEventListener('click', () => {
            window.location.reload();
          });
          errorActions.appendChild(retryBtn);
        }

        const demoLink = el('a', 'btn btn-secondary', 'Try Live Demo');
        demoLink.href = '/demo';
        errorActions.appendChild(demoLink);
        return;
      }

      const homeLink = el('a', 'btn btn-secondary', 'Go back');
      homeLink.href = '/';
      errorActions.appendChild(homeLink);
    };

    renderActions();
    if ((isRateLimited || authStatus === 401 || authStatus === 403) && !getAuthState()) {
      window.addEventListener('stackscan:auth', () => renderActions(), { once: true });
    }
  }

  function renderDashboard(data: ProfileScanResult): void {
    loaderView!.style.display = 'none';
    dashboardView!.style.display = 'block';
    dashboardView!.textContent = '';

    // Clean only the `refresh` flag while preserving private/forks/archived/limit params!
    if (refresh) {
      const cleanUrl = new URL(window.location.href);
      cleanUrl.searchParams.delete('refresh');
      window.history.replaceState({}, '', `${cleanUrl.pathname}${cleanUrl.search}`);
    }

    const root = el('div', 'dashboard animate-fade-in');
    const sortedTechs = Object.entries(data.technologies).sort(
      (a, b) => b[1] - a[1] || a[0].localeCompare(b[0])
    );

    const privateCount = data.repos.filter((r) => r.private).length;
    const publicCount = data.repos.length - privateCount;

    // 1. Header
    const header = el('header', 'dashboard-header glass');
    const headerProfile = el('div', 'header-profile');

    const safeAvatar = safeHttpsUrl(data.profile.avatar_url);
    if (safeAvatar) {
      const avatar = el('img', 'profile-avatar');
      avatar.src = safeAvatar;
      avatar.alt = data.profile.login;
      headerProfile.appendChild(avatar);
    } else {
      const initials = (data.profile.name ?? data.profile.login).slice(0, 2).toUpperCase();
      headerProfile.appendChild(el('div', 'profile-avatar initials', initials));
    }

    const profileDetails = el('div', 'profile-details');
    profileDetails.appendChild(el('h2', undefined, data.profile.name || data.profile.login));

    const metaRow = el('div', 'profile-meta-row');
    const ghLink = el('a', 'github-profile-link', `@${data.profile.login}`);
    ghLink.href = safeHttpsUrl(data.profile.html_url) ?? `https://github.com/${encodeURIComponent(data.profile.login)}`;
    ghLink.target = '_blank';
    ghLink.rel = 'noreferrer';
    metaRow.appendChild(ghLink);

    metaRow.appendChild(el('span', 'meta-dot'));
    const repoCountText =
      privateCount > 0
        ? `${data.repos.length} repositories (${privateCount} private, ${publicCount} public)`
        : `${data.repos.length} public repositories`;
    metaRow.appendChild(el('span', undefined, repoCountText));

    metaRow.appendChild(el('span', 'meta-dot'));
    metaRow.appendChild(
      el('span', undefined, `Scanned ${new Date(data.scannedAt).toLocaleDateString()}`)
    );

    if (data.demo) {
      metaRow.appendChild(el('span', 'meta-dot'));
      metaRow.appendChild(el('span', 'demo-chip', 'OFFLINE DEMO'));
    }

    profileDetails.appendChild(metaRow);
    headerProfile.appendChild(profileDetails);
    header.appendChild(headerProfile);

    const actions = el('div', 'header-actions');

    const mdSummary = [
      `### GitHub StackScan: ${data.profile.name || data.profile.login}`,
      `**Repos Scanned:** ${repoCountText}`,
      '',
      '#### Top Technologies',
      ...sortedTechs
        .slice(0, 8)
        .map(([tech, count]) => `- **${tech}** (${count} repo${count === 1 ? '' : 's'})`),
      '',
      `[![StackScan Badge](${window.location.origin}/api/badge/${encodeURIComponent(data.profile.login)}.svg)](${window.location.origin}${buildProfileUrl(data.profile.login)})`,
    ].join('\n');

    const copyMdBtn = el('button', 'btn btn-secondary', 'Copy Markdown');
    copyMdBtn.type = 'button';
    copyMdBtn.addEventListener('click', () => {
      void navigator.clipboard.writeText(mdSummary).then(() => {
        copyMdBtn.textContent = 'Copied!';
        setTimeout(() => {
          copyMdBtn.textContent = 'Copy Markdown';
        }, 1800);
      });
    });
    actions.appendChild(copyMdBtn);

    const exportJsonBtn = el('button', 'btn btn-secondary', 'Export JSON');
    exportJsonBtn.type = 'button';
    exportJsonBtn.addEventListener('click', () => {
      const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `${data.profile.login}-stackscan.json`;
      a.click();
      URL.revokeObjectURL(url);
    });
    actions.appendChild(exportJsonBtn);

    const rescanBtn = el('button', 'btn btn-primary', 'Rescan');
    rescanBtn.type = 'button';
    rescanBtn.addEventListener('click', () => {
      const next = new URL(window.location.href);
      next.searchParams.set('refresh', 'true');
      window.location.href = next.toString();
    });
    actions.appendChild(rescanBtn);

    header.appendChild(actions);
    root.appendChild(header);

    // 1b. Rate-Limit Degraded Mode Banner
    if (data.degraded) {
      const banner = el('section', 'degraded-banner glass');
      const copy = el('div', 'degraded-banner-copy');
      const badge = el('span', 'degraded-badge', 'FAST METADATA MODE ACTIVE');
      copy.appendChild(badge);
      copy.appendChild(
        el(
          'p',
          undefined,
          data.notice ??
            'GitHub anonymous API quota was nearly reached, so uncached repositories used repo languages and topics instead of full manifest inspection.'
        )
      );
      banner.appendChild(copy);

      const bannerActions = el('div', 'degraded-banner-actions');
      const returnPath = buildProfileUrl(username, queryParams);
      const populateBannerActions = (): void => {
        bannerActions.textContent = '';
        if (getAuthState()?.authenticated) {
          const upgradeBtn = el('button', 'btn btn-primary', 'Run Full Deep Rescan');
          upgradeBtn.type = 'button';
          upgradeBtn.addEventListener('click', () => {
            const next = new URL(window.location.href);
            next.searchParams.set('refresh', 'true');
            window.location.href = next.toString();
          });
          bannerActions.appendChild(upgradeBtn);
        } else {
          renderAuthActionGroup(bannerActions, {
            returnTo: returnPath,
            primaryLabel: 'Sign in with GitHub for Deep Scan',
            reason:
              'Unlock 5,000 req/hr to inspect package.json, Cargo.toml, pyproject.toml, Dockerfiles, and workflows across every repository.',
            autoReloadWithRefresh: true,
          });
        }
      };

      populateBannerActions();
      if (!getAuthState()) {
        window.addEventListener('stackscan:auth', () => populateBannerActions(), { once: true });
      }

      banner.appendChild(bannerActions);
      root.appendChild(banner);
    }

    // 2. Bento Grid
    const bento = el('div', 'bento-grid');
    const totalLangBytes = Object.values(data.languages).reduce((sum, v) => sum + v, 0);
    const sortedLangs = Object.entries(data.languages).sort((a, b) => b[1] - a[1]);
    const topLang = sortedLangs[0]?.[0] ?? 'None';
    const topLangBytes = sortedLangs[0]?.[1] ?? 0;
    const topLangPct =
      totalLangBytes > 0 ? ((topLangBytes / totalLangBytes) * 100).toFixed(1) : '0';

    const langCard = el('div', 'bento-card bento-wide glass');
    langCard.appendChild(el('span', 'bento-label', 'Top language'));
    const langGroup = el('div', 'bento-value-group');
    langGroup.appendChild(el('span', 'bento-main-value', topLang));
    if (topLangBytes > 0) {
      langGroup.appendChild(el('span', 'bento-sub-value', `${topLangPct}% of code volume`));
    }
    langCard.appendChild(langGroup);
    bento.appendChild(langCard);

    const totalCard = el('div', 'bento-card bento-wide glass');
    totalCard.appendChild(el('span', 'bento-label', 'Total technologies detected'));
    const totalGroup = el('div', 'bento-value-group');
    totalGroup.appendChild(el('span', 'bento-main-value', String(sortedTechs.length)));
    totalGroup.appendChild(el('span', 'bento-sub-value', `across ${data.repos.length} repositories`));
    totalCard.appendChild(totalGroup);
    bento.appendChild(totalCard);

    const topFrameworks = sortedTechs.filter(([t]) => !PURE_LANGUAGES.has(t.toLowerCase())).slice(0, 3);
    const heroItems = topFrameworks.length >= 3 ? topFrameworks : sortedTechs.slice(0, 3);
    for (const [tech, count] of heroItems) {
      const role = getTechRole(tech);
      const card = el('div', `bento-card bento-narrow glass border-role-${role}`);
      const top = el('div', 'hero-header');
      top.appendChild(createSkillIcon(tech, 'hero-logo'));
      top.appendChild(el('span', 'hero-count', `${count} ${count === 1 ? 'repo' : 'repos'}`));
      card.appendChild(top);

      const details = el('div', 'hero-details');
      details.appendChild(el('span', 'hero-name', tech));
      details.appendChild(el('span', 'hero-role-label', getTechCategory(tech)));
      card.appendChild(details);
      bento.appendChild(card);
    }
    root.appendChild(bento);

    // 3. Embeddable Live README SVG Badge Card
    const badgeSection = el('section', 'badge-section glass');
    const badgeHeader = el('div', 'badge-section-header');
    const badgeTitleWrap = el('div');
    badgeTitleWrap.appendChild(el('h3', undefined, 'Embeddable Live README SVG Badge'));
    badgeTitleWrap.appendChild(
      el(
        'p',
        'badge-subtitle',
        'Add your live tech stack card to your GitHub Profile README. Badges read public cached snapshots (revalidated every 5 min); Rescan refreshes this view, and signed-in owners can clear all public snapshots.'
      )
    );
    badgeHeader.appendChild(badgeTitleWrap);

    const badgeControls = el('div', 'badge-controls');
    let badgeStyle: 'card' | 'flat' = 'card';
    let badgeTheme: 'dark' | 'light' = 'dark';

    const styleSelect = el('select', 'badge-select');
    styleSelect.setAttribute('aria-label', 'Badge Style');
    styleSelect.append(new Option('Card Style', 'card'), new Option('Flat Shield', 'flat'));

    const themeSelect = el('select', 'badge-select');
    themeSelect.setAttribute('aria-label', 'Badge Theme');
    themeSelect.append(new Option('Dark Theme', 'dark'), new Option('Light Theme', 'light'));

    const copyBadgeBtn = el('button', 'btn btn-primary', 'Copy README Markdown');
    copyBadgeBtn.type = 'button';

    badgeControls.append(styleSelect, themeSelect, copyBadgeBtn);

    let ownerClearBtnAttached = false;
    const maybeAttachOwnerClearBtn = (
      auth:
        | {
            authenticated: boolean;
            user: { login: string } | null;
          }
        | undefined
    ): void => {
      if (
        ownerClearBtnAttached ||
        data.demo ||
        !auth?.authenticated ||
        !auth.user ||
        auth.user.login.toLowerCase() !== data.profile.login.toLowerCase()
      ) {
        return;
      }
      ownerClearBtnAttached = true;
      const clearBtn = el('button', 'btn btn-secondary', 'Clear Public Cache');
      clearBtn.type = 'button';
      clearBtn.addEventListener('click', async () => {
        clearBtn.disabled = true;
        clearBtn.textContent = 'Clearing...';
        try {
          const resp = await fetch(
            `/api/profile/${encodeURIComponent(data.profile.login)}/invalidate`,
            {
              method: 'POST',
              credentials: 'same-origin',
            }
          );
          if (!resp.ok) {
            clearBtn.disabled = false;
            clearBtn.textContent = 'Retry Clear Cache';
            return;
          }
          clearBtn.textContent = 'Public Cache Cleared';
          setTimeout(() => {
            clearBtn.disabled = false;
            clearBtn.textContent = 'Clear Public Cache';
          }, 2500);
        } catch {
          clearBtn.disabled = false;
          clearBtn.textContent = 'Retry Clear Cache';
        }
      });
      badgeControls.appendChild(clearBtn);
    };

    const currentAuth = (
      window as Window & {
        __stackscanAuth?: { authenticated: boolean; user: { login: string } | null };
      }
    ).__stackscanAuth;
    maybeAttachOwnerClearBtn(currentAuth);
    if (!ownerClearBtnAttached) {
      window.addEventListener(
        'stackscan:auth',
        (ev: Event) => {
          const custom = ev as CustomEvent<{
            authenticated: boolean;
            user: { login: string } | null;
          }>;
          maybeAttachOwnerClearBtn(custom.detail);
        },
        { once: true }
      );
    }

    badgeHeader.appendChild(badgeControls);
    badgeSection.appendChild(badgeHeader);

    const badgePreviewWrap = el('div', 'badge-preview-wrap');
    const badgeImg = el('img', 'badge-preview-img');
    badgeImg.alt = `StackScan SVG badge for @${data.profile.login}`;
    badgePreviewWrap.appendChild(badgeImg);
    badgeSection.appendChild(badgePreviewWrap);

    const badgeSnippet = el('pre', 'badge-snippet');
    badgeSection.appendChild(badgeSnippet);

    const updateBadgePreview = (): void => {
      const badgePath = `/api/badge/${encodeURIComponent(data.profile.login)}.svg?theme=${badgeTheme}&style=${badgeStyle}`;
      const absoluteBadge = `${window.location.origin}${badgePath}`;
      const absoluteProfile = `${window.location.origin}${buildProfileUrl(data.profile.login)}`;
      badgeImg.src = badgePath;
      badgeSnippet.textContent = `[![StackScan](${absoluteBadge})](${absoluteProfile})`;
    };

    styleSelect.addEventListener('change', () => {
      badgeStyle = styleSelect.value === 'flat' ? 'flat' : 'card';
      updateBadgePreview();
    });
    themeSelect.addEventListener('change', () => {
      badgeTheme = themeSelect.value === 'light' ? 'light' : 'dark';
      updateBadgePreview();
    });
    copyBadgeBtn.addEventListener('click', () => {
      const snippet = badgeSnippet.textContent ?? '';
      void navigator.clipboard.writeText(snippet).then(() => {
        copyBadgeBtn.textContent = 'Copied Badge!';
        setTimeout(() => {
          copyBadgeBtn.textContent = 'Copy README Markdown';
        }, 1800);
      });
    });

    updateBadgePreview();
    root.appendChild(badgeSection);

    // 4. Pill Cloud Section
    const roles: Record<TechRole, Array<[string, number]>> = {
      frontend: [],
      backend: [],
      'infra-data': [],
      tooling: [],
    };
    for (const [tech, count] of sortedTechs) {
      roles[getTechRole(tech)].push([tech, count]);
    }

    const pillSection = el('section', 'pill-cloud-section glass');
    pillSection.appendChild(el('h3', undefined, 'Technology stack'));
    const rolesContainer = el('div', 'roles-container');

    let activeTechFilter: string | null = null;
    const allPillButtons: HTMLButtonElement[] = [];

    for (const roleKey of ['frontend', 'backend', 'infra-data', 'tooling'] as const) {
      const items = roles[roleKey];
      if (items.length === 0) continue;

      const group = el('div', 'role-group');
      group.appendChild(el('span', 'role-title', roleKey));
      const pillsWrap = el('div', 'role-pills');

      for (const [tech, count] of items) {
        const pill = el('button', 'tech-pill');
        pill.type = 'button';
        pill.dataset.tech = tech;
        pill.dataset.role = roleKey;
        pill.title = `Used in ${count} repositories`;
        pill.appendChild(createSkillIcon(tech, 'pill-logo'));
        pill.appendChild(el('span', 'tech-name', tech));
        pill.appendChild(el('span', 'tech-count', String(count)));
        pillsWrap.appendChild(pill);
        allPillButtons.push(pill);
      }

      group.appendChild(pillsWrap);
      rolesContainer.appendChild(group);
    }

    pillSection.appendChild(rolesContainer);
    root.appendChild(pillSection);

    // 5. Repositories Section
    const reposSection = el('section', 'repos-section glass');
    const reposHeader = el('div', 'repos-card-header');
    const titleGroup = el('div', 'repos-title-group');
    titleGroup.appendChild(el('h3', undefined, 'Repositories'));

    const filterIndicator = el('div', 'filter-indicator');
    filterIndicator.style.display = 'none';
    const filterNameSpan = el('span');
    const clearFilterBtn = el('button', undefined, 'x');
    clearFilterBtn.type = 'button';
    clearFilterBtn.setAttribute('aria-label', 'Clear Filter');
    filterIndicator.append(el('span', undefined, 'filtered by '), filterNameSpan, clearFilterBtn);
    titleGroup.appendChild(filterIndicator);
    reposHeader.appendChild(titleGroup);

    const searchWrap = el('div', 'repos-search-wrapper');
    const searchIcon = el('i', 'ti ti-search search-icon');
    const searchInput = el('input', 'repo-search-input');
    searchInput.type = 'text';
    searchInput.placeholder = 'Search repositories or tech...';
    searchWrap.append(searchIcon, searchInput);
    reposHeader.appendChild(searchWrap);
    reposSection.appendChild(reposHeader);

    const reposList = el('div', 'repos-list');
    const headerRow = el('div', 'repos-list-row list-header');
    const sortCols: Array<{ key: 'name' | 'lang' | 'stars' | 'updated'; label: string; cls: string }> = [
      { key: 'name', label: 'name', cls: 'col-name' },
      { key: 'lang', label: 'language', cls: 'col-lang' },
    ];

    let sortCol: 'name' | 'lang' | 'stars' | 'updated' | null = null;
    let sortAsc = true;

    const rowsBody = el('div');
    const renderedRows: Array<{ repo: ScannedRepo; node: HTMLDivElement }> = [];

    for (const repo of data.repos) {
      const row = el('div', 'repos-list-row repo-item-row');
      const colName = el('span', 'col-name');
      const repoLink = el('a', 'repo-link', repo.name);
      repoLink.href = safeHttpsUrl(repo.html_url) ?? '#';
      repoLink.target = '_blank';
      repoLink.rel = 'noreferrer';
      colName.appendChild(repoLink);
      if (repo.private) {
        colName.appendChild(el('span', 'private-badge', 'private'));
      }

      const colLang = el('span', 'col-lang');
      colLang.appendChild(
        repo.language
          ? el('span', 'repo-lang-badge', repo.language)
          : el('span', 'text-muted', '-')
      );

      const colTechs = el('span', 'col-techs');
      const techsWrap = el('div', 'repo-techs-container');
      for (const tech of repo.technologies.slice(0, 5)) {
        const pill = el('span', `repo-tech-pill role-pill-${getTechRole(tech)}`);
        pill.appendChild(createSkillIcon(tech, 'repo-pill-logo'));
        pill.appendChild(document.createTextNode(tech));
        techsWrap.appendChild(pill);
      }
      if (repo.technologies.length > 5) {
        const more = el('span', 'repo-tech-pill count', `+${repo.technologies.length - 5}`);
        more.title = repo.technologies.slice(5).join(', ');
        techsWrap.appendChild(more);
      }
      if (repo.technologies.length === 0) {
        techsWrap.appendChild(el('span', 'text-muted', '-'));
      }
      colTechs.appendChild(techsWrap);

      const colStars = el('span', 'col-stars');
      const starsSpan = el('span', 'stars-val', `* ${repo.stargazers_count}`);
      colStars.appendChild(starsSpan);

      const colUpdated = el('span', 'col-updated', new Date(repo.updated_at).toLocaleDateString());

      row.append(colName, colLang, colTechs, colStars, colUpdated);
      rowsBody.appendChild(row);
      renderedRows.push({ repo, node: row });
    }

    const applySort = (key: 'name' | 'lang' | 'stars' | 'updated'): void => {
      if (sortCol === key) {
        sortAsc = !sortAsc;
      } else {
        sortCol = key;
        sortAsc = true;
      }
      renderedRows.sort((a, b) => {
        let cmp = 0;
        if (key === 'name') {
          cmp = a.repo.name.localeCompare(b.repo.name);
        } else if (key === 'lang') {
          cmp = (a.repo.language ?? '').localeCompare(b.repo.language ?? '');
        } else if (key === 'stars') {
          cmp = a.repo.stargazers_count - b.repo.stargazers_count;
        } else {
          cmp = new Date(a.repo.updated_at).getTime() - new Date(b.repo.updated_at).getTime();
        }
        return sortAsc ? cmp : -cmp;
      });
      for (const item of renderedRows) {
        rowsBody.appendChild(item.node);
      }
    };

    for (const col of sortCols) {
      const span = el('span', col.cls, col.label);
      span.dataset.sort = col.key;
      span.addEventListener('click', () => applySort(col.key));
      headerRow.appendChild(span);
    }
    headerRow.appendChild(el('span', 'col-techs', 'detected technologies'));
    for (const col of [
      { key: 'stars' as const, label: 'stars', cls: 'col-stars' },
      { key: 'updated' as const, label: 'updated', cls: 'col-updated' },
    ]) {
      const span = el('span', col.cls, col.label);
      span.dataset.sort = col.key;
      span.addEventListener('click', () => applySort(col.key));
      headerRow.appendChild(span);
    }

    reposList.append(headerRow, rowsBody);
    reposSection.appendChild(reposList);
    root.appendChild(reposSection);
    dashboardView!.appendChild(root);

    const applyFilters = (): void => {
      const q = searchInput.value.trim().toLowerCase();
      for (const { repo, node } of renderedRows) {
        const lowerTechs = repo.technologies.map((t) => t.toLowerCase());
        const matchQuery =
          q === '' ||
          repo.name.toLowerCase().includes(q) ||
          (repo.language ?? '').toLowerCase().includes(q) ||
          lowerTechs.some((t) => t.includes(q));
        const matchTech =
          activeTechFilter === null || lowerTechs.includes(activeTechFilter.toLowerCase());
        node.style.display = matchQuery && matchTech ? 'grid' : 'none';
      }

      if (activeTechFilter) {
        filterIndicator.style.display = 'inline-flex';
        filterNameSpan.textContent = activeTechFilter.toLowerCase();
      } else {
        filterIndicator.style.display = 'none';
      }
    };

    searchInput.addEventListener('input', applyFilters);
    for (const pill of allPillButtons) {
      pill.addEventListener('click', () => {
        const tech = pill.dataset.tech ?? null;
        if (activeTechFilter === tech) {
          activeTechFilter = null;
          pill.classList.remove('active');
        } else {
          for (const other of allPillButtons) other.classList.remove('active');
          activeTechFilter = tech;
          pill.classList.add('active');
        }
        applyFilters();
      });
    }
    clearFilterBtn.addEventListener('click', () => {
      activeTechFilter = null;
      for (const p of allPillButtons) p.classList.remove('active');
      applyFilters();
    });

    gsap.from('.dashboard-header', { opacity: 0, y: -16, duration: 0.55, ease: 'power3.out' });
    gsap.from('.bento-card', {
      opacity: 0,
      y: 20,
      duration: 0.6,
      stagger: 0.06,
      ease: 'power2.out',
      delay: 0.08,
    });
  }

  function startSseScan(): void {
    const scanParams = new URLSearchParams(queryParams);
    scanParams.set('username', username);
    if (refresh) scanParams.set('refresh', 'true');

    addLog(`Opening live Rust SSE scan stream for @${username}...`);
    const es = new EventSource(`/api/scan?${scanParams.toString()}`, {
      withCredentials: true,
    });

    es.addEventListener('status', (ev) => {
      try {
        const payload = JSON.parse((ev as MessageEvent<string>).data) as { message?: string };
        if (payload.message) addLog(payload.message);
      } catch {
        // Ignore malformed status event
      }
    });

    es.addEventListener('start', (ev) => {
      try {
        const payload = JSON.parse((ev as MessageEvent<string>).data) as { totalRepos?: number };
        const total = payload.totalRepos ?? 0;
        if (progressSection) progressSection.style.display = 'flex';
        if (progressFraction) progressFraction.textContent = `0 / ${total} repos`;
        addLog(`Found ${total} repositories to analyze.`);
      } catch {
        // Ignore
      }
    });

    es.addEventListener('progress', (ev) => {
      try {
        const payload = JSON.parse((ev as MessageEvent<string>).data) as {
          current: number;
          total: number;
          repoName: string;
          technologies: string[];
        };
        const pct = payload.total > 0 ? (payload.current / payload.total) * 100 : 100;
        if (progressBar) progressBar.style.width = `${pct}%`;
        if (progressText) progressText.textContent = `Scanned ${payload.repoName}`;
        if (progressFraction) {
          progressFraction.textContent = `${payload.current} / ${payload.total} repos`;
        }
        addLog(`Completed ${payload.repoName} (${payload.technologies.length} techs detected)`);
      } catch {
        // Ignore
      }
    });

    es.addEventListener('done', (ev) => {
      es.close();
      void refreshRateLimit();
      try {
        const result = JSON.parse((ev as MessageEvent<string>).data) as ProfileScanResult;
        addLog('Scan complete. Rendering dashboard...');
        renderDashboard(result);
      } catch {
        showError('Render Error', 'Scan finished but response payload could not be decoded.');
      }
    });

    es.addEventListener('error', (ev) => {
      es.close();
      void refreshRateLimit();
      let msg = 'Scan failed or GitHub API rate limit was reached.';
      let isRateLimited = false;
      try {
        const raw = (ev as MessageEvent<string>).data;
        if (raw) {
          const parsed = JSON.parse(raw) as { message?: string; code?: string };
          if (parsed.message) msg = parsed.message;
          if (parsed.code === 'rate_limited') isRateLimited = true;
        }
      } catch {
        // Connection dropped
      }
      addLog(`Error: ${msg}`, 'danger');
      showError('Scan failed', msg, { isRateLimited });
    });
  }

  async function boot(): Promise<void> {
    try {
      const qs = queryParams.toString();
      const res = await fetch(
        `/api/profile/${encodeURIComponent(username)}${qs ? `?${qs}` : ''}`,
        { credentials: 'same-origin', cache: 'no-cache' }
      );

      if (res.status === 401 || res.status === 403) {
        const errBody = (await res.json().catch(() => ({}))) as { error?: string };
        showError(
          'Private Repository Access Locked',
          errBody.error ?? 'Authenticate as the profile owner with private repo scope to view private repositories.',
          { authStatus: res.status }
        );
        return;
      }

      if (res.status === 400 || res.status === 429) {
        const errBody = (await res.json().catch(() => ({}))) as { error?: string };
        showError('Request Blocked', errBody.error ?? 'Unable to scan this profile right now.', {
          isRateLimited: res.status === 429,
        });
        return;
      }

      // On explicit refresh, start a live SSE rescan even when cached data exists,
      // while preserving the 401/403 private authorization recovery check above.
      if (refresh) {
        startSseScan();
        return;
      }

      if (res.ok) {
        const cached = (await res.json()) as ProfileScanResult;
        renderDashboard(cached);
        return;
      }

      // 404 cache miss -> start live SSE scan
      startSseScan();
    } catch {
      startSseScan();
    }
  }

  void boot();
}
