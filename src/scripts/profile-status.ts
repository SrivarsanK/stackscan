import {
  formatResetCountdown,
  getAuthState,
  getRateLimitState,
  renderAuthActionGroup,
} from './auth-ui';
import { buildProfileUrl } from './tech-meta';

export interface ProfileErrorElements {
  loaderView: HTMLElement | null;
  loaderHeading: HTMLElement | null;
  errorCard: HTMLElement | null;
  errorTitle: HTMLElement | null;
  errorDesc: HTMLElement | null;
  errorActions: HTMLElement | null;
}

export interface ProfileErrorOptions {
  authStatus?: number;
  isRateLimited?: boolean;
  isLocalRateLimited?: boolean;
  retryAfterSecs?: number;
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

let activeErrorCleanup: (() => void) | null = null;

export function clearProfileErrorListeners(): void {
  activeErrorCleanup?.();
  activeErrorCleanup = null;
}

export function renderProfileErrorCard(
  els: ProfileErrorElements,
  username: string,
  queryParams: URLSearchParams,
  title: string,
  message: string,
  options?: ProfileErrorOptions
): void {
  clearProfileErrorListeners();
  const { loaderView, loaderHeading, errorCard, errorTitle, errorDesc, errorActions } = els;
  if (!errorCard || !errorTitle || !errorDesc || !errorActions) return;

  const isLocalRateLimited = Boolean(options?.isLocalRateLimited);
  const isRateLimited = !isLocalRateLimited && Boolean(options?.isRateLimited);
  const authStatus = options?.authStatus;
  const cleanups: Array<() => void> = [];

  errorCard.style.display = 'flex';
  const spinner = loaderView?.querySelector('.spinner') as HTMLElement | null;
  if (spinner) spinner.style.display = 'none';
  if (loaderHeading) loaderHeading.textContent = title;
  errorTitle.textContent = title;

  if (isLocalRateLimited) {
    const waitSecs = options?.retryAfterSecs;
    errorDesc.textContent = waitSecs
      ? `${message} Please wait ${waitSecs}s before retrying.`
      : message;
  } else {
    const rl = getRateLimitState();
    const applyDesc = (resetUnix?: number): void => {
      const countdown = isRateLimited && resetUnix ? formatResetCountdown(resetUnix) : '';
      errorDesc.textContent = countdown ? `${message} (${countdown})` : message;
    };
    applyDesc(rl?.reset);
    if (isRateLimited) {
      const onRateLimit = (ev: Event): void => {
        const detail = (ev as CustomEvent<{ reset?: number }>).detail;
        applyDesc(detail?.reset);
      };
      window.addEventListener('stackscan:rate-limit', onRateLimit);
      cleanups.push(() => window.removeEventListener('stackscan:rate-limit', onRateLimit));
    }
  }

  const renderActions = (): void => {
    errorActions.textContent = '';

    if (isLocalRateLimited) {
      const retryBtn = el('button', 'btn btn-primary', 'Retry');
      retryBtn.type = 'button';
      retryBtn.addEventListener('click', () => window.location.reload());
      errorActions.appendChild(retryBtn);

      const homeLink = el('a', 'btn btn-secondary', 'Go back');
      homeLink.href = '/';
      errorActions.appendChild(homeLink);
      return;
    }

    if (authStatus === 401 || authStatus === 403) {
      const returnPath = buildProfileUrl(username, queryParams);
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
      const returnPath = buildProfileUrl(username, queryParams);
      const auth = getAuthState();
      if (auth?.authenticated) {
        const retryBtn = el('button', 'btn btn-primary', 'Retry');
        retryBtn.type = 'button';
        retryBtn.addEventListener('click', () => window.location.reload());
        errorActions.appendChild(retryBtn);

        const switchBtn = el('button', 'btn btn-secondary', 'Sign out & Switch Account');
        switchBtn.type = 'button';
        switchBtn.addEventListener('click', async () => {
          switchBtn.disabled = true;
          switchBtn.textContent = 'Signing out...';
          try {
            const logoutRes = await fetch('/api/auth/logout', {
              method: 'POST',
              credentials: 'same-origin',
            });
            if (logoutRes.ok) {
              window.location.reload();
              return;
            }
          } catch {
            // Fall through to retry state
          }
          switchBtn.disabled = false;
          switchBtn.textContent = 'Retry Sign out';
        });
        errorActions.appendChild(switchBtn);
      } else {
        renderAuthActionGroup(errorActions, {
          returnTo: returnPath,
          reason:
            'Anonymous scans share a 60 req/hr GitHub IP limit. Sign in with GitHub to unlock 5,000 req/hr and rescan this profile immediately.',
          autoReloadWithRefresh: true,
        });

        const retryBtn = el('button', 'btn btn-secondary', 'Retry');
        retryBtn.type = 'button';
        retryBtn.addEventListener('click', () => window.location.reload());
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
  if (!isLocalRateLimited && (isRateLimited || authStatus === 401 || authStatus === 403)) {
    const onAuth = (): void => renderActions();
    window.addEventListener('stackscan:auth', onAuth);
    cleanups.push(() => window.removeEventListener('stackscan:auth', onAuth));
  }

  if (cleanups.length > 0) {
    activeErrorCleanup = () => {
      for (const fn of cleanups) fn();
    };
  }
}

export function createDegradedModeBanner(
  username: string,
  queryParams: URLSearchParams,
  notice?: string
): HTMLElement {
  const banner = el('section', 'degraded-banner glass');
  const copy = el('div', 'degraded-banner-copy');
  copy.appendChild(el('span', 'degraded-badge', 'FAST METADATA MODE ACTIVE'));
  copy.appendChild(
    el(
      'p',
      undefined,
      notice ??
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
  return banner;
}
