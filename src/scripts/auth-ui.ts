export interface AuthUser {
  login: string;
  avatar_url: string;
  has_private_scope: boolean;
  can_invalidate_public_cache?: boolean;
}

export interface AuthMeResponse {
  authenticated: boolean;
  oauth_enabled: boolean;
  token_auth_enabled?: boolean;
  user: AuthUser | null;
}

export interface RateLimitStatus {
  limit: number;
  remaining: number;
  reset: number;
  authenticated: boolean;
  source: 'user_session' | 'server_pat' | 'anonymous';
}

export interface TokenDrawerOptions {
  reason?: string;
  autoReloadWithRefresh?: boolean;
  onSuccess?: (auth: AuthMeResponse) => void;
}

export interface SignInActionOptions {
  returnTo: string;
  reason?: string;
  primaryLabel?: string;
  autoReloadWithRefresh?: boolean;
}

declare global {
  interface Window {
    __stackscanAuth?: AuthMeResponse;
    __stackscanRateLimit?: RateLimitStatus;
    __stackscanOpenTokenDrawer?: (options?: TokenDrawerOptions) => void;
  }
}

let activeDrawerOptions: TokenDrawerOptions = {};
let previouslyFocusedElement: HTMLElement | null = null;
let drawerInitialized = false;
let authStateVersion = 0;
let rateLimitRequestSeq = 0;
let drawerInstanceSeq = 0;
let tokenSubmissionPending = false;
let pendingTokenSettlement: Promise<void> | null = null;
let tokenSubmitAbortController: AbortController | null = null;

function withRefreshParam(relativePath: string): string {
  const parsed = new URL(relativePath, window.location.origin);
  parsed.searchParams.set('refresh', 'true');
  return `${parsed.pathname}${parsed.search}`;
}

function setBackgroundInert(inert: boolean): void {
  const nav = document.querySelector('.navbar') as HTMLElement | null;
  const content = document.querySelector('.page-content') as HTMLElement | null;
  if (nav) nav.inert = inert;
  if (content) content.inert = inert;
}

function getDrawerFocusables(drawer: HTMLElement): HTMLElement[] {
  const selector =
    'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';
  return Array.from(drawer.querySelectorAll<HTMLElement>(selector)).filter(
    (el) => el.offsetParent !== null && !el.closest('[style*="display: none"]')
  );
}

export function getAuthState(): AuthMeResponse | undefined {
  return window.__stackscanAuth;
}

export function getRateLimitState(): RateLimitStatus | undefined {
  return window.__stackscanRateLimit;
}

export function formatResetCountdown(resetUnix: number): string {
  if (!resetUnix || resetUnix <= 0) return '';
  const diffSecs = Math.max(0, resetUnix - Math.floor(Date.now() / 1000));
  if (diffSecs < 60) return 'resets in <1m';
  const mins = Math.ceil(diffSecs / 60);
  return `resets in ${mins}m`;
}

function createGithubMarkSvg(): SVGSVGElement {
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('viewBox', '0 0 16 16');
  svg.setAttribute('width', '14');
  svg.setAttribute('height', '14');
  svg.setAttribute('fill', 'currentColor');
  svg.setAttribute('aria-hidden', 'true');

  const path = document.createElementNS(ns, 'path');
  path.setAttribute(
    'd',
    'M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27s1.36.09 2 .27c1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.01 8.01 0 0 0 16 8c0-4.42-3.58-8-8-8Z'
  );
  svg.appendChild(path);
  return svg;
}

function reloadCurrentWithRefresh(): void {
  const next = new URL(window.location.href);
  next.searchParams.set('refresh', 'true');
  window.location.href = `${next.pathname}${next.search}`;
}

function applyAuthState(authData: AuthMeResponse): void {
  authStateVersion += 1;
  window.__stackscanAuth = authData;
  renderNavbarAuthSlot(authData);
  window.dispatchEvent(new CustomEvent('stackscan:auth', { detail: authData }));
  void refreshRateLimit();
}

async function reconcileAuthStateFromServer(): Promise<void> {
  const versionBefore = authStateVersion;
  try {
    const res = await fetch('/api/auth/me', {
      credentials: 'same-origin',
      cache: 'no-store',
    });
    if (!res.ok || versionBefore !== authStateVersion) return;
    const data = (await res.json()) as AuthMeResponse;
    if (versionBefore !== authStateVersion) return;
    applyAuthState(data);
  } catch {
    // Ignore transient reconcile network failures
  }
}

export function openTokenDrawer(options: TokenDrawerOptions = {}): void {
  if (window.__stackscanAuth?.authenticated) {
    return;
  }
  ensureDrawerWired();
  const backdrop = document.getElementById('token-drawer-backdrop');
  const drawer = document.getElementById('token-drawer');
  const reasonBox = document.getElementById('token-drawer-reason');
  const oauthAlt = document.getElementById('token-drawer-oauth-alt');
  const oauthLink = document.getElementById('token-drawer-oauth-link') as HTMLAnchorElement | null;
  const errorBox = document.getElementById('token-drawer-error');
  const input = document.getElementById('token-drawer-input') as HTMLInputElement | null;

  if (!backdrop || !drawer) return;

  drawerInstanceSeq += 1;
  activeDrawerOptions = options;
  previouslyFocusedElement =
    document.activeElement instanceof HTMLElement ? document.activeElement : null;

  if (reasonBox) {
    if (options.reason) {
      reasonBox.textContent = options.reason;
      reasonBox.style.display = 'block';
    } else {
      reasonBox.textContent = '';
      reasonBox.style.display = 'none';
    }
  }

  const auth = window.__stackscanAuth;
  if (oauthAlt && oauthLink) {
    if (auth?.oauth_enabled) {
      const returnTo = `${window.location.pathname}${window.location.search}`;
      oauthLink.href = `/api/auth/login?return_to=${encodeURIComponent(returnTo)}`;
      oauthAlt.style.display = 'flex';
    } else {
      oauthAlt.style.display = 'none';
    }
  }

  if (errorBox) {
    errorBox.textContent = '';
    errorBox.style.display = 'none';
  }
  if (input) {
    input.value = '';
    input.type = 'password';
  }
  const toggleBtn = document.getElementById('token-drawer-toggle-vis');
  if (toggleBtn) toggleBtn.textContent = 'Show';
  const submitBtn = document.getElementById('token-drawer-submit') as HTMLButtonElement | null;
  if (submitBtn) {
    submitBtn.disabled = tokenSubmissionPending;
    submitBtn.textContent = tokenSubmissionPending
      ? 'Validating with GitHub...'
      : 'Connect & Unlock 5,000 req/hr';
  }

  backdrop.classList.add('open');
  drawer.classList.add('open');
  drawer.inert = false;
  backdrop.setAttribute('aria-hidden', 'false');
  drawer.setAttribute('aria-hidden', 'false');
  setBackgroundInert(true);
  document.body.style.overflow = 'hidden';

  window.setTimeout(() => {
    input?.focus();
  }, 60);
}

export function closeTokenDrawer(): void {
  drawerInstanceSeq += 1;
  if (tokenSubmitAbortController) {
    tokenSubmitAbortController.abort();
    tokenSubmitAbortController = null;
  }
  const backdrop = document.getElementById('token-drawer-backdrop');
  const drawer = document.getElementById('token-drawer');
  const input = document.getElementById('token-drawer-input') as HTMLInputElement | null;

  if (backdrop) {
    backdrop.classList.remove('open');
    backdrop.setAttribute('aria-hidden', 'true');
  }
  if (drawer) {
    drawer.classList.remove('open');
    drawer.inert = true;
    drawer.setAttribute('aria-hidden', 'true');
  }
  if (input) {
    input.value = '';
  }
  setBackgroundInert(false);
  document.body.style.overflow = '';
  previouslyFocusedElement?.focus();
  previouslyFocusedElement = null;
}

function renderNavbarAuthSlot(data: AuthMeResponse): void {
  const slot = document.getElementById('nav-auth-slot');
  if (!slot) return;
  slot.textContent = '';

  const returnTo = `${window.location.pathname}${window.location.search}`;

  if (data.authenticated && data.user) {
    const wrap = document.createElement('div');
    wrap.className = 'nav-user';

    if (data.user.avatar_url.startsWith('https://')) {
      const img = document.createElement('img');
      img.src = data.user.avatar_url;
      img.alt = data.user.login;
      img.className = 'nav-avatar';
      wrap.appendChild(img);
    }

    const nameLink = document.createElement('a');
    nameLink.href = `/${encodeURIComponent(data.user.login)}`;
    nameLink.className = 'nav-username';
    nameLink.textContent = `@${data.user.login}`;
    wrap.appendChild(nameLink);

    const logoutBtn = document.createElement('button');
    logoutBtn.type = 'button';
    logoutBtn.className = 'nav-btn btn-secondary-small';
    logoutBtn.textContent = 'Logout';
    logoutBtn.addEventListener('click', async () => {
      logoutBtn.disabled = true;
      logoutBtn.textContent = 'Signing out...';
      try {
        if (pendingTokenSettlement) {
          await pendingTokenSettlement;
        }
        const logoutRes = await fetch('/api/auth/logout', {
          method: 'POST',
          credentials: 'same-origin',
        });
        if (!logoutRes.ok) {
          logoutBtn.disabled = false;
          logoutBtn.textContent = 'Retry Logout';
          return;
        }
        authStateVersion += 1;
        window.__stackscanAuth = undefined;
        window.location.href = '/';
      } catch {
        logoutBtn.disabled = false;
        logoutBtn.textContent = 'Retry Logout';
      }
    });
    wrap.appendChild(logoutBtn);
    slot.appendChild(wrap);
    return;
  }

  if (data.oauth_enabled) {
    const loginLink = document.createElement('a');
    loginLink.href = `/api/auth/login?return_to=${encodeURIComponent(returnTo)}`;
    loginLink.className = 'nav-btn btn-primary-small';
    loginLink.id = 'nav-login-btn';
    loginLink.append(createGithubMarkSvg(), document.createTextNode('Sign in with GitHub'));
    slot.appendChild(loginLink);

    const tokenBtn = document.createElement('button');
    tokenBtn.type = 'button';
    tokenBtn.className = 'nav-btn btn-secondary-small nav-token-alt';
    tokenBtn.id = 'nav-token-btn';
    tokenBtn.title = 'Connect a read-only GitHub Personal Access Token (5,000 req/hr)';
    tokenBtn.textContent = 'Token';
    tokenBtn.addEventListener('click', () => {
      openTokenDrawer({
        autoReloadWithRefresh: isProfileRoute(),
      });
    });
    slot.appendChild(tokenBtn);
  } else {
    const signInBtn = document.createElement('button');
    signInBtn.type = 'button';
    signInBtn.className = 'nav-btn btn-primary-small';
    signInBtn.id = 'nav-login-btn';
    signInBtn.append(createGithubMarkSvg(), document.createTextNode('Sign in with GitHub'));
    signInBtn.addEventListener('click', () => {
      openTokenDrawer({
        autoReloadWithRefresh: isProfileRoute(),
      });
    });
    slot.appendChild(signInBtn);
  }
}

function isProfileRoute(): boolean {
  const path = window.location.pathname.replace(/^\/+|\/+$/g, '');
  return path !== '' && path !== 'demo';
}

function renderRateLimitBadge(status: RateLimitStatus): void {
  const badge = document.getElementById('nav-rate-limit') as HTMLButtonElement | null;
  if (!badge) return;

  const pct = status.limit > 0 ? status.remaining / status.limit : 0;
  const level =
    status.remaining === 0 ? 'exhausted' : status.remaining <= 12 || pct <= 0.2 ? 'low' : 'healthy';
  badge.dataset.level = level;

  const dot = badge.querySelector('.rl-dot');
  const label = badge.querySelector('.rl-text');
  if (label) {
    label.textContent = `${status.remaining.toLocaleString()}/${status.limit.toLocaleString()} API`;
  }
  if (dot) {
    dot.setAttribute('data-level', level);
  }

  const countdown = formatResetCountdown(status.reset);
  const sourceLabel =
    status.source === 'user_session'
      ? 'Authenticated GitHub session'
      : status.source === 'server_pat'
        ? 'Server public token'
        : 'Anonymous shared IP';
  const hint = status.authenticated
    ? ''
    : ' Click to sign in with GitHub for 5,000 req/hr.';
  badge.title = `${sourceLabel}: ${status.remaining}/${status.limit} GitHub API requests remaining${countdown ? ` (${countdown})` : ''}.${hint}`;
  badge.style.display = 'inline-flex';
}

export async function refreshRateLimit(): Promise<RateLimitStatus | null> {
  const reqAuthVersion = authStateVersion;
  const reqSeq = ++rateLimitRequestSeq;
  try {
    const res = await fetch('/api/rate-limit', {
      credentials: 'same-origin',
      cache: 'no-store',
    });
    if (!res.ok) return null;
    const status = (await res.json()) as RateLimitStatus;
    if (reqAuthVersion !== authStateVersion || reqSeq !== rateLimitRequestSeq) {
      return null;
    }
    window.__stackscanRateLimit = status;
    renderRateLimitBadge(status);
    window.dispatchEvent(new CustomEvent('stackscan:rate-limit', { detail: status }));
    return status;
  } catch {
    return null;
  }
}

/**
 * Renders consistent GitHub Sign-in actions on rate-limit cards and degraded-mode banners.
 * Routes directly to hardened OAuth when enabled, or opens the read-only token drawer otherwise.
 */
export function renderAuthActionGroup(
  container: HTMLElement,
  opts: SignInActionOptions
): void {
  const auth = window.__stackscanAuth;
  const oauthEnabled = Boolean(auth?.oauth_enabled);

  if (oauthEnabled) {
    const oauthLink = document.createElement('a');
    const returnTo = opts.autoReloadWithRefresh
      ? withRefreshParam(opts.returnTo)
      : opts.returnTo;
    oauthLink.href = `/api/auth/login?return_to=${encodeURIComponent(returnTo)}`;
    oauthLink.className = 'btn btn-primary';
    oauthLink.append(
      createGithubMarkSvg(),
      document.createTextNode(opts.primaryLabel ?? 'Sign in with GitHub')
    );
    container.appendChild(oauthLink);

    const tokenBtn = document.createElement('button');
    tokenBtn.type = 'button';
    tokenBtn.className = 'btn btn-secondary';
    tokenBtn.textContent = 'Connect Token (5,000/hr)';
    tokenBtn.addEventListener('click', () => {
      openTokenDrawer({
        reason: opts.reason,
        autoReloadWithRefresh: opts.autoReloadWithRefresh ?? true,
      });
    });
    container.appendChild(tokenBtn);
  } else {
    const signInBtn = document.createElement('button');
    signInBtn.type = 'button';
    signInBtn.className = 'btn btn-primary';
    signInBtn.append(
      createGithubMarkSvg(),
      document.createTextNode(opts.primaryLabel ?? 'Sign in with GitHub (5,000 req/hr)')
    );
    signInBtn.addEventListener('click', () => {
      openTokenDrawer({
        reason: opts.reason,
        autoReloadWithRefresh: opts.autoReloadWithRefresh ?? true,
      });
    });
    container.appendChild(signInBtn);
  }
}

function ensureDrawerWired(): void {
  if (drawerInitialized) return;
  drawerInitialized = true;

  const backdrop = document.getElementById('token-drawer-backdrop');
  const closeBtn = document.getElementById('token-drawer-close');
  const form = document.getElementById('token-drawer-form') as HTMLFormElement | null;
  const input = document.getElementById('token-drawer-input') as HTMLInputElement | null;
  const toggleBtn = document.getElementById('token-drawer-toggle-vis');
  const submitBtn = document.getElementById('token-drawer-submit') as HTMLButtonElement | null;
  const errorBox = document.getElementById('token-drawer-error');

  backdrop?.addEventListener('click', () => closeTokenDrawer());
  closeBtn?.addEventListener('click', () => closeTokenDrawer());

  document.addEventListener('keydown', (e) => {
    const drawer = document.getElementById('token-drawer');
    if (!drawer?.classList.contains('open')) return;
    if (e.key === 'Escape') {
      closeTokenDrawer();
      return;
    }
    if (e.key === 'Tab') {
      const focusables = getDrawerFocusables(drawer);
      if (focusables.length === 0) {
        e.preventDefault();
        return;
      }
      const first = focusables[0];
      const last = focusables[focusables.length - 1];
      const active = document.activeElement as HTMLElement | null;
      if (e.shiftKey) {
        if (!active || active === first || !drawer.contains(active)) {
          e.preventDefault();
          last.focus();
        }
      } else if (!active || active === last || !drawer.contains(active)) {
        e.preventDefault();
        first.focus();
      }
    }
  });

  toggleBtn?.addEventListener('click', () => {
    if (!input) return;
    const isPassword = input.type === 'password';
    input.type = isPassword ? 'text' : 'password';
    toggleBtn.textContent = isPassword ? 'Hide' : 'Show';
  });

  form?.addEventListener('submit', async (e) => {
    e.preventDefault();
    if (!input || !submitBtn || !errorBox || tokenSubmissionPending) return;

    const token = input.value.trim();
    if (!token) {
      errorBox.textContent = 'Please paste a GitHub Personal Access Token.';
      errorBox.style.display = 'block';
      return;
    }

    if (!window.isSecureContext) {
      errorBox.textContent =
        'Connecting a GitHub token requires HTTPS (plain HTTP is allowed only on localhost).';
      errorBox.style.display = 'block';
      return;
    }

    const submitInstance = drawerInstanceSeq;
    const submitOptions = { ...activeDrawerOptions };
    const abortController = new AbortController();
    tokenSubmitAbortController = abortController;

    tokenSubmissionPending = true;
    errorBox.textContent = '';
    errorBox.style.display = 'none';
    submitBtn.disabled = true;
    submitBtn.textContent = 'Validating with GitHub...';

    const runSubmit = async (): Promise<void> => {
      let responseCommitted = false;
      try {
        const res = await fetch('/api/auth/token', {
          method: 'POST',
          credentials: 'same-origin',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ token }),
          signal: abortController.signal,
        });
        if (res.ok) {
          responseCommitted = true;
        }

        const body = (await res.json().catch(() => ({}))) as Partial<AuthMeResponse> & {
          error?: string;
        };

        if (abortController.signal.aborted || submitInstance !== drawerInstanceSeq) {
          if (responseCommitted) {
            void reconcileAuthStateFromServer();
          }
          return;
        }

        if (!res.ok || !body.authenticated || !body.user) {
          errorBox.textContent =
            body.error ??
            'Could not validate this token with GitHub. Check that it is active and public read-only.';
          errorBox.style.display = 'block';
          return;
        }

        const authData: AuthMeResponse = {
          authenticated: true,
          oauth_enabled: Boolean(body.oauth_enabled ?? window.__stackscanAuth?.oauth_enabled),
          token_auth_enabled: true,
          user: body.user,
        };
        applyAuthState(authData);

        if (tokenSubmitAbortController === abortController) {
          tokenSubmitAbortController = null;
        }
        input.value = '';
        closeTokenDrawer();

        if (submitOptions.onSuccess) {
          submitOptions.onSuccess(authData);
        } else if (submitOptions.autoReloadWithRefresh) {
          reloadCurrentWithRefresh();
        }
      } catch {
        if (abortController.signal.aborted) {
          // If the user closed the drawer right as response headers set a session cookie,
          // reconcile navbar auth state from /api/auth/me without touching drawer controls.
          void reconcileAuthStateFromServer();
        } else if (submitInstance === drawerInstanceSeq) {
          errorBox.textContent = 'Network error while connecting token. Please retry.';
          errorBox.style.display = 'block';
        }
      } finally {
        if (tokenSubmitAbortController === abortController) {
          tokenSubmitAbortController = null;
        }
        tokenSubmissionPending = false;
        pendingTokenSettlement = null;
        submitBtn.disabled = false;
        submitBtn.textContent = 'Connect & Unlock 5,000 req/hr';
      }
    };

    pendingTokenSettlement = runSubmit();
    await pendingTokenSettlement;
  });
}

export function initNavbarAuth(): void {
  window.__stackscanOpenTokenDrawer = openTokenDrawer;
  ensureDrawerWired();

  const initialBtn = document.getElementById('nav-login-btn');
  initialBtn?.addEventListener('click', () => {
    openTokenDrawer({
      autoReloadWithRefresh: isProfileRoute(),
    });
  });

  const rateLimitBtn = document.getElementById('nav-rate-limit');
  rateLimitBtn?.addEventListener('click', () => {
    const auth = window.__stackscanAuth;
    if (auth?.authenticated) {
      void refreshRateLimit();
      return;
    }
    const rl = window.__stackscanRateLimit;
    const reason = rl
      ? `Current GitHub API quota: ${rl.remaining}/${rl.limit} remaining. Connect a read-only token to unlock 5,000 req/hr.`
      : 'Connect a read-only GitHub token to unlock 5,000 requests/hour.';
    openTokenDrawer({
      reason,
      autoReloadWithRefresh: isProfileRoute(),
    });
  });

  window.addEventListener('stackscan:open-token-drawer', (ev: Event) => {
    const detail = (ev as CustomEvent<TokenDrawerOptions | undefined>).detail;
    openTokenDrawer(detail ?? {});
  });

  window.addEventListener('stackscan:auth', (ev: Event) => {
    const detail = (ev as CustomEvent<AuthMeResponse>).detail;
    const oauthAlt = document.getElementById('token-drawer-oauth-alt');
    const oauthLink = document.getElementById('token-drawer-oauth-link') as HTMLAnchorElement | null;
    if (oauthAlt && oauthLink) {
      if (detail.oauth_enabled) {
        const returnTo = `${window.location.pathname}${window.location.search}`;
        oauthLink.href = `/api/auth/login?return_to=${encodeURIComponent(returnTo)}`;
        oauthAlt.style.display = 'flex';
      } else {
        oauthAlt.style.display = 'none';
      }
    }
  });

  const hydrateVersion = authStateVersion;
  void (async () => {
    try {
      const res = await fetch('/api/auth/me', {
        credentials: 'same-origin',
        cache: 'no-store',
      });
      if (res.ok && hydrateVersion === authStateVersion) {
        const data = (await res.json()) as AuthMeResponse;
        window.__stackscanAuth = data;
        renderNavbarAuthSlot(data);
        window.dispatchEvent(new CustomEvent('stackscan:auth', { detail: data }));
      }
    } catch {
      // Keep default Sign in with GitHub button interactive
    }
    void refreshRateLimit();
  })();
}
