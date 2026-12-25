# STACK//SCAN

**See what any developer actually builds with.** StackScan inspects a GitHub user's repositories in real time and builds an interactive tech-stack bento dashboard plus a **live embeddable README SVG badge**, powered by a single-binary **Rust (`axum`)** engine serving a static **Astro 7** frontend.

## Live Embeddable README SVG Badge

Drop a dynamic StackScan card into any GitHub Profile README:

```markdown
[![StackScan](https://your-stackscan-host/api/badge/demo.svg)](https://your-stackscan-host/demo)
```

Supported badge query parameters:
- `style=card` (default multi-pill stack card) or `style=flat` (compact horizontal shield)
- `theme=dark` (default SpaceX black/cyan) or `theme=light`
- Served with `image/svg+xml`, strict XML escaping, `Content-Security-Policy: default-src 'none'`, `ETag` (`304 Not Modified`), and `Cache-Control`.

## Architecture

```text
Browser / README Badge
        |
        v
+-------------------------------------------------------------------+
|  Single Rust Binary (axum 0.8 + tower-http, #![forbid(unsafe)])   |
|                                                                   |
|  - GET / , /{username}      -> Astro 7 static UI via ServeDir     |
|  - GET /api/scan            -> Live SSE stream + Semaphore(4)     |
|  - GET /api/profile/{user}  -> Cached profile JSON API            |
|  - GET /api/badge/{u}.svg   -> Dynamic XML-escaped SVG badges     |
|  - /api/auth/{login,callback,logout,me} -> Hardened GitHub OAuth  |
|  - GET /health              -> SQLite readiness check             |
+-------------------------------------------------------------------+
        |                                       |
        v                                       v
Embedded SQLite (WAL mode)             GitHub REST & Git Trees API
- 24h TTL profile & repo cache         - Targeted manifest fetches
- Strict (username, scope) isolation     (package.json, Cargo.toml,
- Server-side OAuth sessions             pyproject.toml, go.mod, ...)
```

## Security & Reliability Highlights

- **Zero unsafe Rust (`#![forbid(unsafe_code)]`)** and zero tarball extraction surface (uses GitHub Git Trees + size-capped manifest fetches instead of untarring untrusted archives).
- **Minimal OAuth scopes:** Requests `read:user` by default. `repo` scope is requested ONLY when a user explicitly opts into scanning their own private repositories. Never requests `user:follow`.
- **Private cache isolation & public visibility policy:** SQLite cache keys isolate `public` vs `private:<owner>` entries (for both profile and repo caches). Private scans require an HMAC-SHA256 signed `HttpOnly` session cookie verified against server-side SQLite sessions where `session.login == requested_username` and `has_private_scope == true`. Public scans never attach `repo`-scoped user tokens (and `GITHUB_PAT`, if configured, must be a public-repo-only PAT). Scan caches enforce isolated public and private capacity pools (public: max 800 profiles / 24 MiB + 8,000 repos / 12 MiB; private: max 200 profiles / 8 MiB + 2,000 repos / 4 MiB; total <= 48 MiB) with startup rebalancing, expired-first then oldest-first eviction within each pool, and startup/hourly cleanup; freed pages are always reusable by SQLite and are returned to the filesystem via incremental vacuum once `auto_vacuum = INCREMENTAL` is active so anonymous public traffic can neither evict private owner caches nor starve OAuth session writes. Public `refresh=true` recomputation updates only the requested variant on clean completion without directly evicting other variants or vetoing earlier healthy scans if the refresh fails; embedded SVG badges read only the canonical default public scan variant (`forks=false, archived=false, limit=30`) so narrower anonymous scans cannot alter shared badges; cache publication is ordered by cache-owned monotonic generations (independent of wall-clock timestamps). Authenticated profile owners can immediately withdraw all cached public snapshots and public repo entries at origin via same-origin `POST /api/profile/{username}/invalidate` (fencing any in-flight scans until they complete; downstream HTTP caches expire within 5 minutes per `Cache-Control`).
- **OAuth CSRF & open redirect protection:** Cryptographically random 32-byte `state` nonce signed in an `HttpOnly; SameSite=Lax` cookie and verified in constant time; `return_to` strictly limited to relative paths starting with a single `/`.
- **CSRF-safe logout with atomic revocation:** `POST /api/auth/logout` enforces `Sec-Fetch-Site` / `Origin` / `Referer` verification and propagates SQLite session revocation failures before clearing cookies or reporting success.
- **Bounded concurrency & DoS guards:** `tokio::sync::Semaphore` caps in-flight repository scans (default 4), `?limit=` strictly clamped to `1..=50`, strict GitHub username regex validation, per-IP rate limiting (`429 Retry-After`) that ignores `X-Forwarded-For` unless `TRUST_PROXY=true` AND the socket peer is a verified proxy IP (`TRUSTED_PROXIES` or private/loopback hop), and security headers on every response.
- **Zero-config demo mode:** Works out of the box without OAuth credentials via public GitHub scanning and the built-in offline `/demo` showcase (`/api/badge/demo.svg`).

## Local Development

### Prerequisites
- Rust `1.97+` (`cargo`)
- Node.js `22.23.4+` (`npm`, required by Astro `7.5.3`)

### 1. Build the static Astro frontend
```bash
npm ci
npm run build
```

### 2. Run the Rust server (serves both API and built UI)
```bash
cp .env.example .env
# Edit .env as needed; the Rust server automatically loads .env (and ../.env when started
# from backend/), with process environment variables always taking precedence.
cd backend
STATIC_DIR=../dist DATABASE_PATH=../data/stackscan.db cargo run
```

Open `http://localhost:8080` (or `http://localhost:8080/demo` and `http://localhost:8080/api/badge/demo.svg`).

For hot-reloading frontend work, run `npm run dev` in the root directory alongside the Rust backend on port `8080`; Vite automatically proxies `/api/*` and `/health` to `http://127.0.0.1:8080`.

## Docker Deployment (Single Container)

```bash
docker build -t stackscan:local .
docker run --rm -p 8080:8080 -v stackscan-data:/data stackscan:local
```

Or deploy directly with `render.yaml` on Render (uses Render `starter` plan with a persistent disk for SQLite WAL; note that direct Docker runs default to `TRUST_PROXY=false` while `render.yaml` sets `TRUST_PROXY=true` behind Render's edge proxy). When upgrading an existing pre-v1 SQLite volume, stop other database writers first and ensure free volume headroom for the one-time best-effort `auto_vacuum = INCREMENTAL` rebuild (startup prunes expired data and rebalances all four cache pools first, and falls back cleanly with a warning if the rebuild is deferred; if deferred, freed pages remain reusable inside SQLite without returning to the filesystem until you resolve the cause and restart the service to retry the migration).

## API Endpoints

| Method & Path | Description |
| --- | --- |
| `GET /health` | Liveness and SQLite readiness probe |
| `GET /api/scan?username=<user>` | Live SSE stream (`status`, `start`, `progress`, `done`, `error`). Supports `forks`, `archived`, `limit` (`1..=50`), `refresh`, and owner-only `private=true`. |
| `GET /api/profile/{username}` | Cached profile scan JSON (`200` on hit, `404` on miss, `401`/`403` for unauthorized `private=true`) |
| `POST /api/profile/{username}/invalidate` | Same-origin owner-only withdrawal of all cached public profile and repo snapshots at origin |
| `GET /api/badge/{username}.svg` | Embeddable SVG badge (`?theme=dark\|light&style=card\|flat`) with `ETag` and `Cache-Control` |
| `GET /api/auth/me` | Current verified session state and whether OAuth is configured |
| `GET /api/auth/login` | Starts GitHub OAuth flow (`?return_to=/path&private=false`) |
| `GET /api/auth/callback` | Validates signed `state` cookie, exchanges code, creates server-side session |
| `POST /api/auth/logout` | Same-origin verified logout that revokes the SQLite session and clears cookies |

## Verification & Testing

```bash
# Rust checks and integration/security test suite
cd backend
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked

# Frontend typecheck and static build
cd ..
npm run typecheck
npm run build
```

## License

MIT
