import { defineConfig } from 'astro/config';

const USERNAME_PATH_RE = /^\/([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,37}[a-zA-Z0-9])?)$/;
const RESERVED_DEV_PATHS = new Set(['health', 'profile', 'api', 'src', 'node_modules']);

// Static frontend assets served directly by the Rust Axum binary via ServeDir.
export default defineConfig({
  output: 'static',
  vite: {
    plugins: [
      {
        name: 'stackscan-dev-profile-rewrite',
        configureServer(server) {
          server.middlewares.use((req, _res, next) => {
            if (!req.url || req.method !== 'GET') {
              next();
              return;
            }
            const [pathname, search = ''] = req.url.split('?');
            const match = pathname ? USERNAME_PATH_RE.exec(pathname) : null;
            if (match && !RESERVED_DEV_PATHS.has(match[1].toLowerCase())) {
              const params = new URLSearchParams(search);
              params.set('username', match[1]);
              req.url = `/profile?${params.toString()}`;
            }
            next();
          });
        },
      },
    ],
    server: {
      proxy: {
        '/api': 'http://127.0.0.1:8080',
        '/health': 'http://127.0.0.1:8080',
      },
    },
  },
});
