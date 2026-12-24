import { defineConfig } from 'astro/config';

// Static frontend assets served directly by the Rust Axum binary via ServeDir.
export default defineConfig({
  output: 'static',
  vite: {
    server: {
      proxy: {
        '/api': 'http://127.0.0.1:8080',
        '/health': 'http://127.0.0.1:8080',
      },
    },
  },
});
