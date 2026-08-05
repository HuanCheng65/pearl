import { defineConfig } from 'vite'
import { svelte } from '@sveltejs/vite-plugin-svelte'

// Tauri serves the built files from disk and the dev server over a fixed port,
// so neither may be guessed at. The host is pinned to loopback for the same
// reason the tunnel is: a dev server on every interface is a dev server the
// network can reach.
export default defineConfig({
  plugins: [svelte()],
  clearScreen: false,
  server: {
    host: '127.0.0.1',
    port: 5173,
    strictPort: true,
  },
  build: {
    // Matches the WebView floor Tauri ships against: Chromium on Windows,
    // WebKit elsewhere. Both have had top-level await and the 2022 syntax
    // this targets for years.
    target: 'es2022',
    sourcemap: true,
  },
})
