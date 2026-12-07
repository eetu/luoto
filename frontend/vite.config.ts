import { sveltekit } from "@sveltejs/kit/vite";
import { defineConfig } from "vite";

// Dev: `umpio ui --no-open` serves the API on :7878 and Vite proxies /api to it, terminals'
// WebSockets included. The backend checks the Host header, hence changeOrigin, and the Origin
// of writes and terminals, which it takes only from its own port.
export default defineConfig({
  plugins: [sveltekit()],
  server: {
    host: "127.0.0.1",
    strictPort: true,
    proxy: {
      "/api": {
        target: "http://127.0.0.1:7878",
        changeOrigin: true,
        ws: true,
        headers: { origin: "http://127.0.0.1:7878" },
      },
    },
  },
});
