import type { Overview } from "../../src/lib/types";

export default {
  envs: [
    {
      agents: [],
      denied_recent: 1,
      dev: "running",
      dir: "/home/me/dev/web",
      mount: null,
      remote: null,
      branch: null,
      error: null,
      gate: "running",
      name: "web",
      open: null,
      pending: 0,
      repos: [],
    },
  ],
  desktop_notifications: false,
  instance: "umpio",
  runtime: "podman 6.1.4, in umpio's VM",
  vault: {
    envs: [{ bindings: [], env: "web", missing: [] }],
    loaded_refs: [],
    locked: true,
    started: "2026-11-03T14:51:04.846862344Z",
    swap_kib: 0,
    swap_max: "0",
    version: "0.1.0",
  },
  vault_state: "unused",
  error: null,
} satisfies Overview;
