import type { Installs } from "../../src/lib/types";

export default {
  read: true,
  tools: [
    {
      name: "node",
      wanted: "24",
      from: ".tool-versions",
      have: "installed",
      version: "24.11.1",
    },
    { name: "emsdk", wanted: "6.0.2", from: "this env", have: "missing", version: null },
  ],
  packages: [{ name: "libgbm1", from: "this env", have: "installed" }],
  commands: [],
  deps_current: true,
  hosts: [],
  last: {
    packages: { at: "2026-12-01T07:52:10Z", failed: null, denied: [] },
    tools: {
      at: "2026-12-01T07:54:31Z",
      failed: "mise install in /workspace failed",
      denied: ["storage.googleapis.com"],
    },
    commands: null,
  },
} satisfies Installs;
