# frontend

SvelteKit (runes) SPA, adapter-static to `dist/`, embedded into `umpio` by rust-embed (the
`cli/build.rs` re-embeds on rebuild). halo-design tokens in `src/lib/styles/halo.css`
(verbatim copy of the family file; `fonts.css` bundles its fonts, as the page fetches
nothing off this machine); halo-interaction shell: env list and the vault
(navigate), an env's egress view or the vault view of every env's credentials (surface,
`app.view`), subject panel (host, request, env, vault or one credential) and status bar.

- `src/lib/api.ts` is the only fetch layer. The API's types are generated from the Rust
  structs into `src/lib/generated/api.ts` (`just types`; never edit it) and re-exported by
  `src/lib/types.ts`, which holds only UI-side types. The e2e fixtures (`e2e/fixtures/*.ts`,
  real responses) `satisfies` their generated type. The token comes from the `#token=`
  fragment into sessionStorage.
- Shared state lives in `src/lib/stores/app.svelte.ts`; panels read it directly.
- Live updates: fetch-based SSE (`followEvents`) so the token can travel in a header.
- One context menu (`menu.svelte.ts` + `ContextMenu.svelte`), one `Modal`.
- Text written by the sandbox (request reasons) is rendered as plain text in an
  "untrusted" block — never as HTML, never pre-filled into commands, never in a browser
  notification (`notify.svelte.ts`). The one field it fills is a variable request's plain
  value, shown beside it as the sandbox's.
- The panel (`Dock.svelte`, `terminals.svelte.ts`) sits under the surface, as VS Code's:
  its terminal and its output (`OutputView.svelte`, what the env's installs printed, read
  while shown; an install approved in the UI opens it). Shells of every env stay mounted and
  hidden (never fitted while hidden), xterm.js loaded lazily with Unicode 11 widths (the env's
  emulator counts so), OSC 8 swallowed and no clipboard or link addon. A split (`group`) shows
  its shells side by side; the list on the right holds the env's shells, a split's joined by
  tree lines. The env holds each shell: a reload lists them again (`restore`, splits and
  widths from sessionStorage), a socket that drops without a word reconnects with backoff and
  takes no input meanwhile, and `{"reset":true}` clears the terminal for the screen that
  follows; closing a shell ends it. Deliberate breaks of halo-interaction: a focused terminal
  takes every key, Escape included (only the panel's, the split's and the palette's keys get
  through); right-click on it opens the app's menu although xterm puts a textarea there; the
  list's items are buttons with `aria-current`, each holding a close button. Output is binary
  frames acknowledged once drawn (`{"ack":n}`); text frames are umpio's own.
- Region sizes (env list, side panel, the panel, its list) are dragged on `Splitter`
  (arrows nudge, a double-click resets) and kept per browser by `layout.svelte.ts`.
- The command palette (`CommandPalette.svelte` on the one Modal, `commands.svelte.ts`):
  ⇧⌘P (Ctrl+Shift+P) and F1, which browsers that keep Ctrl+Shift+P for a private window
  leave alone. `+page.svelte` lists the commands; one the moment rules out stays listed,
  greyed with why. The status bar holds the live-events light, outcomes and the regions'
  toggles (env list ⌘B, panel ⌘J, side panel ⌥⌘B; folded per browser, `layout.svelte.ts`);
  each region also hides by its X, which stays in its corner as it scrolls. Under 700px the
  env list is a drawer behind the header's menu: a pick, Escape or its veil closes it, and
  what lies behind the veil is `inert`. The runtime is in the env panel.
- Settings (`SettingsDialog.svelte`, the header's gear) hold the theme (`theme.svelte.ts`):
  auto, light or dark, written as the theme shown to `<html data-theme>`, which halo.css keys
  off; app.html sets it before the first paint. The Modal keeps Tab inside it.
- `yarn validate` = typecheck + lint + format. Vendored yarn: `node .yarn/releases/yarn-*.cjs`.
- Glyph: the islet outline is the accent (orange stroke over currentColor waves) instead of the
  family's warm dot, which read as a figure above the islet. Still exactly one accent element.
