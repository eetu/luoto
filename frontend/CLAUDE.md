# frontend

SvelteKit (runes) SPA, adapter-static to `dist/`, embedded into `luoto` by rust-embed (the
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
- The terminal dock (`Dock.svelte`, `terminals.svelte.ts`) sits under the surface, shells of
  every env mounted and hidden (never fitted while hidden), xterm.js loaded lazily with
  Unicode 11 widths (the env's emulator counts so), OSC 8 swallowed and no clipboard or link
  addon. The env holds each shell: a reload lists them again (`restore`), a socket that drops
  without a word reconnects with backoff and takes no input meanwhile, and `{"reset":true}`
  clears the terminal for the screen that follows; closing a tab ends its shell. Deliberate
  breaks of halo-interaction: a focused terminal takes every key, Escape included (only the
  dock's and the palette's keys get through); right-click on it opens the app's menu although
  xterm puts a textarea there; its tabs are buttons with `aria-current`, each holding a close
  button. Output is binary frames acknowledged once drawn (`{"ack":n}`); text frames are
  luoto's own.
- The command palette (`CommandPalette.svelte` on the one Modal, `commands.svelte.ts`):
  ⇧⌘P (Ctrl+Shift+P) and F1, which browsers that keep Ctrl+Shift+P for a private window
  leave alone. `+page.svelte` lists the commands; one the moment rules out stays listed,
  greyed with why. The status bar holds outcomes and the terminal's toggle; the runtime and
  the live-events light sit at the top of the side panel.
- `yarn validate` = typecheck + lint + format. Vendored yarn: `node .yarn/releases/yarn-*.cjs`.
- Glyph: the islet outline is the accent (orange stroke over currentColor waves) instead of the
  family's warm dot, which read as a figure above the islet. Still exactly one accent element.
