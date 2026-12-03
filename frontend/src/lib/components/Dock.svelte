<script lang="ts">
  import Columns2 from "@lucide/svelte/icons/columns-2";
  import Maximize2 from "@lucide/svelte/icons/maximize-2";
  import Minimize2 from "@lucide/svelte/icons/minimize-2";
  import Plus from "@lucide/svelte/icons/plus";
  import SquareTerminal from "@lucide/svelte/icons/square-terminal";
  import X from "@lucide/svelte/icons/x";

  import CopyCommand from "$lib/components/CopyCommand.svelte";
  import Modal from "$lib/components/Modal.svelte";
  import OutputView from "$lib/components/OutputView.svelte";
  import Splitter from "$lib/components/Splitter.svelte";
  import { layout, saveLayout } from "$lib/layout.svelte";
  import { activeMenu, openMenu } from "$lib/menu.svelte";
  import { app } from "$lib/stores/app.svelte";
  import {
    activate,
    clearSession,
    closeDock,
    closeSession,
    copySelection,
    dock,
    DOCK_KEY,
    evenWidths,
    focusSession,
    hasSelection,
    isDockKey,
    label,
    MAC,
    mountTerminal,
    newShell,
    requestClose,
    restore,
    running,
    saveGroups,
    select,
    type Session,
    setWidths,
    showView,
    split,
    SPLIT_KEY,
    takeBack,
    toggleDock,
    type View,
  } from "$lib/terminals.svelte";

  // The panel under the env's surface, as VS Code's: its terminal and its output. Every shell's
  // pane stays mounted, hidden when its env or split isn't shown, so switching envs leaves its
  // shells running; the env holds them past this page, so each running env's come back after a
  // reload. A split shows its shells side by side; the list on the right holds every shell of
  // the env, a split's joined by tree lines.

  const VIEWS: { id: View; name: string }[] = [
    { id: "terminal", name: "terminal" },
    { id: "output", name: "output" },
  ];
  const DOCK_MIN = 120;
  /** What the surface keeps above the panel, px. */
  const SURFACE_MIN = 80;
  const PANE_MIN = 80;
  const LIST = 168;
  const LIST_MIN = 110;
  const LIST_MAX = 360;

  const env = $derived(app.view === "env" ? app.env : null);
  const tabs = $derived(dock.sessions.filter((s) => s.env === env));
  const up = $derived(env !== null && running(env));
  const shown = $derived(dock.open && env !== null);
  const active = $derived(tabs.find((s) => dock.active[s.env] === s.key));
  /** The shells shown side by side: the active one's split. */
  const group = $derived(active ? tabs.filter((s) => s.group === active.group) : []);
  const weights = $derived(group.map((s) => dock.widths[s.key] ?? 1));
  const total = $derived(weights.reduce((a, b) => a + b, 0));
  /** Where each shown shell starts and how wide it is, in % of the panes. */
  const places = $derived.by(() => {
    const at: Record<string, { left: number; width: number }> = {};
    let left = 0;
    group.forEach((s, i) => {
      const width = (weights[i] / total) * 100;
      at[s.key] = { left, width };
      left += width;
    });
    return at;
  });

  let height = $state(0);
  /** The height of the column the panel shares with the surface. */
  let room = $state(0);
  let panesWidth = $state(0);
  const tall = $derived(
    layout.sizes.dock === null
      ? null
      : Math.max(DOCK_MIN, Math.min(layout.sizes.dock, room ? room - SURFACE_MIN : Infinity)),
  );
  const listWidth = $derived(layout.sizes.list ?? LIST);

  const measureRoom = (node: HTMLElement) => {
    const column = node.parentElement;
    if (!column) return;
    const seen = new ResizeObserver(() => (room = column.clientHeight));
    seen.observe(column);
    return () => seen.disconnect();
  };

  $effect(() => {
    for (const e of app.overview?.envs ?? []) {
      if (e.dev === "running") void restore(e.name);
    }
  });

  /** The session a context menu was opened over: the cursor goes back to it once it closes. */
  let menuFor: string | null = null;
  $effect(() => {
    if (!activeMenu() && menuFor) {
      focusSession(menuFor);
      menuFor = null;
    }
  });

  function onKey(e: KeyboardEvent) {
    if (!isDockKey(e)) return;
    // A dialog takes every key.
    if (document.querySelector("[role=dialog]")) return;
    e.preventDefault();
    if (app.env) toggleDock();
  }

  /** Arrows move between the panel's views, the focus staying on their tabs. */
  function viewKey(e: KeyboardEvent) {
    if (e.key !== "ArrowLeft" && e.key !== "ArrowRight") return;
    e.preventDefault();
    const at = VIEWS.findIndex((v) => v.id === dock.view);
    const next = VIEWS[(at + (e.key === "ArrowRight" ? 1 : VIEWS.length - 1)) % VIEWS.length].id;
    showView(next, false);
    document.getElementById(`view-${next}`)?.focus();
  }

  /** Shell `i` of the split `size` px wide, the one after it taking up the difference. */
  function resizePane(i: number, size: number) {
    const next = [...weights];
    const pair = next[i] + next[i + 1];
    next[i] = (size / panesWidth) * total;
    next[i + 1] = pair - next[i];
    setWidths(group[0].key, next);
  }

  const splitItem = (s: Session) => ({
    label: "Split",
    run: () => split(s.key),
    disabled: !running(s.env),
    hint: running(s.env) ? SPLIT_KEY : `env ${s.env} is not running`,
  });

  function paneMenu(e: MouseEvent, s: Session) {
    menuFor = s.key;
    const copyKey = MAC ? "⌘C" : "Ctrl+Shift+C";
    openMenu(e, `${label(s)} · ${s.env}`, [
      {
        label: "Copy",
        run: () => copySelection(s.key),
        disabled: !hasSelection(s.key),
        hint: hasSelection(s.key) ? copyKey : "select text first",
      },
      { label: "Clear", run: () => clearSession(s.key) },
      splitItem(s),
      { label: "Close", run: () => void requestClose(s.key), danger: true },
    ]);
  }

  function tabMenu(e: MouseEvent, s: Session) {
    openMenu(e, `${label(s)} · ${s.env}`, [
      splitItem(s),
      { label: "Close", run: () => void requestClose(s.key), danger: true, hint: "middle-click" },
    ]);
  }

  /** A shell's line in its split, for the list: ┌ ├ └, or nothing alone. */
  function tree(s: Session): string {
    const mates = tabs.filter((x) => x.group === s.group);
    if (mates.length < 2) return "";
    return mates[0].key === s.key ? "┌" : mates.at(-1)?.key === s.key ? "└" : "├";
  }
</script>

<svelte:window onkeydown={onKey} />

<section
  class="dock"
  class:max={dock.maximised}
  hidden={!shown}
  aria-label="panel"
  style:--dock={tall === null ? undefined : `${tall}px`}
  bind:offsetHeight={height}
  {@attach measureRoom}
>
  {#if !dock.maximised}
    <div class="edge-y">
      <Splitter
        axis="y"
        grow={-1}
        value={height}
        min={DOCK_MIN}
        max={Math.max(DOCK_MIN, room - SURFACE_MIN)}
        label="resize the panel"
        onchange={(n) => (layout.sizes.dock = n)}
        onend={saveLayout}
        onreset={() => {
          layout.sizes.dock = null;
          saveLayout();
        }}
      />
    </div>
  {/if}
  <div class="bar">
    <div class="views" role="tablist" aria-label="panel">
      {#each VIEWS as v (v.id)}
        {@const on = dock.view === v.id}
        <button
          role="tab"
          id="view-{v.id}"
          class:on
          aria-selected={on}
          aria-controls="panel-{v.id}"
          tabindex={on ? 0 : -1}
          onclick={() => showView(v.id)}
          onkeydown={viewKey}
          >{v.name}{#if v.id === "output" && env && dock.installing === env}<span
              class="dot"
              title="installing"
            ></span>{/if}</button
        >
      {/each}
    </div>
    <span class="spacer"></span>
    {#if dock.view === "terminal" && up && env}
      <button
        class="icon"
        aria-label="new shell"
        title="new shell in {env}"
        onclick={() => newShell(env)}><Plus size={14} /></button
      >
      <button
        class="icon"
        aria-label="split shell"
        title={active
          ? `split: a new shell beside ${label(active)} (${SPLIT_KEY})`
          : "split: open a shell first"}
        disabled={!active}
        onclick={() => active && split(active.key)}><Columns2 size={14} /></button
      >
    {/if}
    <button
      class="icon"
      aria-label="maximise panel"
      aria-pressed={dock.maximised}
      title={dock.maximised ? "restore" : "maximise"}
      onclick={() => (dock.maximised = !dock.maximised)}
    >
      {#if dock.maximised}<Minimize2 size={14} />{:else}<Maximize2 size={14} />{/if}
    </button>
    <button
      class="icon"
      aria-label="hide panel"
      title="hide ({DOCK_KEY}); shells keep running"
      onclick={closeDock}><X size={14} /></button
    >
  </div>

  <div class="body">
    <div
      class="terms"
      id="panel-terminal"
      role="tabpanel"
      aria-labelledby="view-terminal"
      hidden={dock.view !== "terminal"}
    >
      <div class="panes" bind:clientWidth={panesWidth}>
        {#if env && !up && tabs.length === 0}
          <div class="note">
            <p>env <b>{env}</b> is not running</p>
            <CopyCommand cmd="luoto up -e {env}" />
          </div>
        {:else if env && tabs.length === 0}
          <p class="note muted">
            no shell open: <button class="btn" onclick={() => newShell(env)}>New shell</button>
            {DOCK_KEY} closes this panel and leaves a shell's keys
          </p>
        {/if}
        {#each dock.sessions as s (s.key)}
          {@const at = s.env === env ? places[s.key] : undefined}
          <div
            class="pane"
            class:beside={!!at && at.left > 0}
            hidden={!at}
            style:left={at ? `${at.left}%` : undefined}
            style:width={at ? `${at.width}%` : undefined}
            onfocusin={() => activate(s.key)}
          >
            <div
              class="term"
              role="presentation"
              oncontextmenucapture={(e) => paneMenu(e, s)}
              {@attach mountTerminal(s.key)}
            ></div>
            {#if s.state === "elsewhere"}
              <div class="note over">
                <p>{label(s)} is shown in another tab</p>
                <button class="btn" onclick={() => takeBack(s.key)}>Show it here</button>
              </div>
            {/if}
          </div>
        {/each}
        {#each group.slice(0, -1) as s, i (s.key)}
          {@const at = places[s.key]}
          {@const pair = ((weights[i] + weights[i + 1]) / total) * panesWidth}
          <div class="edge pane-edge" style:left="{at.left + at.width}%">
            <Splitter
              axis="x"
              value={(weights[i] / total) * panesWidth}
              min={PANE_MIN}
              max={Math.max(PANE_MIN, pair - PANE_MIN)}
              label="resize {label(s)} and {label(group[i + 1])}"
              onchange={(n) => resizePane(i, n)}
              onend={saveGroups}
              onreset={() => evenWidths(s.key)}
            />
          </div>
        {/each}
      </div>
      {#if tabs.length}
        <div class="edge list-edge" style:right="{listWidth}px">
          <Splitter
            axis="x"
            grow={-1}
            value={listWidth}
            min={LIST_MIN}
            max={LIST_MAX}
            label="resize the list of shells"
            onchange={(n) => (layout.sizes.list = n)}
            onend={saveLayout}
            onreset={() => {
              layout.sizes.list = null;
              saveLayout();
            }}
          />
        </div>
        <!-- A shell's item holds its close button, which ARIA's tabs can't: a list of buttons. -->
        <ul class="list" aria-label="terminals" style:--list="{listWidth}px">
          {#each tabs as s (s.key)}
            {@const on = dock.active[s.env] === s.key}
            {@const line = tree(s)}
            <li class="tab" class:on class:ended={s.state === "ended"}>
              <button
                class="pick"
                aria-current={on ? "true" : undefined}
                title={s.end ?? `${label(s)} in ${s.env}`}
                onclick={() => select(s.key)}
                onauxclick={(e) => {
                  if (e.button === 1) void requestClose(s.key);
                }}
                oncontextmenu={(e) => tabMenu(e, s)}
              >
                {#if line}<span class="tree" aria-hidden="true">{line}</span>{/if}
                <SquareTerminal size={13} aria-hidden="true" />
                <span class="name">{label(s)}</span>{#if s.end}<span class="end">{s.end}</span
                  >{:else if s.state === "reconnecting"}<span class="end">reconnecting</span
                  >{:else if s.state === "elsewhere"}<span class="end">in another tab</span>{/if}
              </button>
              <button
                class="x"
                aria-label="close {label(s)}"
                title={s.state === "ended" ? "close" : "close: ends the shell and what runs in it"}
                onclick={() => void requestClose(s.key)}><X size={12} /></button
              >
            </li>
          {/each}
        </ul>
      {/if}
    </div>
    <div
      class="out"
      id="panel-output"
      role="tabpanel"
      aria-labelledby="view-output"
      hidden={dock.view !== "output"}
    >
      <OutputView {env} shown={shown && dock.view === "output"} />
    </div>
  </div>
</section>

{#if dock.confirmClose}
  {@const closing = dock.sessions.find((s) => s.key === dock.confirmClose)}
  <Modal
    open={true}
    title="Close {closing ? label(closing) : 'the shell'}?"
    onClose={() => (dock.confirmClose = null)}
    onConfirm={() => {
      const key = dock.confirmClose;
      dock.confirmClose = null;
      if (key) closeSession(key);
    }}
  >
    {#snippet body()}
      <p>Something runs in it (an agent, a build): closing ends that too.</p>
    {/snippet}
    {#snippet footer()}
      <button class="btn" onclick={() => (dock.confirmClose = null)}>Keep it</button>
      <button
        class="btn danger"
        onclick={() => {
          const key = dock.confirmClose;
          dock.confirmClose = null;
          if (key) closeSession(key);
        }}>Close it</button
      >
    {/snippet}
  </Modal>
{/if}

<style>
  .dock {
    position: relative;
    display: flex;
    /* Whatever its size, the surface keeps 80px above it (SURFACE_MIN). */
    flex: 0 0 min(var(--dock, clamp(200px, 42%, 560px)), calc(100% - 80px));
    flex-direction: column;
    min-height: 0;
    border-top: 1px solid var(--halo-border);
    background: var(--halo-bg-main);
  }

  .dock[hidden] {
    display: none;
  }

  .dock.max {
    flex: 1 1 auto;
  }

  /* Short of the corners, where the side panels' edges run. */
  .edge-y {
    position: absolute;
    z-index: 5;
    top: 0;
    right: 4px;
    left: 4px;
    height: 0;
  }

  .bar {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
    align-items: center;
    padding: 4px 8px;
    border-bottom: 1px solid var(--halo-border);
  }

  .views {
    display: flex;
    gap: 4px;
  }

  /* Selected as an env in the list is: the accent's border and soft fill. */
  .views button {
    padding: 4px 8px;
    border: 1px solid transparent;
    border-radius: var(--halo-radius);
    background: none;
    color: var(--halo-text-muted);
    font-family: var(--halo-font-heading);
    font-size: 11px;
    letter-spacing: 0.06em;
    text-transform: uppercase;
  }

  .views button:hover {
    color: var(--halo-text-main);
  }

  .views button.on {
    border-color: var(--halo-accent);
    background: var(--halo-accent-soft);
    color: var(--halo-text-main);
  }

  .dot {
    display: inline-block;
    width: 6px;
    height: 6px;
    margin-left: 6px;
    border-radius: 50%;
    background: var(--halo-accent);
    vertical-align: middle;
  }

  .spacer {
    flex: 1;
  }

  .icon {
    display: inline-flex;
    padding: 4px;
    border: 1px solid transparent;
    border-radius: var(--halo-radius);
    background: none;
    color: var(--halo-text-muted);
  }

  .icon:hover {
    color: var(--halo-text-main);
  }

  .icon:disabled {
    opacity: 0.5;
    cursor: default;
  }

  .icon[aria-pressed="true"] {
    background: var(--halo-accent-soft);
    color: var(--halo-accent);
  }

  /* What doesn't fit a small panel is cut, never spilled over what lies below it. */
  .body {
    display: flex;
    flex: 1;
    min-height: 0;
    overflow: hidden;
  }

  .terms,
  .out {
    flex: 1;
    min-width: 0;
    min-height: 0;
  }

  .terms {
    position: relative;
    display: flex;
    container: terms / inline-size;
  }

  .terms[hidden],
  .out[hidden] {
    display: none;
  }

  .panes {
    position: relative;
    flex: 1;
    min-width: 0;
    margin: 6px 0 8px 8px;
  }

  .note {
    margin: 0;
    padding: 8px;
    font-size: 13px;
  }

  .note p {
    margin: 0 0 8px;
  }

  .note.over {
    position: absolute;
    z-index: 1;
    inset: 0 0 auto;
    border-radius: var(--halo-radius);
    background: var(--halo-bg-main);
  }

  .pane {
    position: absolute;
    top: 0;
    bottom: 0;
  }

  .term {
    position: absolute;
    inset: 0;
    padding: 4px 0 4px 8px;
    border-radius: var(--halo-radius);
    background: var(--halo-bg-light);
  }

  /* A gap between a split's shells. */
  .pane.beside > .term {
    left: 6px;
  }

  .term :global(.xterm) {
    height: 100%;
  }

  /* xterm paints its viewport black, a little taller than the rows it draws. */
  .term :global(.xterm .xterm-viewport) {
    background-color: transparent;
  }

  .edge {
    position: absolute;
    z-index: 5;
    top: 0;
    bottom: 0;
    width: 0;
  }

  .pane-edge {
    margin-left: 3px;
  }

  .list {
    flex: 0 0 var(--list);
    min-width: 0;
    margin: 0 0 0 8px;
    padding: 4px;
    overflow-y: auto;
    border-left: 1px solid var(--halo-border);
    list-style: none;
  }

  .tab {
    display: flex;
    align-items: center;
    border: 1px solid transparent;
    border-radius: var(--halo-radius);
  }

  .tab:hover:not(.on) {
    background: var(--halo-bg-light);
  }

  .tab.on {
    border-color: var(--halo-accent);
    background: var(--halo-accent-soft);
  }

  .tab > button {
    border: none;
    background: none;
    color: var(--halo-text-main);
    font-size: 12px;
  }

  .pick {
    display: flex;
    flex: 1;
    gap: 5px;
    align-items: center;
    min-width: 0;
    padding: 4px 2px 4px 6px;
    text-align: left;
  }

  .tab.ended > .pick {
    color: var(--halo-text-muted);
  }

  .tree {
    flex: none;
    width: 1ch;
    color: var(--halo-text-muted);
    font-family: ui-monospace, "SF Mono", Menlo, Consolas, monospace;
  }

  .name {
    flex: none;
  }

  .end {
    overflow: hidden;
    color: var(--halo-text-muted);
    font-size: 11px;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .x {
    display: inline-flex;
    flex: none;
    padding: 6px;
    color: var(--halo-text-muted);
    opacity: 0;
  }

  .tab:hover > .x,
  .tab.on > .x,
  .x:focus-visible {
    opacity: 1;
  }

  .x:hover {
    color: var(--halo-text-main);
  }

  /* Narrow, as VS Code's: the list keeps each shell's line and icon, its name still read. */
  @container terms (max-width: 480px) {
    .list {
      flex: none;
    }

    .list-edge,
    .x {
      display: none;
    }

    .name,
    .end {
      position: absolute;
      width: 1px;
      height: 1px;
      overflow: hidden;
      clip-path: inset(50%);
      white-space: nowrap;
    }
  }
</style>
