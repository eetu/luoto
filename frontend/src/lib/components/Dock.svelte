<script lang="ts">
  import Maximize2 from "@lucide/svelte/icons/maximize-2";
  import Minimize2 from "@lucide/svelte/icons/minimize-2";
  import PanelBottomClose from "@lucide/svelte/icons/panel-bottom-close";
  import Plus from "@lucide/svelte/icons/plus";
  import X from "@lucide/svelte/icons/x";

  import CopyCommand from "$lib/components/CopyCommand.svelte";
  import Modal from "$lib/components/Modal.svelte";
  import { activeMenu, openMenu } from "$lib/menu.svelte";
  import { app } from "$lib/stores/app.svelte";
  import {
    clearSession,
    closeDock,
    closeSession,
    copySelection,
    dock,
    DOCK_KEY,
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
    select,
    type Session,
    takeBack,
    toggleDock,
  } from "$lib/terminals.svelte";

  // The terminal dock under the env's surface. Every session's pane stays mounted, hidden when
  // its env or tab isn't shown, so switching envs leaves its shells running; the env holds them
  // past this page, so each running env's come back as tabs after a reload.

  const env = $derived(app.view === "env" ? app.env : null);
  const tabs = $derived(dock.sessions.filter((s) => s.env === env));
  const up = $derived(env !== null && running(env));
  const shown = $derived(dock.open && env !== null);
  const active = $derived(tabs.find((s) => dock.active[s.env] === s.key));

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
      { label: "Close", run: () => void requestClose(s.key), danger: true },
    ]);
  }

  function tabMenu(e: MouseEvent, s: Session) {
    openMenu(e, `${label(s)} · ${s.env}`, [
      { label: "Close", run: () => void requestClose(s.key), danger: true, hint: "middle-click" },
    ]);
  }
</script>

<svelte:window onkeydown={onKey} />

<section class="dock" class:max={dock.maximised} hidden={!shown} aria-label="terminal">
  <div class="bar">
    <!-- A tab holds its close button, which ARIA's tabs can't: a list of buttons instead. -->
    <ul class="tabs" aria-label="terminals">
      {#each tabs as s (s.key)}
        {@const on = dock.active[s.env] === s.key}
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
            {label(s)}{#if s.end}<span class="end">{s.end}</span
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
    {#if up && env}
      <button
        class="icon"
        aria-label="new shell"
        title="new shell in {env}"
        onclick={() => newShell(env)}><Plus size={14} /></button
      >
    {/if}
    <span class="spacer"></span>
    <button
      class="icon"
      aria-label="maximise terminal"
      aria-pressed={dock.maximised}
      title={dock.maximised ? "restore" : "maximise"}
      onclick={() => (dock.maximised = !dock.maximised)}
    >
      {#if dock.maximised}<Minimize2 size={14} />{:else}<Maximize2 size={14} />{/if}
    </button>
    <button
      class="icon"
      aria-label="close terminal panel"
      title="close ({DOCK_KEY}); shells keep running"
      onclick={closeDock}><PanelBottomClose size={14} /></button
    >
  </div>

  <div class="body">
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
    {#if active?.state === "elsewhere"}
      <div class="note over">
        <p>{label(active)} is shown in another tab</p>
        <button class="btn" onclick={() => takeBack(active.key)}>Show it here</button>
      </div>
    {/if}
    {#each dock.sessions as s (s.key)}
      <div
        class="pane untrusted"
        hidden={!(s.env === env && dock.active[s.env] === s.key)}
        role="presentation"
        oncontextmenucapture={(e) => paneMenu(e, s)}
        {@attach mountTerminal(s.key)}
      ></div>
    {/each}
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
    display: flex;
    flex: 0 0 clamp(200px, 42%, 560px);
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

  .bar {
    display: flex;
    gap: 6px;
    align-items: center;
    padding: 4px 8px;
    border-bottom: 1px solid var(--halo-border);
  }

  .tabs {
    display: flex;
    flex-wrap: wrap;
    gap: 4px;
    align-items: center;
    min-width: 0;
    margin: 0;
    padding: 0;
    list-style: none;
  }

  .tab {
    display: inline-flex;
    align-items: center;
    border: 1px solid transparent;
    border-radius: var(--halo-radius);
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
    padding: 5px 4px 5px 8px;
  }

  .tab.ended > .pick {
    color: var(--halo-text-muted);
  }

  .end {
    margin-left: 6px;
    color: var(--halo-text-muted);
    font-size: 11px;
  }

  .x {
    display: inline-flex;
    padding: 6px;
    color: var(--halo-text-muted);
  }

  .x:hover {
    color: var(--halo-text-main);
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

  .icon[aria-pressed="true"] {
    background: var(--halo-accent-soft);
    color: var(--halo-accent);
  }

  .body {
    position: relative;
    flex: 1;
    min-height: 0;
  }

  .note {
    margin: 0;
    padding: 14px 16px;
    font-size: 13px;
  }

  .note p {
    margin: 0 0 8px;
  }

  .note.over {
    position: absolute;
    z-index: 1;
    inset: 6px 8px auto;
    border-radius: var(--halo-radius);
    background: var(--halo-bg-main);
  }

  .pane {
    position: absolute;
    inset: 6px 8px 8px;
    padding: 4px 0 4px 8px;
  }

  .pane :global(.xterm) {
    height: 100%;
  }

  /* xterm paints its viewport black, a little taller than the rows it draws. */
  .pane :global(.xterm .xterm-viewport) {
    background-color: transparent;
  }
</style>
