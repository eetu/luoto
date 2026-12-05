<script lang="ts">
  import Bot from "@lucide/svelte/icons/bot";
  import Lock from "@lucide/svelte/icons/lock";
  import LockOpen from "@lucide/svelte/icons/lock-open";
  import Plus from "@lucide/svelte/icons/plus";
  import X from "@lucide/svelte/icons/x";

  import { api } from "$lib/api";
  import VmDiskStatus from "$lib/components/VmDiskStatus.svelte";
  import { openMenu } from "$lib/menu.svelte";
  import {
    act,
    app,
    copyText,
    openLeft,
    openVault,
    plural,
    selectEnv,
    stopEnv,
    vaultAction,
  } from "$lib/stores/app.svelte";
  import { DOCK_KEY, openDock, showView } from "$lib/terminals.svelte";
  import type { AgentNow, EnvRow } from "$lib/types";

  let {
    onNew,
    onPick,
    onHide,
    hideTitle = "hide",
  }: {
    onNew: () => void;
    /** An env, the vault or New env was picked: a drawer holding the list closes. */
    onPick?: () => void;
    /** Hide the list, as its X does; `hideTitle` says how else. */
    onHide?: () => void;
    hideTitle?: string;
  } = $props();

  const NEWS: Record<string, string> = {
    working: "working",
    done: "done with its turn",
    blocked: "waiting on you",
    error: "stopped on an error",
  };

  /** One pill for an env's agents, the one that needs you first; each agent in its title. */
  function agentsPill(agents: AgentNow[]) {
    if (agents.length === 0) return null;
    const waiting = agents.some((a) => a.state === "blocked");
    const done = agents.some((a) => a.state === "done" || a.state === "error");
    return {
      text: waiting ? "waiting" : done ? "done" : "working",
      accent: waiting,
      title: agents.map((a) => `${a.agent ?? "an agent"}: ${NEWS[a.state] ?? a.state}`).join("\n"),
    };
  }

  const vault = $derived(app.overview?.vault ?? null);
  // Secrets the envs' credentials need and the vault lacks: an unlock reads them.
  const missing = $derived(vault?.envs.reduce((n, e) => n + e.missing.length, 0) ?? 0);

  // How many credentials the vault holds secrets for, across envs.
  const bindings = $derived(vault?.envs.reduce((n, e) => n + e.bindings.length, 0) ?? 0);

  function vaultMenu(e: MouseEvent) {
    const locked = vault?.locked ?? true;
    const off = !vault ? "not running" : undefined;
    openMenu(e, "vault", [
      {
        label: "Unlock",
        run: () => void vaultAction("unlock"),
        disabled: !vault || (!locked && missing === 0),
        hint: off ?? (!locked ? (missing ? `${missing} missing` : "unlocked") : undefined),
      },
      {
        label: "Read secrets again",
        run: () => void vaultAction("reload"),
        disabled: !vault || locked,
        hint: off ?? (locked ? "locked" : plural(vault?.loaded_refs.length ?? 0, "secret")),
      },
      {
        label: "Lock",
        run: () => void vaultAction("lock"),
        disabled: !vault || locked,
        hint: off ?? (locked ? "locked" : plural(bindings, "credential")),
      },
    ]);
  }

  /** The env's terminal: shown, with a shell when it has none. */
  async function terminal(name: string) {
    await selectEnv(name);
    showView("terminal", false);
    openDock();
  }

  function menu(e: MouseEvent, env: EnvRow) {
    const running = env.dev === "running";
    openMenu(e, env.name, [
      {
        label: "Start",
        run: () => void act("starting…", () => api.action(env.name, "up"), `${env.name} is up`),
        disabled: running,
        hint: running ? "running" : undefined,
      },
      {
        label: "Stop",
        run: () => void stopEnv(env.name),
        disabled: !running,
        hint: running ? undefined : "stopped",
      },
      {
        label: "Open terminal",
        run: () => void terminal(env.name),
        disabled: !running,
        hint: running ? DOCK_KEY : "stopped",
      },
      {
        label: "Rebuild dev container",
        run: () =>
          void act("rebuilding…", () => api.action(env.name, "rebuild"), `${env.name} rebuilt`),
      },
      env.open
        ? {
            label: "Close egress",
            run: () =>
              void act("closing…", () => api.action(env.name, "close"), `${env.name}: rules only`),
            hint: openLeft(env.open) ? `${openLeft(env.open)} left` : "no end",
          }
        : {
            label: "Open egress for 1 h",
            run: () =>
              void act(
                "opening…",
                () => api.action(env.name, "open"),
                `${env.name} reaches any HTTP(S) host for 1 h`,
              ),
          },
      {
        label: "Copy shell command",
        run: () => copyText(`luoto shell -e ${env.name}`),
      },
      {
        label: "Copy VS Code command",
        run: () => copyText(`luoto open -e ${env.name} --with code`),
      },
    ]);
  }
</script>

<nav class="nav">
  <div class="head">
    <p class="label">envs</p>
    {#if onHide}
      <button class="hide" aria-label="hide the env list" title={hideTitle} onclick={onHide}
        ><X size={14} /></button
      >
    {/if}
  </div>
  {#if app.overview?.error}
    <p class="small error runtime" role="alert">{app.overview.error}</p>
  {/if}
  {#each app.overview?.envs ?? [] as env (env.name)}
    {@const agents = agentsPill(env.agents)}
    <button
      class="row"
      class:selected={app.view === "env" && app.env === env.name}
      onclick={() => {
        onPick?.();
        void selectEnv(env.name);
      }}
      oncontextmenu={(e) => menu(e, env)}
      title={env.error ?? `${env.name}: dev ${env.dev}, gate ${env.gate}`}
    >
      <span class="dot" class:on={env.dev === "running"} class:err={!!env.error}></span>
      <span class="name">{env.name}</span>
      {#if env.open}
        <span
          class="pill open"
          title="egress is open: any HTTP(S) host no rule allows, but those with your credentials and muted ones"
          >{["open", openLeft(env.open)].filter(Boolean).join(", ")}</span
        >
      {/if}
      {#if agents}
        <span class="pill agents" class:accent={agents.accent} title={agents.title}
          ><Bot size={11} aria-hidden="true" />{agents.text}</span
        >
      {/if}
      {#if env.pending > 0}
        <span class="pill accent" title="access requests waiting for you">{env.pending}</span>
      {/if}
      {#if env.denied_recent > 0}
        <span class="pill" title="blocked attempts in the last 15 minutes">{env.denied_recent}</span
        >
      {/if}
    </button>
  {:else}
    <p class="muted empty">no envs yet</p>
  {/each}
  <button
    class="btn new"
    onclick={() => {
      onPick?.();
      onNew();
    }}><Plus size={14} /> New env</button
  >

  <p class="label vault-label">vault</p>
  <button
    class="row"
    class:selected={app.view === "vault"}
    onclick={() => {
      onPick?.();
      openVault();
    }}
    oncontextmenu={vaultMenu}
  >
    {#if !vault}
      <Lock size={14} /><span class="name muted">not running</span>
    {:else if vault.locked && vault.envs.every((e) => e.bindings.length === 0)}
      <Lock size={14} /><span class="name muted">no secrets in use</span>
    {:else if vault.locked}
      <Lock size={14} /><span class="name">locked</span>
    {:else}
      <LockOpen size={14} class="accent-icon" /><span class="name">unlocked</span>
      {#if missing > 0}
        <span class="pill warn" title="secrets the envs need and the vault lacks: unlock reads them"
          >{missing}</span
        >
      {:else}
        <span class="pill" title="secrets in memory">{vault.loaded_refs.length}</span>
      {/if}
    {/if}
  </button>

  <VmDiskStatus />
</nav>

<style>
  .nav {
    display: flex;
    flex-direction: column;
    gap: 2px;
    padding: 14px 10px;
    overflow-y: auto;
  }

  .row {
    display: flex;
    gap: 8px;
    align-items: center;
    padding: 6px 8px;
    border: 1px solid transparent;
    border-radius: var(--halo-radius);
    background: transparent;
    color: var(--halo-text-main);
    text-align: left;
  }

  .row:hover {
    background: var(--halo-bg-light);
  }

  .row.selected {
    border-color: var(--halo-accent);
    background: var(--halo-accent-soft);
  }

  .name {
    flex: 1;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .dot {
    width: 8px;
    height: 8px;
    flex: none;
    border: 1.5px solid var(--halo-text-muted);
    border-radius: 50%;
  }

  .dot.on {
    border-color: var(--halo-accent);
    background: var(--halo-accent);
  }

  .dot.err {
    border-color: var(--halo-error);
  }

  .pill {
    min-width: 18px;
    padding: 0 6px;
    border-radius: var(--halo-radius-pill, 999px);
    background: var(--halo-bg-light);
    color: var(--halo-text-muted);
    font-size: 11px;
    line-height: 18px;
    text-align: center;
  }

  .pill.warn {
    background: color-mix(in srgb, var(--halo-error) 15%, transparent);
    color: var(--halo-error);
  }

  .pill.accent {
    background: var(--halo-accent);
    color: var(--halo-on-accent);
  }

  .pill.open {
    border: 1px solid var(--halo-accent);
    background: transparent;
    color: var(--halo-accent);
    white-space: nowrap;
  }

  /* Whose state it is, before the word: an agent's. */
  .pill.agents {
    display: inline-flex;
    gap: 3px;
    align-items: center;
    white-space: nowrap;
  }

  .new {
    align-self: flex-start;
    margin-top: 8px;
  }

  .empty {
    margin: 4px 8px;
    font-size: 13px;
  }

  .runtime {
    margin: 0 8px 6px;
    overflow-wrap: anywhere;
  }

  /* Sticky, so the list's X stays in reach as it scrolls; flush with the list's top, whose
     padding it covers (a sticky inset counts from inside the padding). */
  .head {
    position: sticky;
    z-index: 1;
    top: -14px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    margin: -14px -10px 4px;
    padding: 10px 10px 4px;
    background: var(--halo-bg-main);
  }

  .head .label {
    margin: 0;
  }

  .hide {
    display: inline-flex;
    padding: 5px;
    border: none;
    border-radius: var(--halo-radius);
    background: none;
    color: var(--halo-text-muted);
  }

  .hide:hover {
    color: var(--halo-text-main);
  }

  .vault-label {
    margin-top: 22px;
  }

  :global(.accent-icon) {
    color: var(--halo-accent);
  }
</style>
