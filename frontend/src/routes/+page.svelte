<script lang="ts">
  import Bell from "@lucide/svelte/icons/bell";
  import BellOff from "@lucide/svelte/icons/bell-off";
  import CommandIcon from "@lucide/svelte/icons/command";
  import SquareTerminal from "@lucide/svelte/icons/square-terminal";
  import { onMount } from "svelte";

  import { api, bootToken } from "$lib/api";
  import { type Command, isPaletteKey, palette, PALETTE_KEY } from "$lib/commands.svelte";
  import CommandPalette from "$lib/components/CommandPalette.svelte";
  import Dock from "$lib/components/Dock.svelte";
  import EgressView from "$lib/components/EgressView.svelte";
  import EnvList from "$lib/components/EnvList.svelte";
  import EnvPanel from "$lib/components/EnvPanel.svelte";
  import HostPanel from "$lib/components/HostPanel.svelte";
  import NewEnvDialog from "$lib/components/NewEnvDialog.svelte";
  import RequestPanel from "$lib/components/RequestPanel.svelte";
  import RulePanel from "$lib/components/RulePanel.svelte";
  import RulesView from "$lib/components/RulesView.svelte";
  import SetupView from "$lib/components/SetupView.svelte";
  import VaultPanel from "$lib/components/VaultPanel.svelte";
  import VaultView from "$lib/components/VaultView.svelte";
  import Wordmark from "$lib/components/Wordmark.svelte";
  import { noticeRequests, notifications, toggleNotifications } from "$lib/notify.svelte";
  import { act, app, openVault, startSync, stopEnv } from "$lib/stores/app.svelte";
  import {
    dock,
    DOCK_KEY,
    newShell,
    openDock,
    requestClose,
    running,
    toggleDock,
  } from "$lib/terminals.svelte";

  let showNew = $state(false);
  const hasEnvs = $derived((app.overview?.envs.length ?? 0) > 0);
  const docked = $derived(dock.open && app.view === "env" && app.env !== null);

  // Every app-level verb, for the palette: what the moment rules out says why.
  const commands: Command[] = $derived.by(() => {
    const env = app.env;
    const pick = env ? null : "pick an env first";
    const up = env !== null && running(env);
    const stopped = pick ?? (up ? null : `env ${env} is not running`);
    const shell = env ? dock.sessions.find((s) => s.key === dock.active[env]) : undefined;
    return [
      {
        id: "terminal.toggle",
        label: "Terminal: toggle panel",
        key: DOCK_KEY,
        run: toggleDock,
        why: pick,
      },
      {
        id: "terminal.new",
        label: "Terminal: new shell",
        run: () => {
          if (!env) return;
          app.view = "env";
          newShell(env);
        },
        why: stopped,
      },
      {
        id: "terminal.close",
        label: "Terminal: close shell",
        run: () => shell && void requestClose(shell.key),
        why: pick ?? (shell ? null : "no shell shown"),
      },
      {
        id: "terminal.maximise",
        label: dock.maximised ? "Terminal: restore panel" : "Terminal: maximise panel",
        run: () => {
          dock.maximised = !dock.maximised;
          if (!docked) openDock();
        },
        why: pick,
      },
      {
        id: "go.egress",
        label: "Go to egress",
        run: () => {
          app.view = "env";
          app.surface = "egress";
        },
        why: hasEnvs ? null : "no env yet",
      },
      {
        id: "go.rules",
        label: "Go to rules",
        run: () => {
          app.view = "env";
          app.surface = "rules";
        },
        why: hasEnvs ? null : "no env yet",
      },
      { id: "go.vault", label: "Go to vault", run: () => openVault() },
      {
        id: "env.start",
        label: "Env: start",
        run: () => env && void act("starting…", () => api.action(env, "up"), `${env} is up`),
        why: pick ?? (up ? `${env} is already running` : null),
      },
      { id: "env.stop", label: "Env: stop", run: () => env && void stopEnv(env), why: stopped },
      { id: "env.new", label: "Env: new…", run: () => (showNew = true) },
    ];
  });

  $effect(() => {
    document.title = app.overview?.instance ?? "luoto";
  });

  $effect(() => {
    if (app.overview) {
      const { envs, instance, desktop_notifications } = app.overview;
      noticeRequests(envs, instance, desktop_notifications);
    }
  });

  onMount(() => {
    bootToken();
    return startSync();
  });

  // Escape ladder for the page: a credential falls back to the vault, a host or rule to where it
  // was opened from, else (a request, a rule, nothing saved) to the env.
  // A terminal's Escape is its own (vim, less): the ladder never sees it.
  function onKeydown(e: KeyboardEvent) {
    if (isPaletteKey(e)) {
      // Another dialog takes every key.
      if (!palette.open && document.querySelector("[role=dialog]")) return;
      e.preventDefault();
      palette.open = !palette.open;
      return;
    }
    if (e.key !== "Escape" || showNew || palette.open) return;
    if ((e.target as HTMLElement | null)?.closest?.(".xterm")) return;
    if (app.subject.kind === "credential") app.subject = { kind: "vault" };
    else if (app.subject.kind === "host" && app.subject.back) app.subject = app.subject.back;
    else if (app.subject.kind === "rule" && app.subject.back) app.subject = app.subject.back;
    else if (["host", "request", "rule"].includes(app.subject.kind)) {
      app.subject = { kind: "env" };
    }
  }
</script>

<svelte:window onkeydown={onKeydown} />

{#if app.unauthorized}
  <main class="locked">
    <Wordmark />
    <p>
      Open the link printed by <code>luoto ui</code> — it carries this session's access token.
    </p>
  </main>
{:else}
  <header class="top">
    <Wordmark name={app.overview?.instance} />
    <span class="spacer"></span>
    {#if app.busy}<span class="busy">{app.busy}</span>{/if}
    <button
      class="icon"
      aria-label="commands"
      title="commands ({PALETTE_KEY} or F1)"
      onclick={() => (palette.open = true)}><CommandIcon size={16} /></button
    >
    <!-- With desktop notifications, luoto's watcher shows access requests already: no bell. -->
    {#if !app.overview?.desktop_notifications}
      <button
        class="icon"
        class:active={notifications.on}
        aria-label="browser notifications"
        aria-pressed={notifications.on}
        title={notifications.on
          ? "browser notifications for access requests: on"
          : "browser notifications for access requests: off"}
        onclick={() => void toggleNotifications()}
      >
        {#if notifications.on}<Bell size={16} />{:else}<BellOff size={16} />{/if}
      </button>
    {/if}
  </header>

  <div class="shell">
    <EnvList onNew={() => (showNew = true)} />
    <div class="work" class:max={docked && dock.maximised}>
      {#if !app.overview}
        <main class="center"><p class="muted pad">connecting…</p></main>
      {:else if !hasEnvs}
        <main class="center"><SetupView onNew={() => (showNew = true)} /></main>
      {:else if app.view === "vault"}
        <main class="center"><VaultView /></main>
      {:else if app.surface === "rules"}
        <main class="center"><RulesView /></main>
      {:else}
        <main class="center"><EgressView /></main>
      {/if}
      <Dock />
    </div>
    {#if hasEnvs || app.view === "vault"}
      <aside class="subject">
        <div class="machine">
          <span class="muted">{app.overview?.runtime ?? ""}</span>
          <span class="live" class:on={app.live} title={app.live ? "live events" : "reconnecting"}
          ></span>
        </div>
        {#if app.subject.kind === "host"}
          <HostPanel host={app.subject.host} back={app.subject.back} />
        {:else if app.subject.kind === "request"}
          <RequestPanel id={app.subject.id} />
        {:else if app.subject.kind === "rule"}
          <RulePanel id={app.subject.id} from={app.subject.back} />
        {:else if app.subject.kind === "vault" || app.subject.kind === "credential"}
          <VaultPanel />
        {:else}
          <EnvPanel />
        {/if}
      </aside>
    {/if}
  </div>

  <footer class="status">
    <span class:error={app.status?.error} role="status">{app.status?.text ?? ""}</span>
    <span class="spacer"></span>
    <button
      class="icon"
      class:active={docked}
      aria-label="terminal"
      aria-pressed={docked}
      title={app.env ? `terminal (${DOCK_KEY})` : "terminal: pick an env first"}
      disabled={!app.env}
      onclick={toggleDock}><SquareTerminal size={14} /></button
    >
  </footer>
{/if}

<NewEnvDialog open={showNew} onClose={() => (showNew = false)} />
<CommandPalette {commands} />

<style>
  .top {
    display: flex;
    gap: 12px;
    align-items: center;
    padding: calc(10px + env(safe-area-inset-top)) 16px 10px;
    border-bottom: 1px solid var(--halo-border);
    background: var(--halo-bg-main);
  }

  .spacer {
    flex: 1;
  }

  .busy {
    color: var(--halo-accent);
    font-size: 12px;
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

  .icon.active {
    background: var(--halo-accent-soft);
    color: var(--halo-accent);
  }

  .shell {
    display: grid;
    flex: 1;
    grid-template-columns: 220px minmax(0, 1fr) clamp(340px, 30vw, 480px);
    min-height: 0;
  }

  .work {
    display: flex;
    flex-direction: column;
    min-width: 0;
    min-height: 0;
  }

  .center {
    display: flex;
    flex: 1;
    flex-direction: column;
    min-height: 0;
    overflow: hidden;
  }

  .work.max > .center {
    display: none;
  }

  .pad {
    padding: 20px;
  }

  .subject {
    padding: 14px 16px;
    overflow-y: auto;
    border-left: 1px solid var(--halo-border);
    background: var(--halo-bg-main);
  }

  :global(.nav) {
    border-right: 1px solid var(--halo-border);
    background: var(--halo-bg-main);
  }

  .status {
    display: flex;
    gap: 10px;
    align-items: center;
    padding: 5px 14px calc(5px + env(safe-area-inset-bottom));
    border-top: 1px solid var(--halo-border);
    background: var(--halo-bg-main);
    font-size: 12px;
  }

  .machine {
    display: flex;
    gap: 8px;
    align-items: center;
    justify-content: space-between;
    margin-bottom: 10px;
    font-size: 11px;
  }

  .live {
    flex: none;
    width: 7px;
    height: 7px;
    border-radius: 50%;
    background: var(--halo-text-muted);
  }

  .live.on {
    background: var(--halo-accent);
  }

  .locked {
    display: grid;
    gap: 12px;
    place-content: center;
    height: 100%;
    text-align: center;
  }

  @media (max-width: 1000px) {
    .shell {
      grid-template-columns: 180px minmax(0, 1fr);
    }

    .subject {
      grid-column: 1 / -1;
      border-top: 1px solid var(--halo-border);
      border-left: none;
    }
  }
</style>
