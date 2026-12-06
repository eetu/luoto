<script lang="ts">
  import Bell from "@lucide/svelte/icons/bell";
  import BellOff from "@lucide/svelte/icons/bell-off";
  import CommandIcon from "@lucide/svelte/icons/command";
  import Menu from "@lucide/svelte/icons/menu";
  import PanelBottom from "@lucide/svelte/icons/panel-bottom";
  import PanelLeft from "@lucide/svelte/icons/panel-left";
  import PanelRight from "@lucide/svelte/icons/panel-right";
  import SettingsIcon from "@lucide/svelte/icons/settings";
  import X from "@lucide/svelte/icons/x";
  import { onMount, untrack } from "svelte";
  import { MediaQuery } from "svelte/reactivity";
  import { fade } from "svelte/transition";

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
  import SettingsDialog from "$lib/components/SettingsDialog.svelte";
  import SetupView from "$lib/components/SetupView.svelte";
  import Splitter from "$lib/components/Splitter.svelte";
  import VaultPanel from "$lib/components/VaultPanel.svelte";
  import VaultView from "$lib/components/VaultView.svelte";
  import Wordmark from "$lib/components/Wordmark.svelte";
  import { NAME } from "$lib/identity";
  import { layout, REGION_KEY, regionKey, saveLayout, toggleRegion } from "$lib/layout.svelte";
  import { noticeRequests, notifications, toggleNotifications } from "$lib/notify.svelte";
  import { act, app, openVault, startSync, stopEnv } from "$lib/stores/app.svelte";
  import {
    dock,
    DOCK_KEY,
    newShell,
    openDock,
    requestClose,
    running,
    showOutput,
    split,
    SPLIT_KEY,
    toggleDock,
    toggleTerminal,
  } from "$lib/terminals.svelte";
  import { setTheme, type Theme, theme } from "$lib/theme.svelte";

  let showNew = $state(false);
  let showSettings = $state(false);
  const hasEnvs = $derived((app.overview?.envs.length ?? 0) > 0);
  const docked = $derived(dock.open && app.view === "env" && app.env !== null);
  const aside = $derived(hasEnvs || app.view === "vault");
  /** A phone's width: the env list is a drawer over the page, behind the header's menu. */
  const phone = new MediaQuery("max-width: 700px");
  let drawer = $state(false);
  let drawerButton = $state<HTMLElement>();
  const showNav = $derived(phone.current ? drawer : !layout.folded.nav);

  // Wider than a phone, there is no drawer to be open.
  $effect(() => {
    if (!phone.current) drawer = false;
  });

  /** Open the drawer with the cursor on the env shown, or close it. */
  function toggleDrawer() {
    drawer = !drawer;
    if (drawer) {
      requestAnimationFrame(() => {
        // Not into a drawer shut again in the meantime (an Escape at once).
        if (!drawer) return;
        const list = document.querySelector(".shell > .nav");
        (
          list?.querySelector<HTMLElement>(".row.selected") ??
          list?.querySelector<HTMLElement>(".row")
        )?.focus();
      });
    }
  }

  const showSubject = $derived(aside && !layout.folded.subject);

  // The env list's and the side panel's widths, as dragged; the surface keeps the rest.
  const NAV = 220;
  const NAV_MIN = 160;
  const NAV_MAX = 420;
  const SUBJECT_MIN = 280;
  const SUBJECT_MAX = 720;
  const CENTER_MIN = 320;
  let shellWidth = $state(0);
  let subjectWidth = $state(0);
  const room = $derived(shellWidth ? shellWidth - CENTER_MIN : Infinity);
  const fit = (n: number, min: number, max: number) => Math.max(min, Math.min(n, max));
  const subject = $derived(
    layout.sizes.subject === null
      ? null
      : fit(layout.sizes.subject, SUBJECT_MIN, Math.min(SUBJECT_MAX, room - NAV_MIN)),
  );
  const nav = $derived(
    fit(
      layout.sizes.nav ?? NAV,
      NAV_MIN,
      Math.min(NAV_MAX, room - (showSubject ? subjectWidth : 0)),
    ),
  );

  // Something picked for the side panel (a host, a request) shows it, if it was hidden.
  let shownSubject = JSON.stringify(app.subject);
  $effect(() => {
    const now = JSON.stringify(app.subject);
    if (now === shownSubject) return;
    shownSubject = now;
    if (untrack(() => layout.folded.subject)) toggleRegion("subject");
  });

  // Every app-level verb, for the palette: what the moment rules out says why.
  const commands: Command[] = $derived.by(() => {
    const env = app.env;
    const pick = env ? null : "pick an env first";
    const up = env !== null && running(env);
    const stopped = pick ?? (up ? null : `env ${env} is not running`);
    const shell = env ? dock.sessions.find((s) => s.key === dock.active[env]) : undefined;
    return [
      {
        id: "view.nav",
        label: "View: toggle env list",
        key: REGION_KEY.nav,
        run: () => toggleRegion("nav"),
      },
      {
        id: "panel.toggle",
        label: "View: toggle panel",
        key: DOCK_KEY,
        run: toggleDock,
        why: pick,
      },
      {
        id: "view.subject",
        label: "View: toggle side panel",
        key: REGION_KEY.subject,
        run: () => toggleRegion("subject"),
        why: aside ? null : "no env yet",
      },
      {
        id: "terminal.show",
        label: docked && dock.view === "terminal" ? "Terminal: hide" : "Terminal: show",
        run: toggleTerminal,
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
        id: "terminal.split",
        label: "Terminal: split shell",
        key: SPLIT_KEY,
        run: () => shell && split(shell.key),
        why: stopped ?? (shell ? null : "no shell shown"),
      },
      {
        id: "terminal.close",
        label: "Terminal: close shell",
        run: () => shell && void requestClose(shell.key),
        why: pick ?? (shell ? null : "no shell shown"),
      },
      {
        id: "panel.maximise",
        label: dock.maximised ? "Panel: restore" : "Panel: maximise",
        run: () => {
          dock.maximised = !dock.maximised;
          if (!docked) openDock();
        },
        why: pick,
      },
      { id: "output.show", label: "Output: show installs", run: showOutput, why: pick },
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
      { id: "settings.open", label: "Settings…", run: () => (showSettings = true) },
      ...(["auto", "light", "dark"] as Theme[]).map((t) => ({
        id: `theme.${t}`,
        label: t === "auto" ? "Theme: auto, as the system" : `Theme: ${t}`,
        run: () => setTheme(t),
        why: theme.choice === t ? "the theme now" : null,
      })),
    ];
  });

  $effect(() => {
    document.title = app.overview?.instance ?? NAME;
  });

  $effect(() => {
    if (app.overview) {
      const { envs, instance, desktop_notifications } = app.overview;
      noticeRequests(envs, instance, desktop_notifications);
    }
  });

  onMount(() => {
    bootToken();
    return startSync({
      whileHidden: () => notifications.on && !app.overview?.desktop_notifications,
    });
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
    const region = regionKey(e);
    if (region) {
      if (document.querySelector("[role=dialog]")) return;
      e.preventDefault();
      if (region === "nav" && phone.current) toggleDrawer();
      else toggleRegion(region);
      return;
    }
    if (e.key === "Escape" && drawer && !document.querySelector("[role=dialog]")) {
      drawer = false;
      drawerButton?.focus();
      return;
    }
    // A hidden side panel's subject stays as it was.
    if (e.key !== "Escape" || showNew || palette.open || layout.folded.subject) return;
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
    {#if phone.current}
      <button
        class="icon"
        aria-label="envs"
        aria-expanded={drawer}
        title="envs and the vault"
        bind:this={drawerButton}
        onclick={toggleDrawer}><Menu size={18} /></button
      >
    {/if}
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
    <button
      class="icon"
      aria-label="settings"
      title="settings"
      onclick={() => (showSettings = true)}><SettingsIcon size={16} /></button
    >
  </header>

  <div
    class="shell"
    class:no-nav={!showNav}
    class:drawer
    bind:clientWidth={shellWidth}
    style:--nav={showNav && !phone.current ? `${nav}px` : "0px"}
    style:--subject={!showSubject ? "0px" : subject === null ? undefined : `${subject}px`}
  >
    {#if phone.current && drawer}
      <!-- svelte-ignore a11y_click_events_have_key_events, a11y_no_static_element_interactions (Escape closes it too) -->
      <div class="veil" transition:fade={{ duration: 150 }} onclick={() => (drawer = false)}></div>
    {/if}
    <!-- On a phone the list stays, slid out of sight (and hidden) while the drawer is shut. -->
    {#if showNav || phone.current}
      <EnvList
        onNew={() => (showNew = true)}
        onPick={() => (drawer = false)}
        onHide={() => (phone.current ? (drawer = false) : toggleRegion("nav"))}
        hideTitle={phone.current ? "close (Escape)" : `hide (${REGION_KEY.nav})`}
      />
      <div class="edge" style:left="{nav}px">
        <Splitter
          axis="x"
          value={nav}
          min={NAV_MIN}
          max={fit(NAV_MAX, NAV_MIN, room - (aside ? subjectWidth : 0))}
          label="resize the env list"
          onchange={(n) => (layout.sizes.nav = n)}
          onend={saveLayout}
          onreset={() => {
            layout.sizes.nav = null;
            saveLayout();
          }}
        />
      </div>
    {/if}
    <!-- Behind the drawer's veil, out of reach as under a dialog. -->
    <div class="work" class:max={docked && dock.maximised} inert={phone.current && drawer}>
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
    {#if showSubject}
      <div class="edge" style:right="{subjectWidth}px">
        <Splitter
          axis="x"
          grow={-1}
          value={subjectWidth}
          min={SUBJECT_MIN}
          max={fit(SUBJECT_MAX, SUBJECT_MIN, room - nav)}
          label="resize the side panel"
          onchange={(n) => (layout.sizes.subject = n)}
          onend={saveLayout}
          onreset={() => {
            layout.sizes.subject = null;
            saveLayout();
          }}
        />
      </div>
      <aside class="subject" bind:offsetWidth={subjectWidth} inert={phone.current && drawer}>
        <!-- Its X stays in the top corner as the panel scrolls, over the subject's own label. -->
        <div class="pin">
          <button
            class="icon hide"
            aria-label="hide the side panel"
            title="hide ({REGION_KEY.subject})"
            onclick={() => toggleRegion("subject")}><X size={14} /></button
          >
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
    <span class="link" title={app.live ? "live events from luoto ui" : "reconnecting to luoto ui"}
      ><span class="live" class:on={app.live}></span>{app.live ? "live" : "reconnecting…"}</span
    >
    <span class:error={app.status?.error} role="status">{app.status?.text ?? ""}</span>
    <span class="spacer"></span>
    <!-- The regions' toggles, as VS Code's layout controls: shown is pressed. -->
    <span class="regions">
      <!-- On a phone the header's menu opens the env list. -->
      {#if !phone.current}
        <button
          class="icon"
          class:active={showNav}
          aria-label="env list"
          aria-pressed={showNav}
          title="env list ({REGION_KEY.nav})"
          onclick={() => toggleRegion("nav")}><PanelLeft size={14} /></button
        >
      {/if}
      <button
        class="icon"
        class:active={docked}
        aria-label="panel"
        aria-pressed={docked}
        title={app.env ? `panel (${DOCK_KEY})` : "panel: pick an env first"}
        disabled={!app.env}
        onclick={toggleDock}><PanelBottom size={14} /></button
      >
      <button
        class="icon"
        class:active={showSubject}
        aria-label="side panel"
        aria-pressed={showSubject}
        title={aside ? `side panel (${REGION_KEY.subject})` : "side panel: no env yet"}
        disabled={!aside}
        onclick={() => toggleRegion("subject")}><PanelRight size={14} /></button
      >
    </span>
  </footer>
{/if}

<NewEnvDialog open={showNew} onClose={() => (showNew = false)} />
<SettingsDialog open={showSettings} onClose={() => (showSettings = false)} />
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
    position: relative;
    display: grid;
    flex: 1;
    grid-template-columns: var(--nav) minmax(0, 1fr) var(--subject, clamp(340px, 30vw, 480px));
    min-height: 0;
  }

  .edge {
    position: absolute;
    z-index: 5;
    top: 0;
    bottom: 0;
    width: 0;
  }

  /* Each region in its own column, so a hidden one leaves its column empty, 0px wide. */
  .shell > :global(.nav) {
    grid-column: 1;
  }

  .work {
    grid-column: 2;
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
    grid-column: 3;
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

  /* Where it sits before any scroll: a sticky inset counts from inside the panel's padding. */
  .pin {
    position: sticky;
    z-index: 2;
    top: 0;
    height: 0;
  }

  .pin > .icon {
    position: absolute;
    top: -6px;
    right: -10px;
    background: var(--halo-bg-main);
  }

  .link {
    display: inline-flex;
    flex: none;
    gap: 6px;
    align-items: center;
    color: var(--halo-text-muted);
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

  .regions {
    display: inline-flex;
    gap: 2px;
  }

  @media (max-width: 1000px) {
    .shell {
      grid-template-columns: 180px minmax(0, 1fr);
    }

    .shell.no-nav {
      grid-template-columns: 0 minmax(0, 1fr);
    }

    .edge {
      display: none;
    }

    .subject {
      grid-column: 1 / -1;
      border-top: 1px solid var(--halo-border);
      border-left: none;
    }
  }

  /* A phone: the env list is a drawer over the page, closed by a pick, Escape or the veil. */
  @media (max-width: 700px) {
    .shell,
    .shell.no-nav {
      grid-template-columns: 0 minmax(0, 1fr);
    }

    .shell > :global(.nav) {
      position: absolute;
      z-index: 20;
      top: 0;
      bottom: 0;
      left: 0;
      grid-column: auto;
      width: min(280px, 85vw);
      box-shadow: var(--halo-shadow);
      visibility: hidden;
      transform: translateX(-100%);
      transition:
        transform 150ms ease-out,
        visibility 0s 150ms;
    }

    .shell.drawer > :global(.nav) {
      visibility: visible;
      transform: none;
      transition: transform 150ms ease-out;
    }

    .veil {
      position: absolute;
      z-index: 19;
      inset: 0;
      background: rgb(0 0 0 / 0.35);
    }
  }

  @media (max-width: 700px) and (prefers-reduced-motion: reduce) {
    .shell > :global(.nav),
    .shell.drawer > :global(.nav) {
      transition: none;
    }
  }
</style>
