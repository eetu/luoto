<script lang="ts">
  import { api, ApiError } from "$lib/api";
  import CopyCommand from "$lib/components/CopyCommand.svelte";
  import SectionHead from "$lib/components/SectionHead.svelte";
  import { ago, app, errorText } from "$lib/stores/app.svelte";
  import { showOutput } from "$lib/terminals.svelte";
  import type { Ended, Have, Installs } from "$lib/types";

  // Read in the running env (a few calls into it), so when the panel first shows and on
  // refresh, never polled.
  let installs = $state<Installs | null>(null);
  let busy = $state(false);
  let error = $state<string | null>(null);

  async function load() {
    const env = app.env;
    if (!env || busy) return;
    busy = true;
    error = null;
    try {
      const got = await api.installs(env);
      if (app.env === env) installs = got;
    } catch (e) {
      // A lost token shows on the whole page, by the polls.
      if (!(e instanceof ApiError && e.status === 401)) error = errorText(e);
    } finally {
      busy = false;
    }
  }

  $effect(() => {
    if (!installs && !busy && !error) void load();
  });

  const PARTS = [
    ["packages", "packages"],
    ["tools", "toolchains"],
    ["commands", "setup commands"],
  ] as const;

  /** The parts whose last install failed. */
  const failures = $derived.by(() => {
    const last = installs?.last;
    if (!last) return [];
    return PARTS.flatMap(([key, label]) => {
      const e: Ended | null = last[key];
      return e?.failed ? [{ label, e }] : [];
    });
  });

  const missing = $derived(
    !!installs &&
      (installs.tools.some((t) => t.have === "missing") ||
        installs.packages.some((p) => p.have === "missing") ||
        installs.deps_current === false),
  );

  const shown = (have: Have, version: string | null): string =>
    have === "installed" && version ? `installed ${version}` : have;
</script>

<div class="section">
  <SectionHead
    label="installs"
    what="read what the env holds again"
    {busy}
    onrefresh={() => void load()}
  />
  {#if busy && !installs}
    <p class="small muted">reading the env…</p>
  {:else if error}
    <p class="small muted">{error}</p>
  {:else if installs}
    {#if installs.tools.length + installs.packages.length + installs.commands.length === 0}
      <p class="small muted">nothing besides its image</p>
    {:else}
      <dl>
        {#each installs.tools as t (`${t.name} ${t.wanted} ${t.from}`)}
          <dt><code>{t.name} {t.wanted}</code></dt>
          <dd class:warn={t.have === "missing"}>
            {shown(t.have, t.version)} <span class="muted">from {t.from}</span>
          </dd>
        {/each}
        {#each installs.packages as p (p.name)}
          <dt><code>{p.name}</code></dt>
          <dd class:warn={p.have === "missing"}>
            {shown(p.have, null)} <span class="muted">package, from {p.from}</span>
          </dd>
        {/each}
        {#if installs.commands.length}
          <dt>setup commands</dt>
          <dd class:warn={installs.deps_current === false}>
            {installs.commands.length}{installs.deps_current === false
              ? ", not run for [install] as it is"
              : ""}
          </dd>
        {/if}
      </dl>
    {/if}
    {#if !installs.read}
      <p class="small muted">not running: what it holds is read once it runs</p>
    {/if}
    {#each failures as f (f.label)}
      <p class="warn small">
        {f.label} failed {ago(f.e.at)}: {f.e.failed}{f.e.denied.length
          ? `; the gate denied ${f.e.denied.join(", ")}`
          : ""}
      </p>
    {/each}
    {#if installs.hosts.length}
      <p class="small muted">installs may also reach {installs.hosts.join(", ")}</p>
    {/if}
    {#if installs.read && missing}
      <p class="small muted">starting it again installs what is missing:</p>
      <CopyCommand cmd={`umpio up -e ${app.env}`} />
    {/if}
    {#if failures.length}
      <button class="btn" onclick={showOutput}>Show what they printed</button>
    {/if}
  {/if}
</div>

<style>
  dl {
    display: grid;
    grid-template-columns: minmax(0, 45%) minmax(0, 1fr);
    gap: 4px 10px;
    margin: 0;
    font-size: 13px;
  }

  dt,
  dd {
    margin: 0;
    min-width: 0;
    overflow-wrap: anywhere;
  }
</style>
