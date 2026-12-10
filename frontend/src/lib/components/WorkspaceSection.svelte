<script lang="ts">
  import { api } from "$lib/api";
  import CopyCommand from "$lib/components/CopyCommand.svelte";
  import { act, app, busyWhile, plural, say } from "$lib/stores/app.svelte";
  import type { PullPlans } from "$lib/types";

  // The env's folder (or the remote its workspace is cloned from, in the env) and its repos,
  // and a reviewed pull of what changed in the env's copies: the folder's, and each repo's
  // copied in from a folder of its own. An env without a folder pulls only in a terminal
  // (`umpio pull --to`). The plan belongs to one env: the parent keys this section on it.
  const d = $derived(app.detail);
  const row = $derived(app.overview?.envs.find((e) => e.name === app.env));
  const dir = $derived(row?.dir ?? null);
  // How the folder's mount at /workspace is doing: the env reads and writes the folder itself.
  const mount = $derived(row?.mount ?? null);
  const remote = $derived(row?.remote ?? null);
  const repos = $derived(row?.repos ?? []);

  let pull = $state<PullPlans | null>(null);
  let includeRisky = $state(false);

  async function review() {
    const env = app.env;
    if (!env) return;
    const next = await busyWhile("reading the env's files…", () => api.pullPlan(env));
    if (!next) return;
    pull = next;
    includeRisky = false;
  }

  async function apply() {
    const env = app.env;
    if (!env || !pull) return;
    const digest = pull.digest;
    const result = await act("writing…", () => api.pull(env, digest, includeRisky));
    // Written or not, the reviewed plan is spent: a failure leaves a fresh review to do.
    pull = null;
    if (!result) return;
    const skipped = result.skipped ? `, skipped ${result.skipped} risky` : "";
    const kept = result.conflicts ? `, kept ${result.conflicts} of yours` : "";
    // Which ones and why: `umpio pull` in a terminal names them.
    const failed = result.failed.length ? `, ${result.failed.length} not written` : "";
    say(`wrote ${plural(result.written, "file")}${skipped}${kept}${failed}`);
  }

  // A file changed here too is never written from the UI: `umpio pull --overwrite` does.
  const conflict = (e: { change: string }) => e.change === "conflict";
  const entries = $derived(pull?.plans.flatMap((p) => p.entries) ?? []);
  const anyRisky = $derived(entries.some((e) => e.risky && !conflict(e)));
  const anySafe = $derived(entries.some((e) => !e.risky && !conflict(e)));
  const stopped = $derived(d?.dev !== "running");
</script>

<div class="section">
  {#if remote && !dir}
    <p class="label">workspace</p>
    <p class="small">
      <span class="muted">cloned from</span>
      <span class="path">{remote}</span>
      {#if row?.branch}<span class="muted">({row.branch})</span>{/if}
    </p>
    <p class="small muted">
      in the env, with nothing on this machine: its work leaves by git push, or a copy to a new
      folder:
    </p>
    <CopyCommand cmd={`umpio pull -e ${app.env} --to <new folder>`} />
  {:else if !dir}
    <p class="label">workspace</p>
    <p class="small">virtual: no folder of its own</p>
    <p class="small muted">
      /workspace holds its repos side by side, each pulled to its own folder
    </p>
  {:else if mount !== null}
    <p class="label">folder</p>
    <p class="small path">{dir}</p>
    <p class="small muted">mounted at /workspace: the env reads and writes this folder</p>
    <p class="small"><span class="muted">mount:</span> {mount}</p>
  {:else}
    <p class="label">folder</p>
    <p class="small path">{dir ?? "none"}</p>
    <p class="small muted">copied in: the sandbox never writes here</p>
  {/if}

  {#if repos.length > 0}
    <p class="label repos">repos</p>
    {#each repos as r (r.name)}
      <p class="small">
        <span class="mono">{r.name}</span>
        <span class="muted">{r.kind === "folder" ? "copied in from" : "cloned from"}</span>
        <span class="path">{r.source}</span>
        {#if r.branch}<span class="muted">({r.branch})</span>{/if}
        {#if r.origin === "project"}<span class="muted">— umpio.toml</span>{/if}
        {#if !r.present}<span class="muted">— on the next up</span>{/if}
      </p>
    {/each}
  {/if}

  {#if d?.pull_on_stop}
    <p class="warn">
      pulls when it stops: what the env changed is written into {dir ? "the folder" : "its folders"}
      with nobody reviewing it
    </p>
    <CopyCommand cmd={`umpio pull --on-stop off -e ${app.env}`} />
  {/if}
  {#if d?.last_pull}
    <p class="small" class:warn={d.last_pull.incomplete}>
      <span class="muted">last pull at a stop:</span>
      {d.last_pull.line}
    </p>
  {/if}

  {#if dir && mount === null}
    {#if !pull || stopped}
      <div class="actions">
        <button
          class="btn"
          onclick={review}
          disabled={stopped || !!app.busy}
          title={stopped ? "start the env first" : undefined}>Pull changes…</button
        >
      </div>
    {:else}
      <div class="plan">
        {#if entries.length === 0}
          <p class="small muted">nothing to pull</p>
        {/if}
        {#each pull.plans.filter((p) => pull?.plans.length === 1 || p.entries.length || p.refused.length) as p (p.dir)}
          {@const safe = p.entries.filter((e) => !e.risky && !conflict(e))}
          {@const risky = p.entries.filter((e) => e.risky && !conflict(e))}
          {@const conflicts = p.entries.filter(conflict)}
          <div class="target">
            {#if pull.plans.length > 1}
              <p class="small">
                {p.repo ? `repo ${p.repo}` : "folder"} → <span class="path">{p.dir}</span>
              </p>
            {/if}
            <p class="small">
              {p.entries.length} new or changed, {p.unchanged} unchanged{p.yours
                ? `, ${p.yours} changed only in your folder`
                : ""}
            </p>
            {#each safe.slice(0, 20) as e, n (n)}
              <p class="small mono">{e.change} {e.path}</p>
            {/each}
            {#if safe.length > 20}<p class="small muted">… {safe.length - 20} more</p>{/if}
            {#if risky.length > 0}
              <p class="warn">risky — host tools act on these:</p>
              {#each risky as e, n (n)}
                <p class="small mono">
                  {e.change}
                  {e.path} <span class="muted">— {e.risky}</span>
                </p>
              {/each}
            {/if}
            {#if conflicts.length > 0}
              <p class="warn">
                changed in your folder too — yours are kept (<code>umpio pull --overwrite</code>
                takes the env's):
              </p>
              {#each conflicts.slice(0, 20) as e, n (n)}
                <p class="small mono">{e.path}</p>
              {/each}
              {#if conflicts.length > 20}
                <p class="small muted">… {conflicts.length - 20} more</p>
              {/if}
            {/if}
            {#if p.deleted.length > 0}
              <p class="small muted">
                {plural(p.deleted.length, "file")} deleted in the env, kept in your folder
              </p>
            {/if}
            {#each p.refused as [path, why], n (n)}
              <p class="small muted">refused {path} — {why}</p>
            {/each}
            {#if p.unread}
              <p class="warn">not all of the env's files could be read: {p.unread}</p>
            {/if}
          </div>
        {/each}
        {#if anyRisky}
          <label class="small toggle">
            <input type="checkbox" bind:checked={includeRisky} /> also write risky files
          </label>
        {/if}
        <div class="actions">
          <button
            class="btn primary"
            onclick={apply}
            disabled={(!anySafe && !(includeRisky && anyRisky)) || !!app.busy}
            >Write to {pull.plans.length > 1 ? "folders" : "folder"}</button
          >
          <button class="btn" onclick={() => (pull = null)}>Cancel</button>
        </div>
      </div>
    {/if}
  {/if}
</div>

<style>
  .path {
    word-break: break-all;
  }

  .repos {
    margin-top: 8px;
  }

  .plan {
    margin-top: 8px;
  }

  .target + .target {
    margin-top: 8px;
  }

  .toggle {
    display: flex;
    gap: 6px;
    align-items: center;
  }
</style>
