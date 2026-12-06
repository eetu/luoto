<script lang="ts">
  import { untrack } from "svelte";

  import { api } from "$lib/api";
  import CopyCommand from "$lib/components/CopyCommand.svelte";
  import { act, ago, app, errorText, say } from "$lib/stores/app.svelte";
  import type { AccessRequest, PushReview } from "$lib/types";

  // A push request: commits the env's credential may not push (a workflow change), which the
  // backend brings here, shows, and pushes with the user's git once they say so.
  let { req, ondone }: { req: AccessRequest; ondone: () => void } = $props();

  const push = $derived(req.install?.kind === "push" ? req.install : null);
  // Brought and read on this machine: a fetch from GitHub and the env's commits, so once each
  // time the request is opened, never polled.
  let review = $state<PushReview | null>(null);
  let loading = $state(false);
  let failed = $state<string | null>(null);
  // Why it is rejected, for the sandbox to read.
  let note = $state("");

  async function load() {
    const env = app.env;
    const shown = req;
    if (!env || loading) return;
    loading = true;
    failed = null;
    try {
      const got = await api.pushReview(env, shown);
      if (req.id === shown.id) review = got;
    } catch (e) {
      if (req.id === shown.id) failed = errorText(e);
    } finally {
      loading = false;
    }
  }

  $effect(() => {
    void req.id;
    untrack(() => {
      review = null;
      failed = null;
      note = "";
      if (req.status === "pending") void load();
    });
  });

  async function pushIt() {
    const env = app.env;
    if (!env || !review) return;
    const shown = req;
    const done = await act("pushing…", () => api.approve(env, shown));
    if (done && "installed" in done) {
      say(`#${shown.id} ${done.installed}`);
      ondone();
    }
  }

  async function reject() {
    const env = app.env;
    if (!env) return;
    const shown = req;
    const ok = await act("rejecting…", () => api.reject(env, shown, note), `rejected #${shown.id}`);
    if (ok) ondone();
  }
</script>

{#if push}
  <h2>push {push.branch} from this machine</h2>
  <dl>
    <dt>repo</dt>
    <dd>{push.dir}{review ? `, ${review.repo} on GitHub` : ""}</dd>
    <dt>commit</dt>
    <dd><code>{push.commit.slice(0, 12)}</code></dd>
    {#if review}
      <dt>against</dt>
      <dd>{review.against}</dd>
    {/if}
    <dt>filed</dt>
    <dd>{ago(req.created)}</dd>
    <dt>status</dt>
    <dd>{req.status}{req.note ? `: ${req.note}` : ""}</dd>
  </dl>
  <div class="untrusted">
    <p class="label">reason — written by code in the sandbox, not by you</p>
    <p class="text">{req.reason}</p>
  </div>
  {#if req.status === "pending"}
    {#if loading && !review}
      <p class="muted small">bringing its commits here to review…</p>
    {:else if failed}
      <p class="warn">{failed}</p>
      <div class="actions">
        <button class="btn" onclick={() => void load()} disabled={loading}>Try again</button>
      </div>
    {:else if review}
      <div class="untrusted">
        <p class="label">what it pushes — written by code in the sandbox, read on this machine</p>
        <p class="part">commits it adds ({review.commits.length})</p>
        <pre class="text">{review.commits.join("\n") || "none: the remote has them"}</pre>
        <p class="part">files it changes ({review.files.length})</p>
        <pre class="text">{review.files.join("\n") || "none"}</pre>
        <p class="part">what changes under .github/, which CI runs once it is pushed</p>
        <pre class="text diff">{review.ci_diff || "nothing"}</pre>
      </div>
      {#if review.more}
        <p class="warn small">More changes than are shown: read them in the env before pushing.</p>
      {/if}
      <p class="muted small">
        Pushed with your git to {review.remote}: exactly this commit, never forced.
      </p>
    {/if}
    <label class="field">
      <span>note</span>
      <input
        type="text"
        bind:value={note}
        maxlength="300"
        placeholder="with Reject: why, for the sandbox to read"
      />
    </label>
    <div class="actions">
      <button
        class="btn primary"
        onclick={() => void pushIt()}
        disabled={!review || loading || !!app.busy}>Push from this machine</button
      >
      <button class="btn" onclick={() => void reject()} disabled={!!app.busy}>Reject</button>
    </div>
    <details class="as-command">
      <summary>as a command</summary>
      <div class="cmd"><CopyCommand cmd={`luoto approve -e ${app.env} ${req.id}`} /></div>
    </details>
  {/if}
{/if}

<style>
  h2 {
    margin: 0;
    font-size: 15px;
    word-break: break-all;
  }

  dl {
    display: grid;
    grid-template-columns: 58px 1fr;
    gap: 4px 8px;
    margin: 0;
    font-size: 13px;
  }

  dt {
    color: var(--halo-text-muted);
  }

  dd {
    margin: 0;
    overflow-wrap: anywhere;
  }

  .part {
    margin: 8px 0 2px;
    color: var(--halo-text-muted);
    font-size: 12px;
  }

  .text {
    margin: 0;
    white-space: pre-wrap;
    word-break: break-word;
    font-family: ui-monospace, "SF Mono", Menlo, monospace;
    font-size: 12px;
  }

  .diff {
    max-height: 320px;
    overflow: auto;
    font-size: 11px;
  }

  .as-command summary {
    padding-block: 5px;
    color: var(--halo-text-muted);
    font-size: 12px;
    cursor: pointer;
  }

  .as-command .cmd {
    margin-top: 6px;
  }
</style>
