<script lang="ts">
  import ShieldQuestion from "@lucide/svelte/icons/shield-question";

  import { api } from "$lib/api";
  import { openMenu } from "$lib/menu.svelte";
  import {
    act,
    ago,
    app,
    installLabel,
    installOutcome,
    isTunnel,
    requestTarget,
    say,
    TTLS,
  } from "$lib/stores/app.svelte";
  import type { AccessRequest } from "$lib/types";

  // Requests ticked for one decision; ids no longer pending drop out. A variable request takes
  // a value, and a push its review, each on its own panel, so neither is ever ticked.
  let picked = $state<number[]>([]);
  let ttl = $state(60);
  const ownPanel = (r: AccessRequest) => r.install?.kind === "var" || r.install?.kind === "push";
  const batchable = $derived(app.pending.filter((r) => !ownPanel(r)));
  const chosen = $derived(batchable.filter((r) => picked.includes(r.id)));
  const accessChosen = $derived(chosen.some((r) => !r.install));

  function pick(id: number, on: boolean) {
    picked = on ? [...picked, id] : picked.filter((p) => p !== id);
  }

  /** Approve or reject every ticked request in turn. One whose rule has risks, whose install
   * the gate denied hosts, or that fails, stays ticked for review on its own: a batch never
   * confirms risks or allows hosts. */
  async function decide(approve: boolean) {
    const env = app.env;
    if (!env || chosen.length === 0) return;
    const reqs = chosen;
    const verb = approve ? "approved" : "rejected";
    const outcome = await act(
      `${approve ? "approving" : "rejecting"} ${reqs.length}…`,
      async () => {
        const left: number[] = [];
        for (const r of reqs) {
          try {
            if (!approve) await api.reject(env, r);
            else {
              const done = await api.approve(env, r, r.install || !ttl ? undefined : `${ttl}m`);
              if (r.install && installOutcome(r, done)) left.push(r.id);
            }
          } catch {
            left.push(r.id);
          }
        }
        return left;
      },
    );
    if (!outcome) return;
    picked = outcome;
    const done = reqs.length - outcome.length;
    say(
      outcome.length === 0
        ? `${verb} ${done}`
        : `${verb} ${done}; #${outcome.join(", #")} need review one by one`,
      outcome.length > 0,
    );
  }

  const review = (r: AccessRequest) => (app.subject = { kind: "request", id: r.id });

  /** Approve one request as asked, for an hour; one whose rule has risks, or whose install the
   * gate denied hosts, opens for review. */
  const approveOne = async (r: AccessRequest) => {
    const env = app.env;
    if (!env) return;
    const done = await act(
      r.install ? "installing…" : "approving…",
      () => api.approve(env, r, r.install ? undefined : "60m"),
      undefined,
      () => {
        review(r);
        say(`#${r.id} has risks to confirm`, true);
      },
    );
    if (!done) return;
    if (r.install && installOutcome(r, done)) {
      review(r);
      say(`#${r.id}: the gate denied its install hosts, to allow or not`, true);
      return;
    }
    say(`approved #${r.id}`);
  };

  function menu(e: MouseEvent, r: AccessRequest) {
    const takesValue = r.install?.kind === "var";
    const takesReview = r.install?.kind === "push";
    const busy = !!app.busy;
    openMenu(e, `#${r.id} ${r.install ? installLabel(r.install) : requestTarget(r)}`, [
      {
        label: "Approve",
        run: () => void approveOne(r),
        disabled: takesValue || takesReview || busy,
        hint: takesValue
          ? "needs a value"
          : takesReview
            ? "needs a review"
            : busy
              ? "busy"
              : r.install
                ? undefined
                : `${isTunnel(r) ? "tunnel" : r.access}${r.ws ? ", websockets" : ""}${r.private ? ", your network" : ""}, 1 h`,
      },
      {
        label: "Reject",
        run: () => {
          const env = app.env;
          if (env) void act("rejecting…", () => api.reject(env, r), `rejected #${r.id}`);
        },
        danger: true,
        disabled: busy,
        hint: busy ? "busy" : undefined,
      },
      { label: "Review…", run: () => review(r) },
    ]);
  }
</script>

{#if app.pending.length > 0}
  <div class="requests">
    {#if batchable.length > 1}
      <div class="batch">
        <label class="all">
          <input
            type="checkbox"
            checked={chosen.length === batchable.length}
            indeterminate={chosen.length > 0 && chosen.length < batchable.length}
            onchange={(e) => (picked = e.currentTarget.checked ? batchable.map((r) => r.id) : [])}
          />
          {chosen.length > 0 ? `${chosen.length} selected` : "select all"}
        </label>
        {#if chosen.length > 0}
          {#if accessChosen}
            <label class="field">
              <span>access for</span>
              <select bind:value={ttl}>
                {#each TTLS as t (t.minutes)}<option value={t.minutes}>{t.label}</option>{/each}
              </select>
            </label>
          {/if}
          <button class="btn primary" onclick={() => void decide(true)} disabled={!!app.busy}
            >Approve {chosen.length}</button
          >
          <button class="btn" onclick={() => void decide(false)} disabled={!!app.busy}
            >Reject {chosen.length}</button
          >
        {/if}
      </div>
    {/if}
    {#each app.pending as r (r.id)}
      <div
        class="request halo-card"
        class:selected={app.subject.kind === "request" && app.subject.id === r.id}
        oncontextmenu={(e) => menu(e, r)}
        role="listitem"
      >
        {#if batchable.length > 1}
          {@const own = ownPanel(r)}
          <input
            type="checkbox"
            aria-label="select request #{r.id}"
            title={own
              ? r.install?.kind === "push"
                ? "needs a review: open it to see what it pushes"
                : "needs a value: open it to give one"
              : undefined}
            disabled={own}
            checked={!own && picked.includes(r.id)}
            onchange={(e) => pick(r.id, e.currentTarget.checked)}
          />
        {/if}
        <button class="open" onclick={() => review(r)}>
          <ShieldQuestion size={16} />
          {#if r.install}
            <span
              >{r.install.kind === "package" || r.install.kind === "tool" ? "install " : ""}<b
                >{installLabel(r.install)}</b
              > requested from inside the sandbox</span
            >
          {:else if isTunnel(r)}
            <span
              >an uninspected tunnel to <b>{requestTarget(r)}</b>{r.private
                ? " on your network or VPN"
                : ""} requested from inside the sandbox</span
            >
          {:else}
            <span
              ><b>{r.access}</b> access to <b>{requestTarget(r)}</b>{r.ws
                ? ", websockets too"
                : ""}{r.private ? " on your network or VPN" : ""}
              requested from inside the sandbox</span
            >
          {/if}
          <span class="muted">#{r.id}, {ago(r.created)}: review</span>
        </button>
      </div>
    {/each}
  </div>
{/if}

<style>
  .requests {
    display: flex;
    flex-direction: column;
    gap: 6px;
    padding: 0 18px 10px;
  }

  .batch {
    display: flex;
    flex-wrap: wrap;
    gap: 10px;
    align-items: center;
    min-height: 30px;
    font-size: 13px;
  }

  .all {
    display: flex;
    gap: 8px;
    align-items: center;
    margin-right: auto;
    padding-left: 12px;
    color: var(--halo-text-muted);
  }

  input[type="checkbox"] {
    flex: none;
    margin: 0;
    accent-color: var(--halo-accent);
  }

  .request {
    display: flex;
    gap: 10px;
    align-items: center;
    padding: 0 0 0 12px;
    border: 1px solid transparent;
  }

  .open {
    display: flex;
    flex: 1;
    gap: 10px;
    align-items: center;
    min-width: 0;
    padding: 9px 12px 9px 0;
    border: 0;
    background: none;
    color: var(--halo-text-main);
    font: inherit;
    text-align: left;
    cursor: pointer;
  }

  .open :global(svg) {
    flex: none;
    color: var(--halo-accent);
  }

  .open span:nth-of-type(1) {
    flex: 1;
  }

  .request.selected {
    border-color: var(--halo-accent);
  }
</style>
