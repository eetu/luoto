<script lang="ts">
  import { type Command, matching, palette, ranRecently, recent } from "$lib/commands.svelte";
  import Modal from "$lib/components/Modal.svelte";

  // The command palette on the one Modal, near the top and without a heading: type to narrow,
  // ↑ ↓ to pick, Enter runs, Escape closes. A command the moment rules out is listed greyed
  // with its reason and can be picked, where Enter leaves the reason showing.

  let { commands }: { commands: Command[] } = $props();

  let query = $state("");
  /** The picked command, by id: it stays picked as the list around it changes. */
  let picked = $state<string | null>(null);
  const shown = $derived(matching(commands, query, recent()));
  const at = $derived(
    Math.max(
      0,
      shown.findIndex((c) => c.id === picked),
    ),
  );
  let list = $state<HTMLElement | null>(null);

  $effect(() => {
    if (palette.open) {
      query = "";
      picked = null;
    }
  });

  // The picked row stays in view.
  $effect(() => {
    void at;
    list?.querySelector('[aria-selected="true"]')?.scrollIntoView({ block: "nearest" });
  });

  function close() {
    palette.open = false;
  }

  function run(c: Command | undefined) {
    if (!c || c.why) return;
    ranRecently(c.id);
    close();
    c.run();
  }

  function onKey(e: KeyboardEvent) {
    const n = shown.length;
    if ((e.key === "ArrowDown" || e.key === "ArrowUp") && n) {
      e.preventDefault();
      picked = shown[(at + (e.key === "ArrowDown" ? 1 : n - 1)) % n].id;
    } else if (e.key === "Tab") {
      // The palette keeps the keys; nothing behind it takes focus.
      e.preventDefault();
    }
  }
</script>

<Modal
  open={palette.open}
  title="Run a command"
  placement="top"
  bare
  onClose={close}
  onConfirm={() => run(shown[at])}
>
  {#snippet body()}
    <input
      class="query"
      type="text"
      placeholder="Run a command"
      role="combobox"
      aria-label="command"
      aria-expanded="true"
      aria-autocomplete="list"
      aria-controls="commands"
      aria-activedescendant={shown.length ? `command-${at}` : undefined}
      bind:value={query}
      oninput={() => (picked = null)}
      onkeydown={onKey}
      autocomplete="off"
      spellcheck="false"
    />
    {#if shown.length}
      <ul id="commands" class="commands" role="listbox" aria-label="commands" bind:this={list}>
        {#each shown as c, i (c.id)}
          <!-- svelte-ignore a11y_click_events_have_key_events (the combobox's input takes the keys) -->
          <li
            id="command-{i}"
            role="option"
            aria-selected={i === at}
            aria-disabled={c.why ? "true" : undefined}
            class:on={i === at}
            class:off={!!c.why}
            onmousedown={(e) => e.preventDefault()}
            onclick={() => run(c)}
          >
            <span class="name">{c.label}</span>
            {#if c.why}<span class="hint">{c.why}</span>{:else if c.key}<kbd>{c.key}</kbd>{/if}
          </li>
        {/each}
      </ul>
    {:else}
      <p class="none" role="status">no command matches</p>
    {/if}
  {/snippet}
</Modal>

<style>
  .query {
    position: sticky;
    z-index: 1;
    top: 0;
    width: 100%;
    margin-bottom: 8px;
    outline-offset: -1px;
    background: var(--halo-bg-main);
  }

  .commands {
    margin: 0;
    padding: 0;
    list-style: none;
  }

  li {
    display: flex;
    gap: 12px;
    align-items: baseline;
    justify-content: space-between;
    padding: 6px 8px;
    border: 1px solid transparent;
    border-radius: var(--halo-radius);
    color: var(--halo-text-main);
    cursor: pointer;
    font-size: 13px;
  }

  li:not(.on):not(.off):hover {
    background: var(--halo-bg-light);
  }

  li.on {
    border-color: var(--halo-accent);
    background: var(--halo-accent-soft);
  }

  li.off {
    cursor: default;
    color: var(--halo-text-muted);
  }

  .name {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .hint,
  kbd {
    flex: none;
    color: var(--halo-text-muted);
    font-family: inherit;
    font-size: 11px;
    white-space: nowrap;
  }

  .none {
    margin: 0;
    padding: 6px 8px;
    color: var(--halo-text-muted);
    font-size: 13px;
  }
</style>
