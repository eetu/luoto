<script lang="ts">
  import { type Command, matching, palette } from "$lib/commands.svelte";
  import Modal from "$lib/components/Modal.svelte";

  // The command palette on the one Modal: type to narrow, ↑ ↓ to pick, Enter runs, Escape
  // closes. A command the moment rules out is listed greyed with its reason, never left out.

  let { commands }: { commands: Command[] } = $props();

  let query = $state("");
  let at = $state(0);
  const shown = $derived(matching(commands, query));
  const runnable = $derived(shown.filter((c) => !c.why));

  $effect(() => {
    if (palette.open) {
      query = "";
      at = 0;
    }
  });

  function close() {
    palette.open = false;
  }

  function run(c: Command | undefined) {
    if (!c || c.why) return;
    close();
    c.run();
  }

  function onKey(e: KeyboardEvent) {
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      const n = runnable.length;
      if (n) at = (at + (e.key === "ArrowDown" ? 1 : n - 1)) % n;
    }
  }
</script>

<Modal
  open={palette.open}
  title="Run a command"
  onClose={close}
  onConfirm={() => run(runnable[at])}
>
  {#snippet body()}
    <input
      class="query"
      type="text"
      placeholder="type to find a command"
      aria-label="command"
      role="combobox"
      aria-expanded="true"
      aria-controls="commands"
      aria-activedescendant={runnable[at] ? `command-${shown.indexOf(runnable[at])}` : undefined}
      bind:value={query}
      oninput={() => (at = 0)}
      onkeydown={onKey}
      autocomplete="off"
      spellcheck="false"
    />
    <ul id="commands" class="list" role="listbox" aria-label="commands">
      {#each shown as c, i (c.label)}
        {@const on = runnable[at] === c}
        <!-- svelte-ignore a11y_click_events_have_key_events (the combobox's input takes the keys) -->
        <li
          id="command-{i}"
          role="option"
          aria-selected={on}
          aria-disabled={c.why ? "true" : undefined}
          class:on
          class:off={!!c.why}
          title={c.why ?? undefined}
          onmousedown={(e) => e.preventDefault()}
          onclick={() => run(c)}
        >
          <span class="label">{c.label}</span>
          {#if c.why}<span class="hint">{c.why}</span>{:else if c.key}<kbd>{c.key}</kbd>{/if}
        </li>
      {:else}
        <li class="none muted">no command matches</li>
      {/each}
    </ul>
  {/snippet}
</Modal>

<style>
  .query {
    width: 100%;
    margin-bottom: 8px;
  }

  .list {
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
    cursor: pointer;
    font-size: 13px;
  }

  li.on {
    border-color: var(--halo-accent);
    background: var(--halo-accent-soft);
  }

  li.off {
    cursor: default;
    color: var(--halo-text-muted);
  }

  li.none {
    cursor: default;
  }

  .hint {
    font-size: 11px;
  }

  kbd {
    color: var(--halo-text-muted);
    font-family: inherit;
    font-size: 11px;
  }
</style>
