<script lang="ts">
  import CopyCommand from "$lib/components/CopyCommand.svelte";
  import { app } from "$lib/stores/app.svelte";

  // Folders kept live in this env at /shares/<name> (from another env or this machine), and
  // where this env's own go, as `luoto status` says them.
  const d = $derived(app.detail);
</script>

{#if d}
  <div class="section">
    <p class="label">shares</p>
    {#if d.shares.length === 0 && d.shares_to.length === 0}
      <p class="muted small">
        none; a folder of this machine or another env's, kept live at /shares/&lt;name&gt;:
      </p>
      <CopyCommand cmd={`luoto share add -e ${d.name} <folder or env>`} />
    {/if}
    {#each d.shares as line, n (n)}
      <p class="small mono line">/shares/{line}</p>
    {/each}
    {#each d.shares_to as line, n (n)}
      <p class="small line">{line}: this env's files reach it as they change</p>
    {/each}
    {#if d.shares.length > 0}
      <CopyCommand cmd={`luoto share sync -e ${d.name}`} />
    {/if}
  </div>
{/if}

<style>
  .line {
    overflow-wrap: anywhere;
  }
</style>
