<script lang="ts">
  import CopyCommand from "$lib/components/CopyCommand.svelte";
  import { app } from "$lib/stores/app.svelte";

  // Folders kept live in this env (from another env or this machine), and where this env's
  // own go, as `luoto status` says them.
  const d = $derived(app.detail);
</script>

{#if d && (d.live.length > 0 || d.live_to.length > 0)}
  <div class="section">
    <p class="label">live shares</p>
    {#each d.live as line, n (n)}
      <p class="small mono">/live/{line}</p>
    {/each}
    {#each d.live_to as line, n (n)}
      <p class="small">{line}: this env's files reach it as they change</p>
    {/each}
    {#if d.live.length > 0}
      <CopyCommand cmd={`luoto share sync -e ${d.name}`} />
    {/if}
  </div>
{/if}
