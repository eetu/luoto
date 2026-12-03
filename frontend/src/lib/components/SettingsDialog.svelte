<script lang="ts">
  import Modal from "$lib/components/Modal.svelte";
  import Segmented from "$lib/components/Segmented.svelte";
  import { setTheme, type Theme, theme } from "$lib/theme.svelte";

  // The UI's own settings, kept in this browser: a choice applies as it is made.

  let { open, onClose }: { open: boolean; onClose: () => void } = $props();

  const THEMES: { value: Theme; label: string }[] = [
    { value: "auto", label: "auto" },
    { value: "light", label: "light" },
    { value: "dark", label: "dark" },
  ];
</script>

<Modal {open} title="Settings" {onClose} onConfirm={onClose}>
  {#snippet body()}
    <div class="field">
      <span>theme</span>
      <Segmented label="theme" options={THEMES} value={theme.choice} onchange={setTheme} />
    </div>
    <p class="small muted">auto follows the system's light or dark. Kept in this browser.</p>
  {/snippet}
  {#snippet footer()}
    <button class="btn" onclick={onClose}>Done</button>
  {/snippet}
</Modal>

<style>
  .field + .small {
    margin-top: 10px;
  }
</style>
