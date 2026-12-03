<script lang="ts">
  import type { Snippet } from "svelte";

  import { closeMenu } from "$lib/menu.svelte";

  // The one dialog shell: veil, focus (kept inside while open, and back where it was on close),
  // Escape (bound at the window), Enter-with-button-guard, and the halo-dialog geometry where
  // only the body scrolls.
  // A palette sits near the top, so its input stays put as its list grows (`placement`), and
  // needs no heading (`bare`: the title still names the dialog).
  let {
    open,
    title,
    onClose,
    onConfirm,
    body,
    footer,
    placement = "center",
    bare = false,
  }: {
    open: boolean;
    title: string;
    onClose: () => void;
    onConfirm?: () => void;
    body: Snippet;
    footer?: Snippet;
    placement?: "center" | "top";
    bare?: boolean;
  } = $props();

  let panel = $state<HTMLElement>();

  const FOCUSABLE =
    "a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), " +
    'textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

  /** Tab from the last of the dialog's controls goes to its first, and back: never behind it. */
  function keepFocus(e: KeyboardEvent) {
    if (!panel) return;
    const items = [...panel.querySelectorAll<HTMLElement>(FOCUSABLE)].filter(
      (el) => el.getClientRects().length > 0,
    );
    const [first, last] = [items[0], items.at(-1)];
    const at = document.activeElement;
    const to =
      !first || !last
        ? panel
        : !(at instanceof Node) || !panel.contains(at) || at === panel
          ? e.shiftKey
            ? last
            : first
          : e.shiftKey && at === first
            ? last
            : !e.shiftKey && at === last
              ? first
              : null;
    if (to) {
      e.preventDefault();
      to.focus();
    }
  }

  function onKeydown(e: KeyboardEvent) {
    if (!open) return;
    if (e.key === "Tab") return keepFocus(e);
    if (e.key === "Escape") {
      e.stopPropagation();
      onClose();
      return;
    }
    // Enter that ends an input method's composition picks a character, not the dialog.
    if (e.key === "Enter" && onConfirm && !e.isComposing) {
      const el = document.activeElement;
      if (el instanceof HTMLButtonElement || el instanceof HTMLTextAreaElement) return;
      e.preventDefault();
      onConfirm();
    }
  }

  /**
   * Focus into the dialog, and back to where it was once the dialog goes, unless what the
   * dialog did put it somewhere else (a terminal a command opened).
   */
  function focusFirst(node: HTMLElement) {
    const before = document.activeElement;
    (node.querySelector<HTMLElement>("input, select, textarea") ?? node).focus();
    return () => {
      const now = document.activeElement;
      if (!(before instanceof HTMLElement) || !before.isConnected) return;
      if (now === null || now === document.body || node.contains(now)) {
        requestAnimationFrame(() => before.focus());
      }
    };
  }

  $effect(() => {
    if (open) closeMenu();
  });
</script>

<svelte:window onkeydown={onKeydown} />

{#if open}
  <!-- svelte-ignore a11y_click_events_have_key_events, a11y_no_static_element_interactions -->
  <div
    class="scrim"
    class:top={placement === "top"}
    onclick={(e) => e.target === e.currentTarget && onClose()}
  >
    <div
      class="halo-dialog halo-card"
      class:bare
      role="dialog"
      aria-modal="true"
      aria-label={title}
      tabindex="-1"
      bind:this={panel}
      {@attach focusFirst}
    >
      {#if !bare}
        <header>
          <h2>{title}</h2>
        </header>
      {/if}
      <div data-body>{@render body()}</div>
      {#if footer}
        <footer>{@render footer()}</footer>
      {/if}
    </div>
  </div>
{/if}

<style>
  .scrim {
    position: fixed;
    inset: 0;
    z-index: 50;
    display: grid;
    place-items: center;
    padding: 24px;
    background: rgb(0 0 0 / 0.35);
  }

  .scrim.top .halo-dialog {
    top: 12vh;
    max-height: 70vh;
    transform: translateX(-50%);
  }

  .bare :global([data-body]) {
    padding-top: 12px;
  }

  h2 {
    margin: 0;
    font-size: 15px;
    font-weight: 600;
  }
</style>
