<script lang="ts">
  import { api } from "$lib/api";
  import { errorText } from "$lib/stores/app.svelte";
  import { dock } from "$lib/terminals.svelte";

  // The panel's output: what the env's installs printed, as `umpio logs installs` shows it
  // (the CLI's own `==` lines among them). Read again while shown, every second while an install
  // this page started runs; it stays when the install ends. Code in the sandbox wrote most of
  // it, so it is plain text that the backend escaped.

  let { env, shown }: { env: string | null; shown: boolean } = $props();

  const QUICK = 1000;
  const SLOW = 3000;
  /** Pixels from the end within which the view follows what is added. */
  const FOLLOW = 24;

  let text = $state("");
  /** The env whose output `text` is. */
  let of = $state<string | null>(null);
  let error = $state<string | null>(null);
  let box = $state<HTMLElement>();

  $effect(() => {
    if (!shown || !env) return;
    const name = env;
    const wait = dock.installing === name ? QUICK : SLOW;
    let live = true;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const read = async () => {
      if (!document.hidden) {
        try {
          const got = (await api.installLog(name)).join("\n");
          if (!live) return;
          error = null;
          if (got !== text || of !== name) {
            const end =
              !box || of !== name || box.scrollHeight - box.scrollTop - box.clientHeight < FOLLOW;
            [text, of] = [got, name];
            if (end) requestAnimationFrame(() => box && (box.scrollTop = box.scrollHeight));
          }
        } catch (e) {
          if (live) error = errorText(e);
        }
      }
      if (live) timer = setTimeout(() => void read(), wait);
    };
    void read();
    return () => {
      live = false;
      clearTimeout(timer);
    };
  });
</script>

<div class="output">
  {#if error}
    <p class="note error">{error}</p>
  {:else if of !== env}
    <p class="note muted">reading…</p>
  {:else if !text}
    <p class="note muted">
      nothing installed in {env} yet: packages, toolchains and agents print here as they install
    </p>
  {:else}
    <p class="label">
      {dock.installing === env ? "installing: " : ""}what installs printed, written by code in the
      sandbox
    </p>
    <!-- svelte-ignore a11y_no_noninteractive_tabindex (a scrolling log is focused to scroll it by keyboard) -->
    <pre
      class="log"
      role="region"
      aria-label="install output"
      tabindex="0"
      bind:this={box}>{text}</pre>
  {/if}
</div>

<style>
  .output {
    display: flex;
    flex-direction: column;
    height: 100%;
    min-height: 0;
    padding: 6px 8px 8px;
  }

  .note {
    margin: 0;
    padding: 8px 8px;
    font-size: 13px;
  }

  .label {
    margin: 0 0 4px;
  }

  .log {
    flex: 1;
    min-height: 0;
    margin: 0;
    padding: 6px 8px;
    overflow: auto;
    border-radius: var(--halo-radius);
    background: var(--halo-bg-light);
    font-family: ui-monospace, "SF Mono", Menlo, Consolas, monospace;
    font-size: 12px;
    line-height: 1.45;
    white-space: pre-wrap;
    word-break: break-word;
  }

  .log:focus-visible {
    outline: 2px solid var(--halo-accent);
    outline-offset: -2px;
  }
</style>
