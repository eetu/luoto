<script lang="ts">
  // A divider dragged to resize the region beside it: `axis` x moves left and right (a width),
  // y up and down (a height). `grow` is the direction that makes the region bigger. Arrows
  // nudge it once focused (Shift ×10), a double-click gives the region its own size back.

  let {
    axis,
    value,
    min,
    max,
    grow = 1,
    label,
    onchange,
    onend,
    onreset,
  }: {
    axis: "x" | "y";
    /** The region's size now, px. */
    value: number;
    min: number;
    max: number;
    /** +1 when dragging right (or down) grows it, -1 when left (or up) does. */
    grow?: 1 | -1;
    label: string;
    onchange: (size: number) => void;
    /** A drag or a nudge is over: the size to keep. */
    onend?: () => void;
    onreset?: () => void;
  } = $props();

  const STEP = 8;
  let from: { at: number; size: number } | null = null;
  const clamp = (n: number) => Math.round(Math.min(max, Math.max(min, n)));
  const pos = (e: PointerEvent) => (axis === "x" ? e.clientX : e.clientY);

  function down(e: PointerEvent) {
    if (e.button !== 0) return;
    e.preventDefault();
    from = { at: pos(e), size: value };
    try {
      (e.currentTarget as HTMLElement).setPointerCapture(e.pointerId);
    } catch {
      /* a synthetic event has no pointer to capture */
    }
  }

  function move(e: PointerEvent) {
    if (!from) return;
    onchange(clamp(from.size + grow * (pos(e) - from.at)));
  }

  function up() {
    if (!from) return;
    from = null;
    onend?.();
  }

  function key(e: KeyboardEvent) {
    const back = axis === "x" ? "ArrowLeft" : "ArrowUp";
    const on = axis === "x" ? "ArrowRight" : "ArrowDown";
    if (e.key !== back && e.key !== on) return;
    e.preventDefault();
    const step = (e.shiftKey ? STEP * 10 : STEP) * (e.key === on ? 1 : -1) * grow;
    onchange(clamp(value + step));
    onend?.();
  }
</script>

<!-- svelte-ignore a11y_no_noninteractive_tabindex, a11y_no_noninteractive_element_interactions (a focusable separator is ARIA's window splitter, a widget) -->
<div
  class="splitter {axis}"
  role="separator"
  tabindex="0"
  aria-label={label}
  aria-orientation={axis === "x" ? "vertical" : "horizontal"}
  aria-valuenow={Math.round(value)}
  aria-valuemin={min}
  aria-valuemax={max}
  title="drag to resize; double-click for its own size"
  onpointerdown={down}
  onpointermove={move}
  onpointerup={up}
  onpointercancel={up}
  onkeydown={key}
  ondblclick={() => onreset?.()}
></div>

<style>
  .splitter {
    position: absolute;
    z-index: 5;
    touch-action: none;
  }

  .splitter.x {
    top: 0;
    bottom: 0;
    width: 7px;
    margin-left: -3px;
    cursor: col-resize;
  }

  .splitter.y {
    right: 0;
    left: 0;
    height: 7px;
    margin-top: -3px;
    cursor: row-resize;
  }

  .splitter::after {
    position: absolute;
    background: transparent;
    content: "";
    transition: background 120ms;
  }

  .splitter.x::after {
    top: 0;
    bottom: 0;
    left: 3px;
    width: 1px;
  }

  .splitter.y::after {
    top: 3px;
    right: 0;
    left: 0;
    height: 1px;
  }

  .splitter:hover::after,
  .splitter:focus-visible::after {
    background: var(--halo-accent);
  }

  /* A band the width of the handle: a 1px line alone is too faint a focus. */
  .splitter:focus-visible {
    outline: none;
    background: var(--halo-accent-soft);
  }
</style>
