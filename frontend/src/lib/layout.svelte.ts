// The page's regions as dragged (`Splitter`) and folded: a preference of this browser's, as
// halo-interaction keeps layout, not the document's. A size of `null` is the region's own.

import { storageKey } from "$lib/identity";
import { MAC } from "$lib/platform";

const KEY = storageKey("layout");
const FOLDED_KEY = storageKey("folded");

type Sizes = {
  /** The env list's width, px. */
  nav: number | null;
  /** The side panel's width, px. */
  subject: number | null;
  /** The panel's height, px. */
  dock: number | null;
  /** The width of the panel's list of shells, px. */
  list: number | null;
};

/** What storage held under `key`, as an object (anything else is nothing). */
const stored = (key: string): Record<string, unknown> => {
  try {
    const got: unknown = JSON.parse(localStorage.getItem(key) ?? "{}");
    return got && typeof got === "object" ? (got as Record<string, unknown>) : {};
  } catch {
    return {};
  }
};

/** A stored size, if it is one: anything else is the region's own. */
const size = (v: unknown): number | null =>
  typeof v === "number" && Number.isFinite(v) && v > 0 ? v : null;

const read = (): Sizes => {
  const s = stored(KEY);
  return { nav: size(s.nav), subject: size(s.subject), dock: size(s.dock), list: size(s.list) };
};

/** The regions that fold, besides the panel under the surface (`dock.open`). */
export type Region = "nav" | "subject";

const readFolded = (): Record<Region, boolean> => {
  const s = stored(FOLDED_KEY);
  return { nav: s.nav === true, subject: s.subject === true };
};

class Layout {
  sizes = $state<Sizes>(read());
  /** Hidden: the env list (`nav`), the side panel (`subject`). */
  folded = $state<Record<Region, boolean>>(readFolded());
}

export const layout = new Layout();

/** Show region `r` if hidden, else hide it. */
export function toggleRegion(r: Region): void {
  layout.folded[r] = !layout.folded[r];
  try {
    localStorage.setItem(FOLDED_KEY, JSON.stringify(layout.folded));
  } catch {
    /* storage unavailable: the page forgets on reload */
  }
}

/** Each region's key, as VS Code's sidebars'. */
export const REGION_KEY: Record<Region, string> = MAC
  ? { nav: "⌘B", subject: "⌥⌘B" }
  : { nav: "Ctrl+B", subject: "Ctrl+Alt+B" };

/**
 * The region key `e` presses, if any. Off macOS a terminal keeps Ctrl+B (readline, tmux).
 */
export const regionKey = (e: KeyboardEvent): Region | null => {
  if (e.code !== "KeyB" || e.shiftKey) return null;
  const mod = MAC ? e.metaKey && !e.ctrlKey : e.ctrlKey && !e.metaKey;
  if (!mod) return null;
  // Off macOS Ctrl+Alt is AltGr, which types characters on some layouts.
  if (!MAC && e.getModifierState?.("AltGraph")) return null;
  if (!MAC && (e.target as HTMLElement | null)?.closest?.(".xterm")) return null;
  return e.altKey ? "subject" : "nav";
};

/** Keep the sizes for the next load. */
export function saveLayout(): void {
  try {
    localStorage.setItem(KEY, JSON.stringify(layout.sizes));
  } catch {
    /* storage unavailable: the page forgets on reload */
  }
}
