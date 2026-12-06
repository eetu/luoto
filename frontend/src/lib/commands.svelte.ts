// The command palette: every app-level verb by name, as in VS Code (⇧⌘P, or F1 where the
// browser keeps Ctrl+Shift+P for a private window). A command the moment rules out stays
// listed, greyed with the reason, so the palette teaches what exists.

import { storageKey } from "$lib/identity";
import { MAC } from "$lib/platform";

export type Command = {
  /** Its name for the recently used, which a label that changes (maximise, restore) isn't. */
  id: string;
  label: string;
  /** Its key, shown beside it. */
  key?: string;
  run: () => void;
  /** Why it can't run now; none while it can. */
  why?: string | null;
};

export const PALETTE_KEY = MAC ? "⇧⌘P" : "Ctrl+Shift+P";

export const isPaletteKey = (e: KeyboardEvent): boolean =>
  (e.key === "F1" && !e.metaKey && !e.ctrlKey && !e.altKey && !e.shiftKey) ||
  (MAC
    ? e.metaKey && e.shiftKey && !e.ctrlKey && !e.altKey && e.key.toLowerCase() === "p"
    : e.ctrlKey && e.shiftKey && !e.metaKey && !e.altKey && e.code === "KeyP");

class PaletteState {
  open = $state(false);
}

export const palette = new PaletteState();

/**
 * How well `query` names `label`, lower is better, or null when it doesn't: the start of a
 * word, then anywhere in it, then its letters in order ("tnew" finds "Terminal: new shell").
 */
export function rank(label: string, query: string): number | null {
  const l = label.toLowerCase();
  const q = query.trim().toLowerCase();
  if (!q) return 0;
  const at = l.indexOf(q);
  if (at === 0 || (at > 0 && /[\s:]/.test(l[at - 1]))) return at;
  if (at > 0) return 100 + at;
  let from = 0;
  for (const c of q) {
    const found = l.indexOf(c, from);
    if (found < 0) return null;
    from = found + 1;
  }
  return 1000 + from;
}

/**
 * `commands` that `query` names, best first; among equals the most recently run (`recent`,
 * newest first), then each in its place.
 */
export const matching = (commands: Command[], query: string, recent: string[] = []): Command[] => {
  const used = (c: Command) => {
    const at = recent.indexOf(c.id);
    return at < 0 ? recent.length : at;
  };
  return commands
    .map((c, i) => ({ c, i, r: rank(c.label, query) }))
    .filter((m): m is { c: Command; i: number; r: number } => m.r !== null)
    .sort((a, b) => a.r - b.r || used(a.c) - used(b.c) || a.i - b.i)
    .map((m) => m.c);
};

/** The commands run lately, newest first, kept in this browser: the palette lists them first. */
const RECENT_KEY = storageKey("recent-commands");
const RECENT = 5;

const stored = (): string[] => {
  try {
    return JSON.parse(localStorage.getItem(RECENT_KEY) ?? "[]") as string[];
  } catch {
    return [];
  }
};

class Recent {
  ids = $state<string[]>(typeof localStorage === "undefined" ? [] : stored());
}

const ran = new Recent();

export const recent = (): string[] => ran.ids;

export function ranRecently(id: string): void {
  ran.ids = [id, ...ran.ids.filter((r) => r !== id)].slice(0, RECENT);
  try {
    localStorage.setItem(RECENT_KEY, JSON.stringify(ran.ids));
  } catch {
    /* storage unavailable: the order lasts until a reload */
  }
}
