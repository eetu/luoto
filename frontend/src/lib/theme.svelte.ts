// The page's theme: the system's (auto, the default), light or dark, a preference of this
// browser's. The tokens (halo.css) key off `<html data-theme>`, the theme shown; app.html
// writes it before the first paint, this module from then on.

import { storageKey } from "$lib/identity";

export type Theme = "auto" | "light" | "dark";

const KEY = storageKey("theme");

const stored = (): Theme => {
  try {
    const t = localStorage.getItem(KEY);
    return t === "light" || t === "dark" ? t : "auto";
  } catch {
    return "auto";
  }
};

const system =
  typeof window !== "undefined" ? window.matchMedia("(prefers-color-scheme: dark)") : null;

class ThemeState {
  choice = $state<Theme>(stored());
}

export const theme = new ThemeState();

const listeners: (() => void)[] = [];

/** Run `f` whenever the theme shown changes: for what paints its own colours (xterm). */
export const onTheme = (f: () => void): void => {
  listeners.push(f);
};

function apply(): void {
  const shown = theme.choice === "auto" ? (system?.matches ? "dark" : "light") : theme.choice;
  // The browser's own chrome too (app.html's metas, one per system scheme).
  for (const meta of document.querySelectorAll('meta[name="theme-color"]')) {
    meta.setAttribute("content", shown === "dark" ? "#0f0f0f" : "#f8f8f8");
  }
  const root = document.documentElement;
  if (root.dataset.theme === shown) return;
  root.dataset.theme = shown;
  for (const f of listeners) f();
}

export function setTheme(choice: Theme): void {
  theme.choice = choice;
  try {
    if (choice === "auto") localStorage.removeItem(KEY);
    else localStorage.setItem(KEY, choice);
  } catch {
    /* storage unavailable: the page forgets on reload */
  }
  apply();
}

if (typeof document !== "undefined") {
  apply();
  system?.addEventListener("change", () => {
    if (theme.choice === "auto") apply();
  });
}
