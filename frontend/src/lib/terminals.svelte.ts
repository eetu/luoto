// The panel under the surface (the dock): its terminal, a login shell in an env per session,
// which the env holds past this page (`sandbox pty`), over a WebSocket to `umpio ui` that comes
// back after a reload or a dropped connection, and its output, what the env's installs printed.
// Shells and their states are reactive; each session's xterm.js and socket are held here,
// outside reactive state.

import type { FitAddon } from "@xterm/addon-fit";
import type { Terminal } from "@xterm/xterm";
import { untrack } from "svelte";

import { api, terminalSocket } from "$lib/api";
import { isPaletteKey } from "$lib/commands.svelte";
import { storageKey } from "$lib/identity";
import { regionKey } from "$lib/layout.svelte";
import { MAC } from "$lib/platform";
import { app, errorText, say } from "$lib/stores/app.svelte";
import { onTheme } from "$lib/theme.svelte";

export { MAC };

export type Session = {
  key: string;
  env: string;
  /** The backend's id for it, once opened. */
  id: string | null;
  /** Its number among the env's shells, for its tab: `shell`, `shell 2`. */
  n: number;
  /** The shells shown side by side with it share this (a split); one alone has its own key. */
  group: string;
  /** `reconnecting`: the socket dropped, the shell runs on; `elsewhere`: another tab shows it. */
  state: "opening" | "open" | "reconnecting" | "elsewhere" | "ended";
  /** How it ended: `exited 0`, or the backend's reason. */
  end: string | null;
};

/** The dock's key: ⌘J as in VS Code; elsewhere Ctrl+`, since Ctrl+J is a terminal's newline. */
export const DOCK_KEY = MAC ? "⌘J" : "Ctrl+`";

export const isDockKey = (e: KeyboardEvent): boolean =>
  MAC
    ? e.metaKey && !e.ctrlKey && !e.altKey && e.key.toLowerCase() === "j"
    : e.ctrlKey && !e.metaKey && !e.altKey && e.code === "Backquote";

/** A new shell beside the one with the keys, as in VS Code. */
export const SPLIT_KEY = MAC ? "⌘\\" : "Ctrl+Shift+5";

/** By the key's place, as layouts that type `\\` with Option (Nordic, German) still have it. */
const isSplitKey = (e: KeyboardEvent): boolean =>
  e.type === "keydown" &&
  (MAC
    ? e.metaKey && !e.ctrlKey && (e.code === "Backslash" || e.key === "\\")
    : e.ctrlKey && e.shiftKey && !e.metaKey && !e.altKey && e.code === "Digit5");

const OPEN_KEY = storageKey("dock-open");
const VIEW_KEY = storageKey("dock-view");

export type View = "terminal" | "output";

const stored = (key: string): string | null => {
  try {
    return localStorage.getItem(key);
  } catch {
    return null;
  }
};

class DockState {
  open = $state(stored(OPEN_KEY) === "1");
  /** What the panel shows: a preference of this browser's, as its being open is. */
  view = $state<View>(stored(VIEW_KEY) === "output" ? "output" : "terminal");
  maximised = $state(false);
  /** The env an install this page started runs in: its output is read more often. */
  installing = $state<string | null>(null);
  sessions = $state<Session[]>([]);
  /** The tab shown for each env. */
  active = $state<Record<string, string>>({});
  /** A shell whose close waits for a yes: something runs in it. */
  confirmClose = $state<string | null>(null);
  /** Each shell's share of its group's width, against the others' (1 when not dragged). */
  widths = $state<Record<string, number>>({});
}

export const dock = new DockState();

type Wire = {
  term: Terminal;
  fit: FitAddon;
  node: HTMLElement;
  socket: WebSocket | null;
  observer: ResizeObserver;
  resizing?: ReturnType<typeof setTimeout>;
  /** The next reconnect, and how long the one after waits. */
  retry?: ReturnType<typeof setTimeout>;
  backoff: number;
  /** Attempts in a row that never opened. */
  failures: number;
};

// eslint-disable-next-line svelte/prefer-svelte-reactivity -- imperative handles, never rendered
const wires = new Map<string, Wire>();
const encoder = new TextEncoder();
// eslint-disable-next-line svelte/prefer-svelte-reactivity -- bookkeeping, never rendered
const restored = new Set<string>();
/** The envs whose shells are still being listed. */
// eslint-disable-next-line svelte/prefer-svelte-reactivity -- bookkeeping, never rendered
const listing = new Map<string, Promise<void>>();

/** Waits before reconnecting: doubling from half a second to ten. */
const FIRST_RETRY = 500;
const LAST_RETRY = 10_000;
/** Attempts that never open before the page asks whether the shell still exists. */
const FAILURES = 3;

/**
 * The shells this browser tab showed, kept for its next load: a reload takes them back
 * though the env still counts the page before it as their viewer.
 */
const SHOWN_KEY = storageKey("shown-terminals");

const shownHere = (): Set<string> => {
  try {
    return new Set(JSON.parse(sessionStorage.getItem(SHOWN_KEY) ?? "[]") as string[]);
  } catch {
    return new Set();
  }
};

const markShown = (id: string, shown: boolean): void => {
  const ids = shownHere();
  if (shown) ids.add(id);
  else ids.delete(id);
  try {
    sessionStorage.setItem(SHOWN_KEY, JSON.stringify([...ids]));
  } catch {
    /* storage unavailable: a reload asks to take them back */
  }
};

export const label = (s: Session): string => (s.n === 1 ? "shell" : `shell ${s.n}`);

export const running = (env: string): boolean =>
  app.overview?.envs.find((e) => e.name === env)?.dev === "running";

const find = (key: string): Session | undefined => dock.sessions.find((s) => s.key === key);

const setOpen = (open: boolean): void => {
  dock.open = open;
  try {
    if (open) localStorage.setItem(OPEN_KEY, "1");
    else localStorage.removeItem(OPEN_KEY);
  } catch {
    /* storage unavailable: the dock forgets on reload */
  }
};

/** Show `view` in the panel; the terminal's shown shell gets the keys when `focus`. */
export function showView(view: View, focus = true): void {
  dock.view = view;
  try {
    localStorage.setItem(VIEW_KEY, view);
  } catch {
    /* storage unavailable: the panel forgets on reload */
  }
  const env = app.env;
  const shown = env ? dock.active[env] : undefined;
  if (view === "terminal" && shown && focus) select(shown);
}

/** The panel open on the output of the env shown. */
export function showOutput(): void {
  app.view = "env";
  showView("output");
  setOpen(true);
}

/** The panel open on the terminal, or closed when it shows it already: the status bar's button. */
export function toggleTerminal(): void {
  if (dock.open && app.view === "env" && dock.view === "terminal") return closeDock();
  showView("terminal");
  openDock();
}

const nextN = (env: string): number =>
  Math.max(0, ...dock.sessions.filter((s) => s.env === env).map((s) => s.n)) + 1;

/** Open a shell in `env`, shown in the panel's terminal. */
export function newShell(env: string): void {
  showView("terminal", false);
  const key = crypto.randomUUID();
  dock.sessions.push({
    key,
    env,
    id: null,
    n: nextN(env),
    group: key,
    state: "opening",
    end: null,
  });
  dock.active = { ...dock.active, [env]: key };
  setOpen(true);
}

/** A new shell beside session `key`, in its group. */
export function split(key: string): void {
  const s = find(key);
  if (!s) return;
  showView("terminal", false);
  let last = dock.sessions.findIndex((x) => x.key === key);
  while (dock.sessions[last + 1]?.group === s.group) last++;
  const added = crypto.randomUUID();
  const shell: Session = {
    key: added,
    env: s.env,
    id: null,
    n: nextN(s.env),
    group: s.group,
    state: "opening",
    end: null,
  };
  dock.sessions.splice(last + 1, 0, shell);
  dock.active = { ...dock.active, [s.env]: added };
  setOpen(true);
}

/** The shells shown with session `key`: its group's, in order. */
export const groupOf = (key: string | undefined): Session[] => {
  const s = key ? find(key) : undefined;
  return s ? dock.sessions.filter((x) => x.group === s.group) : [];
};

/** Make session `key` the one with the keys, as a click into its pane does. */
export function activate(key: string): void {
  const s = find(key);
  if (s && dock.active[s.env] !== key) dock.active = { ...dock.active, [s.env]: key };
}

/** Give the shells of session `key`'s group the widths of `weights`, in its order. */
export function setWidths(key: string, weights: number[]): void {
  groupOf(key).forEach((s, i) => (dock.widths[s.key] = weights[i] ?? 1));
}

/** The shells of session `key`'s group as wide as each other. */
export function evenWidths(key: string): void {
  for (const s of groupOf(key)) delete dock.widths[s.key];
  saveGroups();
}

/**
 * Which shells this browser tab showed side by side, by id, with their widths, kept for its
 * next load so a reload keeps the splits.
 */
const GROUPS_KEY = storageKey("terminal-groups");

type Kept = { id: string; w: number }[];

const savedGroups = (): Kept[] => {
  try {
    const got: unknown = JSON.parse(sessionStorage.getItem(GROUPS_KEY) ?? "[]");
    const kept = (g: unknown): g is Kept =>
      Array.isArray(g) &&
      g.every(
        (x: { id?: unknown; w?: unknown } | null) =>
          typeof x?.id === "string" && typeof x.w === "number" && x.w > 0,
      );
    return Array.isArray(got) ? got.filter(kept) : [];
  } catch {
    return [];
  }
};

/** Splits the last load kept, until their env's shells are back: saving carries them over. */
let unclaimed: Kept[] = savedGroups();

/** Keep the splits (and their widths) for this tab's next load. */
export function saveGroups(): void {
  const groups: Record<string, Kept> = {};
  for (const s of dock.sessions) {
    if (s.id) (groups[s.group] ??= []).push({ id: s.id, w: dock.widths[s.key] ?? 1 });
  }
  try {
    const split = Object.values(groups).filter((g) => g.length > 1);
    sessionStorage.setItem(GROUPS_KEY, JSON.stringify([...split, ...unclaimed]));
  } catch {
    /* storage unavailable: a reload shows them one by one */
  }
}

/**
 * The shells `env` holds that this page doesn't show, as tabs: after a reload, or a restart of
 * `umpio ui`. Asked once per env while it runs.
 */
export function restore(env: string): Promise<void> {
  if (restored.has(env)) return listing.get(env) ?? Promise.resolve();
  restored.add(env);
  const listed = listShells(env).finally(() => listing.delete(env));
  listing.set(env, listed);
  return listed;
}

async function listShells(env: string): Promise<void> {
  let found;
  try {
    found = await api.terminals(env);
  } catch {
    restored.delete(env);
    return;
  }
  const mine = shownHere();
  const kept = unclaimed;
  /** Where a shell was in its split, to show it there again. */
  const place = (id: string | null): number =>
    kept.flatMap((g) => g.map((x, i) => (x.id === id ? i : -1))).find((i) => i >= 0) ?? 0;
  for (const t of found) {
    if (dock.sessions.some((s) => s.id === t.id)) continue;
    // One another tab shows stays there until taken back here: a page loading takes nothing
    // but what this browser tab showed before.
    const state = t.viewed && !mine.has(t.id) ? "elsewhere" : "opening";
    // With the shells it was shown beside, when they are back too.
    const together = kept.find((g) => g.some((x) => x.id === t.id)) ?? [];
    const beside = dock.sessions.find((s) => together.some((x) => x.id === s.id));
    const w = together.find((x) => x.id === t.id)?.w;
    if (w && w !== 1) dock.widths[t.id] = w;
    const group = beside?.group ?? t.id;
    dock.sessions.push({ key: t.id, env, id: t.id, n: t.n, group, state, end: null });
  }
  // This env's splits are claimed: saving writes them from its shells now.
  unclaimed = kept.filter((g) => !g.some((x) => found.some((t) => t.id === x.id)));
  // A split's shells next to each other, in their order.
  const groups = dock.sessions.map((s) => s.group).filter((g, i, all) => all.indexOf(g) === i);
  dock.sessions = groups.flatMap((g) =>
    dock.sessions.filter((x) => x.group === g).sort((a, b) => place(a.id) - place(b.id)),
  );
  const first = dock.sessions.find((s) => s.env === env);
  if (first && !dock.active[env]) dock.active = { ...dock.active, [env]: first.key };
}

/** Show session `key` and put the cursor in it. */
export function select(key: string): void {
  const s = find(key);
  if (!s) return;
  dock.active = { ...dock.active, [s.env]: key };
  requestAnimationFrame(() => {
    for (const x of groupOf(key)) refit(x.key);
    wires.get(key)?.term.focus();
  });
}

/**
 * Close session `key`, after a yes when something runs in its shell (an agent, a build): its
 * end ends that too.
 */
export async function requestClose(key: string): Promise<void> {
  const s = find(key);
  if (!s?.id || s.state === "ended") return closeSession(key);
  try {
    const busy = (await api.terminals(s.env)).find((t) => t.id === s.id)?.busy ?? false;
    if (busy) {
      dock.confirmClose = key;
      return;
    }
  } catch {
    /* no word from the backend: close as asked */
  }
  closeSession(key);
}

/** End session `key`, its shell in the env included, and drop its tab. */
export function closeSession(key: string): void {
  const s = find(key);
  const wire = wires.get(key);
  wires.delete(key);
  if (wire) {
    clearTimeout(wire.retry);
    if (wire.socket && wire.socket.readyState <= WebSocket.OPEN) wire.socket.close();
    wire.observer.disconnect();
    clearTimeout(wire.resizing);
    wire.term.dispose();
  }
  if (s?.id) {
    markShown(s.id, false);
    void api.endTerminal(s.env, s.id).catch(() => {});
  }
  dock.sessions = dock.sessions.filter((x) => x.key !== key);
  delete dock.widths[key];
  saveGroups();
  if (s && dock.active[s.env] === key) {
    const rest = dock.sessions.filter((x) => x.env === s.env);
    // A shell it was beside, else the env's last.
    const next = (rest.find((x) => x.group === s.group) ?? rest.at(-1))?.key;
    const active = { ...dock.active };
    if (next) active[s.env] = next;
    else delete active[s.env];
    dock.active = active;
    if (next) select(next);
  }
}

/** Show session `key` here again, when another tab took it. */
export function takeBack(key: string): void {
  const wire = wires.get(key);
  const s = find(key);
  if (!wire || !s?.id) return;
  connect(key);
}

let returnFocus: HTMLElement | null = null;

/** Open the dock on the env shown; on its terminal, with a shell when it has none and runs. */
export function openDock(): void {
  const at = document.activeElement;
  returnFocus = at instanceof HTMLElement && !at.closest(".xterm") ? at : null;
  app.view = "env";
  setOpen(true);
  const env = app.env;
  if (!env || dock.view !== "terminal") return;
  // A page just loaded shows one of the shells the env holds, once they are listed.
  const listed = listing.get(env);
  if (!listed) showShell(env);
  else
    void listed.then(() => {
      if (dock.open && app.env === env && dock.view === "terminal") showShell(env);
    });
}

/** Show `env`'s shell, starting one when it has none and runs. */
function showShell(env: string): void {
  const shown = dock.active[env];
  if (shown) select(shown);
  else if (running(env)) newShell(env);
}

/** Close the dock (its sessions keep running) and give focus back to where it was. */
export function closeDock(): void {
  setOpen(false);
  dock.maximised = false;
  returnFocus?.focus();
  returnFocus = null;
}

export function toggleDock(): void {
  if (dock.open && app.view === "env") closeDock();
  else openDock();
}

export const hasSelection = (key: string): boolean => wires.get(key)?.term.hasSelection() ?? false;

/** Copy what is selected in session `key`; the text is the sandbox's, so it is never shown. */
export function copySelection(key: string): void {
  const text = wires.get(key)?.term.getSelection() ?? "";
  if (!text) return;
  void Promise.resolve()
    .then(() => navigator.clipboard.writeText(text))
    .then(
      () => say("copied the selection"),
      () => say("the browser denied the clipboard", true),
    );
}

export const clearSession = (key: string): void => wires.get(key)?.term.clear();

export const focusSession = (key: string): void => wires.get(key)?.term.focus();

/**
 * Fit session `key` to its pane, only while it shows: a hidden terminal measures nothing, and
 * a size of nothing would reach the shell.
 */
function refit(key: string): void {
  const wire = wires.get(key);
  if (!wire || wire.node.clientWidth === 0 || wire.node.clientHeight === 0) return;
  wire.fit.fit();
}

const send = (socket: WebSocket | null, data: string | Uint8Array<ArrayBuffer>): void => {
  if (socket?.readyState === WebSocket.OPEN) socket.send(data);
};

/** The largest input message: the backend ends a socket that sends more than 1 MiB at once. */
const INPUT_CHUNK = 64 * 1024;

/** Input as messages of at most [`INPUT_CHUNK`] each (a paste can be any size). */
const sendInput = (socket: WebSocket | null, bytes: Uint8Array<ArrayBuffer>): void => {
  for (let at = 0; at < bytes.length; at += INPUT_CHUNK) {
    send(socket, bytes.slice(at, at + INPUT_CHUNK));
  }
};

/** What the dock's colours are now, from the page's tokens. */
function theme(): Record<string, string> {
  const css = getComputedStyle(document.documentElement);
  const v = (name: string) => css.getPropertyValue(name).trim();
  return {
    background: v("--halo-bg-light"),
    foreground: v("--halo-text-main"),
    cursor: v("--halo-accent"),
    selectionBackground: v("--halo-accent-soft"),
  };
}

onTheme(() => {
  for (const wire of wires.values()) wire.term.options.theme = theme();
});

/**
 * The terminal's own keys, but the panel's, the regions' and the palette's, and copy where
 * Ctrl+Shift+C would open DevTools.
 */
const keys =
  (key: string) =>
  (e: KeyboardEvent): boolean => {
    if (isDockKey(e) || isPaletteKey(e) || regionKey(e)) return false;
    if (isSplitKey(e)) {
      e.preventDefault();
      if (running(find(key)?.env ?? "")) split(key);
      return false;
    }
    if (!MAC && e.type === "keydown" && e.ctrlKey && e.shiftKey && e.code === "KeyC") {
      e.preventDefault();
      copySelection(key);
      return false;
    }
    return true;
  };

/** Session `key` in state `state`; it takes keys only while open. */
function setState(key: string, state: Session["state"], end: string | null = null): void {
  const s = find(key);
  const wire = wires.get(key);
  if (!s || s.state === "ended") return;
  s.state = state;
  if (end !== null) s.end = end;
  if (wire) wire.term.options.disableStdin = state !== "open";
}

/** Attach session `key`'s terminal to its shell in the env: it starts it the first time. */
function connect(key: string): void {
  const s = find(key);
  const wire = wires.get(key);
  if (!s?.id || !wire) return;
  clearTimeout(wire.retry);
  const old = wire.socket;
  if (old) {
    old.onclose = null;
    old.onmessage = null;
    if (old.readyState <= WebSocket.OPEN) old.close();
  }
  const { term } = wire;
  const socket = terminalSocket(s.env, s.id, term.cols, term.rows);
  wire.socket = socket;
  // The env said how the attach ended: nothing comes back on its own.
  let told = false;

  socket.onopen = () => {
    wire.backoff = FIRST_RETRY;
    wire.failures = 0;
    if (s.id) markShown(s.id, true);
    saveGroups();
    setState(key, "open");
    if (dock.active[s.env] === key) term.focus();
  };
  socket.onmessage = (m: MessageEvent<ArrayBuffer | string>) => {
    if (typeof m.data !== "string") {
      const bytes = new Uint8Array(m.data);
      // Acknowledged once drawn: the env lets out more only as the terminal takes it.
      term.write(bytes, () => send(socket, JSON.stringify({ ack: bytes.length })));
      return;
    }
    let msg: {
      reset?: boolean;
      exit?: number;
      error?: string;
      detached?: string;
      lost?: boolean;
      gone?: boolean;
    };
    try {
      msg = JSON.parse(m.data);
    } catch {
      return; // the backend sends JSON; anything else is ignored
    }
    // The screen as the env holds it follows, drawn after what this socket brought before.
    if (msg.reset) term.write("", () => term.reset());
    else if (msg.exit !== undefined) {
      told = true;
      setState(key, "ended", `exited ${msg.exit}`);
    } else if (msg.error !== undefined) {
      told = true;
      setState(key, "ended", msg.error);
    } else if (msg.detached === "elsewhere") {
      told = true;
      setState(key, "elsewhere");
    } else if (msg.gone) {
      told = true;
      setState(key, "ended", "the shell is gone");
    }
  };
  // Lost on the way (a dropped connection, the backend restarted): the shell runs on in the env.
  // Attempts that never open (the shell gone, the backend gone) ask after a few whether to go on.
  let opened = false;
  socket.addEventListener("open", () => (opened = true));
  socket.onclose = () => {
    if (told || !wires.has(key)) return;
    setState(key, "reconnecting");
    if (!opened) wire.failures += 1;
    const again = () => {
      wire.retry = setTimeout(() => connect(key), wire.backoff);
      wire.backoff = Math.min(wire.backoff * 2, LAST_RETRY);
    };
    if (wire.failures < FAILURES) return again();
    wire.failures = 0;
    api.terminals(s.env).then(
      (held) => {
        if (held.some((t) => t.id === s.id)) again();
        else {
          if (s.id) markShown(s.id, false);
          setState(key, "ended", "the shell is gone");
        }
      },
      () => setState(key, "ended", "umpio ui stopped: open the link it prints"),
    );
  };
}

/** Session `key`'s terminal in `node`, then its shell in the env. */
async function start(key: string, node: HTMLElement): Promise<void> {
  const [{ Terminal }, { FitAddon }, { Unicode11Addon }] = await Promise.all([
    import("@xterm/xterm"),
    import("@xterm/addon-fit"),
    import("@xterm/addon-unicode11"),
    import("@xterm/xterm/css/xterm.css"),
  ]);
  const s = find(key);
  if (!s) return;
  const term = new Terminal({
    fontFamily: 'ui-monospace, "SF Mono", Menlo, Consolas, monospace',
    fontSize: 13,
    cursorBlink: !window.matchMedia("(prefers-reduced-motion: reduce)").matches,
    scrollback: 5000,
    theme: theme(),
    disableStdin: true,
    // Unicode's widths, as the env's screen counts them (an emoji takes two columns).
    allowProposedApi: true,
  });
  term.loadAddon(new Unicode11Addon());
  term.unicode.activeVersion = "11";
  // A link the sandbox printed opens nothing: xterm's own OSC 8 handling asks with confirm()
  // and opens the URL, so the sequence never reaches it.
  term.parser.registerOscHandler(8, () => true);
  const fit = new FitAddon();
  term.loadAddon(fit);
  term.open(node);
  term.attachCustomKeyEventHandler(keys(key));
  const wire: Wire = {
    term,
    fit,
    node,
    socket: null,
    observer: new ResizeObserver(() => refit(key)),
    backoff: FIRST_RETRY,
    failures: 0,
  };
  wires.set(key, wire);
  wire.observer.observe(node);
  refit(key);

  term.onData((d) => sendInput(wire.socket, encoder.encode(d)));
  term.onBinary((d) =>
    sendInput(
      wire.socket,
      Uint8Array.from(d, (c) => c.charCodeAt(0) & 0xff),
    ),
  );
  term.onResize(({ cols, rows }) => {
    clearTimeout(wire.resizing);
    wire.resizing = setTimeout(
      () => send(wire.socket, JSON.stringify({ resize: [cols, rows] })),
      100,
    );
  });

  if (!s.id) {
    try {
      const made = await api.openTerminal(s.env, { cols: term.cols, rows: term.rows });
      if (!wires.has(key)) {
        void api.endTerminal(s.env, made.id).catch(() => {});
        return;
      }
      s.id = made.id;
    } catch (e) {
      say(errorText(e), true);
      closeSession(key);
      return;
    }
  }
  if (s.state !== "elsewhere") connect(key);
}

/** An attachment that starts session `key`'s terminal in its pane, once. */
export const mountTerminal =
  (key: string) =>
  (node: HTMLElement): void => {
    untrack(() => void start(key, node));
  };
