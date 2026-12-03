// The terminal dock: a login shell in an env per session, over a WebSocket to `luoto ui`. A
// session lives as long as its socket, so as long as this page. Tabs and their states are
// reactive; each session's xterm.js and socket are held here, outside reactive state.

import type { FitAddon } from "@xterm/addon-fit";
import type { Terminal } from "@xterm/xterm";
import { untrack } from "svelte";

import { api, terminalSocket } from "$lib/api";
import { app, errorText, say } from "$lib/stores/app.svelte";

export type Session = {
  key: string;
  env: string;
  /** Its number among the env's shells, for its tab: `shell`, `shell 2`. */
  n: number;
  state: "opening" | "open" | "ended";
  /** How it ended: `exited 0`, or luoto's reason. */
  end: string | null;
  /** The first line its `exec` wrote to stderr as it ended: the runtime's or the env's words. */
  said: string | null;
};

export const MAC = typeof navigator !== "undefined" && /Mac|iPhone|iPad/.test(navigator.platform);

/** The dock's key: ⌘J as in VS Code; elsewhere Ctrl+`, since Ctrl+J is a terminal's newline. */
export const DOCK_KEY = MAC ? "⌘J" : "Ctrl+`";

export const isDockKey = (e: KeyboardEvent): boolean =>
  MAC
    ? e.metaKey && !e.ctrlKey && !e.altKey && e.key.toLowerCase() === "j"
    : e.ctrlKey && !e.metaKey && !e.altKey && e.code === "Backquote";

const OPEN_KEY = "luoto:dock-open";

const readOpen = (): boolean => {
  try {
    return localStorage.getItem(OPEN_KEY) === "1";
  } catch {
    return false;
  }
};

class DockState {
  open = $state(readOpen());
  maximised = $state(false);
  sessions = $state<Session[]>([]);
  /** The tab shown for each env. */
  active = $state<Record<string, string>>({});
  live = $derived(this.sessions.some((s) => s.state !== "ended"));
}

export const dock = new DockState();

type Wire = {
  term: Terminal;
  fit: FitAddon;
  node: HTMLElement;
  socket: WebSocket | null;
  id: string | null;
  observer: ResizeObserver;
  resizing?: ReturnType<typeof setTimeout>;
};

// eslint-disable-next-line svelte/prefer-svelte-reactivity -- imperative handles, never rendered
const wires = new Map<string, Wire>();
const encoder = new TextEncoder();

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

/** Open a shell in `env`, shown in the dock. */
export function newShell(env: string): void {
  const n = Math.max(0, ...dock.sessions.filter((s) => s.env === env).map((s) => s.n)) + 1;
  const key = crypto.randomUUID();
  dock.sessions.push({ key, env, n, state: "opening", end: null, said: null });
  dock.active = { ...dock.active, [env]: key };
  setOpen(true);
}

/** Show session `key` and put the cursor in it. */
export function select(key: string): void {
  const s = find(key);
  if (!s) return;
  dock.active = { ...dock.active, [s.env]: key };
  requestAnimationFrame(() => {
    refit(key);
    wires.get(key)?.term.focus();
  });
}

/** End session `key` and drop its tab. */
export function closeSession(key: string): void {
  const s = find(key);
  const wire = wires.get(key);
  wires.delete(key);
  if (wire) {
    if (wire.socket && wire.socket.readyState <= WebSocket.OPEN) wire.socket.close();
    else if (s && wire.id) void api.endTerminal(s.env, wire.id).catch(() => {});
    wire.observer.disconnect();
    clearTimeout(wire.resizing);
    wire.term.dispose();
  }
  dock.sessions = dock.sessions.filter((x) => x.key !== key);
  if (s && dock.active[s.env] === key) {
    const rest = dock.sessions.filter((x) => x.env === s.env);
    const next = rest.at(-1)?.key;
    const active = { ...dock.active };
    if (next) active[s.env] = next;
    else delete active[s.env];
    dock.active = active;
    if (next) select(next);
  }
}

let returnFocus: HTMLElement | null = null;

/** Open the dock on the env shown, with a shell when it has none and runs. */
export function openDock(): void {
  const at = document.activeElement;
  returnFocus = at instanceof HTMLElement && !at.closest(".xterm") ? at : null;
  app.view = "env";
  setOpen(true);
  const env = app.env;
  if (!env) return;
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

/** The largest input message: luoto ends a socket that sends more than 1 MiB at once. */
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

const dark =
  typeof window !== "undefined" ? window.matchMedia("(prefers-color-scheme: dark)") : null;
dark?.addEventListener("change", () => {
  for (const wire of wires.values()) wire.term.options.theme = theme();
});

/** The terminal's own keys, but the dock's, and copy where Ctrl+Shift+C would open DevTools. */
const keys =
  (key: string) =>
  (e: KeyboardEvent): boolean => {
    if (isDockKey(e)) return false;
    if (!MAC && e.type === "keydown" && e.ctrlKey && e.shiftKey && e.code === "KeyC") {
      e.preventDefault();
      copySelection(key);
      return false;
    }
    return true;
  };

/** Session `key`'s terminal in `node`, then its terminal in the env. */
async function start(key: string, node: HTMLElement): Promise<void> {
  const [{ Terminal }, { FitAddon }] = await Promise.all([
    import("@xterm/xterm"),
    import("@xterm/addon-fit"),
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
  });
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
    id: null,
    observer: new ResizeObserver(() => refit(key)),
  };
  wires.set(key, wire);
  wire.observer.observe(node);
  refit(key);

  let created: string;
  try {
    created = (await api.openTerminal(s.env, { cols: term.cols, rows: term.rows })).id;
  } catch (e) {
    say(errorText(e), true);
    closeSession(key);
    return;
  }
  if (!wires.has(key)) {
    void api.endTerminal(s.env, created).catch(() => {});
    return;
  }
  wire.id = created;
  const socket = terminalSocket(s.env, created);
  wire.socket = socket;

  const ended = (why: string, said: string | null = null) => {
    const now = find(key);
    if (now && now.state !== "ended") {
      now.state = "ended";
      now.end = why;
      now.said = said;
    }
  };
  socket.onopen = () => {
    const now = find(key);
    if (now) now.state = "open";
    // The pane may have changed size since the terminal was opened at its first size.
    send(socket, JSON.stringify({ resize: [term.cols, term.rows] }));
    if (dock.active[s.env] === key) term.focus();
  };
  socket.onmessage = (m: MessageEvent<ArrayBuffer | string>) => {
    if (typeof m.data !== "string") {
      const bytes = new Uint8Array(m.data);
      // Acknowledged once drawn: the env lets out more only as the terminal takes it.
      term.write(bytes, () => send(socket, JSON.stringify({ ack: bytes.length })));
      return;
    }
    try {
      const msg = JSON.parse(m.data) as { exit?: number | null; error?: string; said?: string };
      if (msg.error !== undefined) ended(msg.error);
      else if ("exit" in msg) {
        ended(msg.exit === null ? "ended" : `exited ${msg.exit}`, msg.said ?? null);
      }
    } catch {
      /* luoto sends JSON; anything else is ignored */
    }
  };
  // Ended without a word: closed from this side, or `luoto ui` stopping.
  socket.onclose = () => ended("ended");
  term.onData((d) => sendInput(socket, encoder.encode(d)));
  term.onBinary((d) =>
    sendInput(
      socket,
      Uint8Array.from(d, (c) => c.charCodeAt(0) & 0xff),
    ),
  );
  term.onResize(({ cols, rows }) => {
    clearTimeout(wire.resizing);
    wire.resizing = setTimeout(() => send(socket, JSON.stringify({ resize: [cols, rows] })), 100);
  });
}

/** An attachment that starts session `key`'s terminal in its pane, once. */
export const mountTerminal =
  (key: string) =>
  (node: HTMLElement): void => {
    untrack(() => void start(key, node));
  };
