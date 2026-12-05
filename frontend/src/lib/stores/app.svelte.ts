// App-wide state shared by the panels: what exists (overview), what the surface shows (an
// env's egress or the vault), which env and subject are selected, the selected env's egress,
// requests and project status, the vault's credentials, disk use, and the status line.

import { api, ApiError, followEvents, risksOf } from "$lib/api";
import type {
  AccessRequest,
  Approved,
  EnvDetail,
  EnvDisk,
  EventKind,
  HostSummary,
  Install,
  LuotoEvent,
  Meta,
  OpenEgress,
  Overview,
  ProjectStatus,
  Rule,
  VaultView,
  VmDisk,
} from "$lib/types";

export type Subject =
  | { kind: "env" }
  /** `back`: the rule it was opened from, which the panel and Escape return to. */
  | { kind: "host"; host: string; back?: { kind: "rule"; id: string } }
  | { kind: "request"; id: number }
  /** A rule (a new one: `id` null); `back`, the host it was opened from, which saving,
   * Cancel and Escape return to. */
  | { kind: "rule"; id: string | null; back?: { kind: "host"; host: string } }
  /** The vault as a whole, or one of its credentials: the surface shows the vault. */
  | { kind: "vault" }
  | { kind: "credential"; env: string; binding: string };

export const WINDOWS = [
  { minutes: 15, label: "15 min" },
  { minutes: 60, label: "1 h" },
  { minutes: 1440, label: "24 h" },
  { minutes: 10080, label: "7 d" },
] as const;

/** Access durations: `minutes` 0 means until revoked. */
export const TTLS = [
  { minutes: 15, label: "15 min" },
  { minutes: 60, label: "1 hour" },
  { minutes: 1440, label: "1 day" },
  { minutes: 0, label: "until revoked" },
] as const;

/** The expiry timestamp for a rule that lasts `minutes`, or undefined for no expiry. */
export const expiresIn = (minutes: number): string | undefined =>
  // eslint-disable-next-line svelte/prefer-svelte-reactivity -- a timestamp, not reactive state
  minutes ? new Date(Date.now() + minutes * 60_000).toISOString() : undefined;

class AppState {
  overview = $state<Overview | null>(null);
  meta = $state<Meta | null>(null);
  env = $state<string | null>(null);
  detail = $state<EnvDetail | null>(null);
  project = $state<ProjectStatus | null>(null);
  egress = $state<HostSummary[]>([]);
  requests = $state<AccessRequest[]>([]);
  subject = $state<Subject>({ kind: "env" });
  /** What the surface shows: the selected env's egress, or the vault across envs. */
  view = $state<"env" | "vault">("env");
  /** What the surface shows of the selected env: what it reached, or its rules. */
  surface = $state<"egress" | "rules">("egress");
  vault = $state<VaultView | null>(null);
  minutes = $state(60);
  deniedOnly = $state(false);
  search = $state("");
  status = $state<{ text: string; error: boolean } | null>(null);
  busy = $state<string | null>(null);
  unauthorized = $state(false);
  live = $state(false);
  vmDisk = $state<VmDisk | null>(null);
  /** Every env's disk use, read in one walk of the runtime's storage. */
  envDisk = $state<Record<string, EnvDisk> | null>(null);
  envDiskBusy = $state(false);
  envDiskError = $state<string | null>(null);
  /** Install requests the gate denied hosts in, by id: pending, for the user to answer. */
  installDenied = $state<Record<number, InstallDenied>>({});

  pending = $derived(this.requests.filter((r) => r.status === "pending"));
  visibleEgress = $derived(
    this.egress.filter(
      (h) =>
        (!this.deniedOnly || h.denied > 0 || h.dns_only) &&
        (!this.search || h.host.includes(this.search.trim().toLowerCase())),
    ),
  );
}

export const app = new AppState();

/** An install the gate denied `hosts`: `created` names the request, as ids start over. */
export type InstallDenied = { created: string; hosts: string[]; failed: string };

/** The denial waiting on request `r` for an answer, if any. */
export const deniedOf = (r: AccessRequest): InstallDenied | null => {
  const d = app.installDenied[r.id];
  return d?.created === r.created ? d : null;
};

/**
 * Keep what approving install request `r` came to: a denial waits for the user's answer,
 * anything else ends it. Whether the gate denied it hosts.
 */
export function installOutcome(r: AccessRequest, done: Approved): boolean {
  const rest = { ...app.installDenied };
  delete rest[r.id];
  if ("install_denied" in done) {
    rest[r.id] = { created: r.created, hosts: done.install_denied, failed: done.failed };
  }
  app.installDenied = rest;
  return "install_denied" in done;
}

export function say(text: string, error = false): void {
  app.status = { text, error };
}

export const errorText = (e: unknown): string => (e instanceof Error ? e.message : String(e));

export const copyText = (text: string): void => {
  // The clipboard API is missing outside a secure context, and a browser can deny the write.
  void Promise.resolve()
    .then(() => navigator.clipboard.writeText(text))
    .then(
      () => say(`copied: ${text}`),
      () => say(`the browser denied the clipboard: select and copy ${text}`, true),
    );
};

/** A count and its noun: `1 file`, `3 files`. */
export const plural = (n: number, word: string): string => `${n} ${n === 1 ? word : `${word}s`}`;

function failed(e: unknown): void {
  if (e instanceof ApiError && e.status === 401) {
    app.unauthorized = true;
    return;
  }
  say(errorText(e), true);
}

export async function refreshOverview(): Promise<void> {
  try {
    app.overview = await api.overview();
    app.unauthorized = false;
    if (!app.env && app.overview.envs.length > 0) {
      await selectEnv(app.overview.envs[0].name);
    }
    if (app.env && !app.overview.envs.some((e) => e.name === app.env)) {
      app.env = null;
      app.detail = null;
      app.project = null;
    }
  } catch (e) {
    failed(e);
  }
}

/** What the UI reads of the selected env, each on its own route. */
const ENV_PARTS = ["detail", "egress", "requests", "project"] as const;
type EnvPart = (typeof ENV_PARTS)[number];

// The newest read of each part; an older one's answer, coming later, is dropped.
const newest: Record<EnvPart, number> = { detail: 0, egress: 0, requests: 0, project: 0 };
let reads = 0;

const read = async <T>(
  part: EnvPart,
  name: string,
  get: () => Promise<T>,
  put: (value: T) => void,
): Promise<void> => {
  const n = (newest[part] = ++reads);
  const value = await get();
  if (app.env === name && newest[part] === n) put(value);
};

const readPart = (name: string, part: EnvPart): Promise<void> => {
  switch (part) {
    case "detail":
      return read(
        part,
        name,
        () => api.env(name),
        (v) => (app.detail = v),
      );
    case "egress":
      return read(
        part,
        name,
        () => api.egress(name, app.minutes),
        (v) => (app.egress = v),
      );
    case "requests":
      return read(
        part,
        name,
        () => api.requests(name),
        (v) => (app.requests = v),
      );
    case "project":
      return read(
        part,
        name,
        () => api.projectStatus(name).catch(() => null),
        (v) => (app.project = v),
      );
  }
};

/** Read `parts` of the selected env now: all of them unless given. */
export async function refreshEnv(parts: readonly EnvPart[] = ENV_PARTS): Promise<void> {
  const name = app.env;
  if (!name) return;
  try {
    await Promise.all(parts.map((p) => readPart(name, p)));
  } catch (e) {
    failed(e);
  }
}

/** Every env's credentials and what the vault holds: a compile per env, so only while shown. */
export async function refreshVault(): Promise<void> {
  try {
    app.vault = await api.vaultView();
  } catch (e) {
    failed(e);
  }
}

/** Show the vault on the surface, with one of its credentials as the subject if given. */
export function openVault(credential?: { env: string; binding: string }): void {
  app.view = "vault";
  app.subject = credential ? { kind: "credential", ...credential } : { kind: "vault" };
  void refreshVault();
}

export async function selectEnv(name: string): Promise<void> {
  if (app.env !== name) {
    app.env = name;
    app.detail = null;
    app.project = null;
    app.egress = [];
    app.requests = [];
  }
  // Picking the env shown already brings its egress and panel back (from the vault, a host).
  app.view = "env";
  app.subject = { kind: "env" };
  await refreshEnv();
}

const refreshAll = (): Promise<unknown> => Promise.all([refreshOverview(), refreshEnv()]);

/** The disk holding envs: several runtime calls, so read on start and every few minutes. */
export const refreshVmDisk = async (): Promise<void> => {
  try {
    app.vmDisk = await api.disk();
  } catch (e) {
    failed(e);
  }
};

/** Every env's disk use. The runtime walks every volume for it: read on demand, never polled. */
export const loadEnvDisk = async (): Promise<void> => {
  if (app.envDiskBusy) return;
  app.envDiskBusy = true;
  app.envDiskError = null;
  try {
    app.envDisk = await api.envsDisk();
  } catch (e) {
    if (e instanceof ApiError && e.status === 401) failed(e);
    else app.envDiskError = errorText(e);
  } finally {
    app.envDiskBusy = false;
  }
};

/**
 * Run `fn` under a busy label and report a failure. Returns its value, or null when it failed.
 * A 409 carrying risks goes to `onRisks` for the user to confirm instead of being reported.
 */
export async function busyWhile<T>(
  label: string,
  fn: () => Promise<T>,
  onRisks?: (risks: string[]) => void,
): Promise<T | null> {
  app.busy = label;
  // The outcome of an earlier action no longer describes what is on screen.
  app.status = null;
  try {
    return await fn();
  } catch (e) {
    const risks = onRisks && risksOf(e);
    if (risks) onRisks(risks);
    else failed(e);
    return null;
  } finally {
    app.busy = null;
  }
}

/** `busyWhile`, then report `done` and refresh what the action may have changed. */
export const act = <T>(
  label: string,
  fn: () => Promise<T>,
  done?: string,
  onRisks?: (risks: string[]) => void,
): Promise<T | null> =>
  busyWhile(
    label,
    async () => {
      const result = await fn();
      if (done) say(done);
      await refreshAll();
      return result;
    },
    onRisks,
  );

/**
 * Stop an env and say what came of it: for one that pulls when it stops, what its pull did,
 * flagged when something was left to review.
 */
export const stopEnv = (name: string): Promise<unknown> =>
  act("stopping…", async () => {
    const { pull } = await api.down(name);
    say(pull ? pull.line : `${name} stopped`, pull?.incomplete ?? false);
  });

export type VaultAction = "unlock" | "lock" | "reload";

/** Unlock, lock or reload the vault, report what came of it, and refresh the vault view. */
export const vaultAction = async (action: VaultAction): Promise<void> => {
  if (action === "reload") {
    const r = await act("reading secrets again… (your secret store may ask)", api.reloadVault);
    if (r) {
      const failed = r.failed.length ? `; not read: ${r.failed.join("; ")}` : "";
      say(`read ${r.read}: ${r.changed} changed${failed}`, r.failed.length > 0);
    }
  } else if (action === "unlock") {
    await act(
      "unlocking… (your secret store may ask to authorize)",
      () => api.vault("unlock"),
      "vault unlocked",
    );
  } else {
    await act("locking…", () => api.vault("lock"), "vault locked; credentialed hosts now get 403");
  }
  if (app.view === "vault") await refreshVault();
};

/** What a refresh reads: a part of the selected env, every env's row, or the vault view. */
type Part = EnvPart | "overview" | "vault";

/** Refreshes run one at a time, this far apart at least. */
const GAP = 2000;
/** Events come in bursts: a refresh waits this long for the rest of one. */
const SETTLE = 400;

/** What a gate's event of the selected env changes. */
const TOUCHES: Record<EventKind, Part[]> = {
  dns: ["egress"],
  http: ["egress"],
  tunnel: ["egress"],
  direct: ["egress"],
  tls_reject: ["egress"],
  request: ["requests"],
  resolve: ["requests"],
  creds: [],
  lifecycle: ["detail", "project"],
  agent: [],
};

/** Events of any env its row in the overview shows: requests, state, agents. */
const ROW_KINDS: EventKind[] = ["request", "resolve", "lifecycle", "agent"];

/** What an event changes; a kind this page doesn't know may change anything. */
const touched = (e: LuotoEvent): Part[] => {
  if (e.source === "vault") return e.kind === "creds" ? [] : ["detail", "overview", "vault"];
  const parts: Part[] = e.env !== app.env ? [] : e.kind ? [...TOUCHES[e.kind]] : [...ENV_PARTS];
  // The row counts recent denials too.
  if (!e.kind || ROW_KINDS.includes(e.kind) || e.verdict === "deny") parts.push("overview");
  return parts;
};

/** Whether the selected env's gate runs, as the overview last said: else nothing it shows
 * changes but by a lifecycle event or the state the overview reads. */
const selectedRuns = (): boolean =>
  app.overview?.envs.find((e) => e.name === app.env)?.gate === "running";

export type SyncOptions = {
  /** Read the overview while the tab is hidden too, as browser notifications need. */
  whileHidden?: () => boolean;
};

/**
 * Refresh on live events and poll as a fallback: what an event or poll touches is marked,
 * then read in one refresh at a time, `GAP` apart, and nothing while the tab is hidden but
 * the overview `whileHidden` asks for. Returns a stop function.
 */
export function startSync({ whileHidden = () => false }: SyncOptions = {}): () => void {
  const ctrl = new AbortController();
  // eslint-disable-next-line svelte/prefer-svelte-reactivity -- the scheduler's own, never shown
  const marked = new Set<Part>();
  let timer: ReturnType<typeof setTimeout> | null = null;
  let running = false;
  let ended = -GAP;
  // The selected env and its containers' states at the last overview read.
  let seen = "";

  const readable = (p: Part) => !document.hidden || (p === "overview" && whileHidden());
  const schedule = (delay: number) => {
    if (timer || running || ![...marked].some(readable)) return;
    timer = setTimeout(() => void flush(), Math.max(delay, ended + GAP - Date.now()));
  };
  const mark = (parts: Part[], delay = 0) => {
    for (const p of parts) marked.add(p);
    schedule(delay);
  };
  const flush = async () => {
    timer = null;
    const parts = [...marked].filter(readable);
    for (const p of parts) marked.delete(p);
    running = true;
    try {
      const env = ENV_PARTS.filter((p) => parts.includes(p));
      await Promise.all([
        parts.includes("overview") && refreshOverview(),
        env.length > 0 && refreshEnv(env),
        parts.includes("vault") && app.view === "vault" && refreshVault(),
      ]);
      const row = app.overview?.envs.find((e) => e.name === app.env);
      const now = row ? `${row.name} ${row.dev} ${row.gate}` : "";
      // Started or stopped elsewhere: everything the env shows may have changed.
      if (row && seen.startsWith(`${row.name} `) && seen !== now) {
        for (const p of ENV_PARTS) marked.add(p);
      }
      seen = now;
    } finally {
      running = false;
      ended = Date.now();
      schedule(0);
    }
  };

  const onEvent = (e: LuotoEvent) => mark(touched(e), SETTLE);
  const onVisible = () => schedule(0);
  const onFocus = () => mark(["project"]);
  document.addEventListener("visibilitychange", onVisible);
  window.addEventListener("focus", onFocus);

  const connect = async () => {
    while (!ctrl.signal.aborted) {
      try {
        app.live = true;
        await followEvents(onEvent, ctrl.signal);
      } catch {
        /* reconnect below */
      }
      app.live = false;
      await new Promise((r) => setTimeout(r, 3000));
    }
  };
  void connect();
  void refreshOverview();
  void api.meta().then((m) => (app.meta = m), failed);
  void refreshVmDisk();
  const timers = [
    setInterval(() => mark(["overview"]), 5000),
    setInterval(() => {
      if (selectedRuns()) mark(["detail", "egress", "requests"]);
      if (app.view === "vault") mark(["vault"]);
    }, 8000),
    setInterval(() => selectedRuns() && mark(["project"]), 60_000),
    setInterval(() => !document.hidden && void refreshVmDisk(), 300_000),
  ];
  return () => {
    ctrl.abort();
    if (timer) clearTimeout(timer);
    timers.forEach(clearInterval);
    document.removeEventListener("visibilitychange", onVisible);
    window.removeEventListener("focus", onFocus);
  };
}

/** What an install request asks for: `postgresql-client`, `node 24 (mise)`, `the npm preset`. */
export function installLabel(i: Install): string {
  if (i.kind === "package") return i.name;
  if (i.kind === "preset") return `the ${i.name} preset`;
  if (i.kind === "var") return `the variable ${i.name}`;
  if (i.kind === "push") return `push ${i.branch} at ${i.commit.slice(0, 12)} from this machine`;
  // Backends other than mise's registry and aqua's take anyone's code.
  const backend = i.name.split(":", 2);
  if (backend.length === 2 && backend[0] !== "aqua")
    return `${i.name} ${i.version} (mise, an unvetted ${backend[0]} source)`;
  return `${i.name} ${i.version} (mise)`;
}

/** Whether a request asks for an uninspected tunnel: as its mode says, else by its port. */
export function isTunnel(r: AccessRequest): boolean {
  return r.mode ? r.mode === "tunnel" : !!r.port;
}

/** Where an access request asks to go: its host, or `host:port` when it names a port. */
export function requestTarget(r: AccessRequest): string {
  if (!r.port) return r.host;
  return r.host.includes(":") ? `[${r.host}]:${r.port}` : `${r.host}:${r.port}`;
}

/** How long open egress has left: `52m`, `3h`, or empty when it has no end. */
export function openLeft(open: OpenEgress): string {
  if (!open.until) return "";
  const m = Math.max(0, Math.ceil((Date.parse(open.until) - Date.now()) / 60_000));
  return m < 60 ? `${m}m` : `${Math.floor(m / 60)}h`;
}

export function ago(ts?: string | null): string {
  if (!ts) return "";
  const s = Math.max(0, (Date.now() - Date.parse(ts)) / 1000);
  if (s < 60) return `${Math.round(s)}s ago`;
  if (s < 3600) return `${Math.round(s / 60)}m ago`;
  if (s < 86400) return `${Math.round(s / 3600)}h ago`;
  return `${Math.round(s / 86400)}d ago`;
}

export function bytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} kB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}

/** Disk sizes in the runtimes' decimal units, as the CLI prints them: `4.2 GB`. */
export const diskSize = (n: number): string => {
  if (n < 1000) return `${n} B`;
  const units = ["kB", "MB", "GB", "TB", "PB"];
  let v = n / 1000;
  let unit = 0;
  while (v >= 999.95 && unit < units.length - 1) {
    v /= 1000;
    unit += 1;
  }
  return `${v.toFixed(1)} ${units[unit]}`;
};

export function accessText(a: unknown): string {
  if (a === "write") return "any method";
  if (Array.isArray(a)) return a.join(", ");
  return "read-only";
}

/** How long until `expires`: `38 min left`, `5 h left`. */
export const leftText = (expires: string): string => {
  const mins = Math.round((Date.parse(expires) - Date.now()) / 60_000);
  return mins > 90 ? `${Math.round(mins / 60)} h left` : `${Math.max(mins, 0)} min left`;
};

/** What a rule allows, after its host: `read-only, /v1/**, private, tunnel`. */
export const ruleText = (r: Rule): string =>
  [
    accessText(r.access),
    ...(r.paths ?? []),
    r.allow_private && "private",
    r.mode === "tunnel" && "tunnel",
  ]
    .filter(Boolean)
    .join(", ");
