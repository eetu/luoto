import { expect, type Locator, type Page, test, type WebSocketRoute } from "@playwright/test";

import type { Pulled, PullPlans, PushReview, Reloaded, SelftestReport } from "../src/lib/types";
import { command, known } from "./commands";
import egressHosts from "./fixtures/egress";
import { binary, fixture, liveEvents, mockApi, PROMPT } from "./mock";

const open = (page: import("@playwright/test").Page) => page.goto(`/#token=${"ab".repeat(16)}`);

test("a host a rule allows since it was blocked reads as allowed", async ({ page }) => {
  await mockApi(page);
  const [blocked] = egressHosts;
  await page.route(
    (url) => url.pathname === "/api/envs/web/egress",
    (route) =>
      route.fulfill({
        json: [
          { ...blocked, allowed: 1, last_rule: "r1", fix: { kind: "allowed_now", rule: "r1" } },
        ],
      }),
  );
  await open(page);
  await page.getByRole("button", { name: /^web/ }).click();

  const row = page.getByRole("row", { name: /example\.com/ });
  await expect(row).toContainText("allowed");
  await expect(row).toContainText("blocked before rule r1");
  await expect(row).not.toContainText("no rule allows");
  await row.click();
  await expect(page.getByText("allowed now by rule r1, blocked once before it")).toBeVisible();
});

test("a blocked host is allowed from the egress view", async ({ page }) => {
  const writes = await mockApi(page);
  // A name the sandbox chose carries what it put in it: this machine never looks it up unasked.
  const looked: string[] = [];
  await page.route(
    (url) => url.pathname === "/api/resolve",
    (route, req) => {
      looked.push(req.url());
      return route.fulfill({ json: { private: [], never: false } });
    },
  );
  await open(page);
  await page.getByRole("button", { name: /^web/ }).click();

  const blocked = page.getByRole("row", { name: /example\.com/ });
  await expect(blocked).toContainText("blocked");
  await expect(page.getByRole("row", { name: /deb\.debian\.org/ })).toContainText("allowed");

  await blocked.click();
  await expect(page.getByRole("heading", { name: "example.com" })).toBeVisible();
  await page.waitForTimeout(600);
  expect(looked).toEqual([]);
  // Offered for any host, since a blocked name was never resolved; off unless picked.
  await expect(page.getByRole("switch", { name: "allow private address" })).toHaveAttribute(
    "aria-checked",
    "false",
  );
  await page.getByRole("button", { name: "Allow", exact: true }).click();

  await expect.poll(() => writes.length).toBe(1);
  expect(writes[0]).toMatchObject({
    method: "POST",
    path: "/api/envs/web/rules",
    body: { rule: { host: "example.com", access: "read" } },
  });
  expect(
    (writes[0].body as { rule: { allow_private?: boolean } }).rule.allow_private,
  ).toBeUndefined();
});

test("an env's agents show as one pill, the one waiting on you first", async ({ page }) => {
  await mockApi(page);
  const overview = fixture("overview");
  const at = new Date().toISOString();
  let agents = [
    { agent: "codex", state: "done", at },
    { agent: "claude-code", state: "blocked", at },
  ];
  await page.route(
    (url) => url.pathname === "/api/overview",
    (route) =>
      route.fulfill({ json: { ...overview, envs: overview.envs.map((e) => ({ ...e, agents })) } }),
  );
  await open(page);
  const pill = page.getByRole("button", { name: /^web/ }).locator(".pill.agents");
  await expect(pill).toHaveText("waiting");
  await expect(pill).toHaveClass(/accent/);
  await expect(pill).toHaveAttribute(
    "title",
    "codex: done with its turn\nclaude-code: waiting on you",
  );

  agents = [{ agent: "codex", state: "working", at }];
  await expect(pill).toHaveText("working", { timeout: 10_000 });
  await expect(pill).not.toHaveClass(/accent/);
});

test("open egress shows on the env and its hosts, kept until revoked", async ({ page }) => {
  const writes = await mockApi(page);
  const overview = fixture("overview");
  const until = new Date(Date.now() + 52 * 60_000 - 5_000).toISOString();
  await page.route(
    (url) => url.pathname === "/api/overview",
    (route) =>
      route.fulfill({
        json: { ...overview, envs: overview.envs.map((e) => ({ ...e, open: { until } })) },
      }),
  );
  const [reached, ...rest] = fixture("egress");
  const egress = [
    {
      ...reached,
      allowed: 2,
      opened: 2,
      denied: 0,
      methods: ["GET", "PUT"],
      last_reason: null,
      last_message: null,
      last_rule: "open",
      fix: { kind: "keep" as const },
    },
    ...rest,
  ];
  await page.route(
    (url) => url.pathname === "/api/envs/web/egress",
    (route) => route.fulfill({ json: egress }),
  );
  await open(page);
  const env = page.getByRole("button", { name: /^web/ });
  await expect(env).toContainText("open, 52m");
  await env.click();

  const row = page.getByRole("row", { name: /example\.com/ });
  await expect(row.locator(".chip")).toHaveText("open");
  await row.click();
  await expect(page.getByText("let through by open egress")).toBeVisible();
  await page.getByRole("button", { name: "Keep", exact: true }).click();

  await expect.poll(() => writes.length).toBe(1);
  expect(writes[0]).toMatchObject({
    path: "/api/envs/web/rules",
    body: { rule: { host: "example.com", access: "write", note: "kept from open egress" } },
  });
  expect((writes[0].body as { rule: { expires?: string } }).rule.expires).toBeUndefined();
});

test("a runtime that didn't answer is said beside the envs and on the env", async ({ page }) => {
  await mockApi(page);
  const error = "the runtime didn't answer (`umpio doctor` checks it): cannot connect";
  const overview = fixture("overview");
  await page.route(
    (url) => url.pathname === "/api/overview",
    (route) =>
      route.fulfill({
        json: {
          ...overview,
          error,
          envs: overview.envs.map((e) => ({ ...e, dev: "unknown", gate: "unknown" })),
        },
      }),
  );
  await page.route(
    (url) => url.pathname === "/api/envs/web",
    (route) =>
      route.fulfill({ json: { ...fixture("env"), dev: "unknown", gate: "unknown", error } }),
  );
  await open(page);
  await expect(page.getByRole("alert").filter({ hasText: "didn't answer" })).toHaveText(error);
  await page.getByRole("button", { name: /^web/ }).click();
  await expect(page.getByText("dev unknown, gate unknown")).toBeVisible();
  await expect(page.locator(".panel .warn").filter({ hasText: error })).toBeVisible();
});

/** The API's GETs per path from the page (its event stream aside), and waits on them. */
const watchReads = (page: Page) => {
  const reads = new Map<string, number>();
  let inFlight = 0;
  let started = 0;
  const counted = (r: import("@playwright/test").Request) => {
    const path = new URL(r.url()).pathname;
    return path.startsWith("/api/") && path !== "/api/stream" ? path : null;
  };
  page.on("request", (r) => {
    const path = counted(r);
    if (!path) return;
    inFlight += 1;
    started += 1;
    if (r.method() === "GET") reads.set(path, (reads.get(path) ?? 0) + 1);
  });
  const done = (r: import("@playwright/test").Request) => {
    if (counted(r)) inFlight -= 1;
  };
  page.on("requestfinished", done);
  page.on("requestfailed", done);
  /** Until no read is in flight and none started for a moment. */
  const quiet = () =>
    expect
      .poll(async () => {
        const before = started;
        await new Promise((r) => setTimeout(r, 150));
        return inFlight === 0 && started === before;
      })
      .toBe(true);
  return {
    of: (path: string) => reads.get(path) ?? 0,
    paths: () => [...reads.keys()].sort(),
    clear: () => reads.clear(),
    quiet,
    /**
     * Move the paused clock `ms` on in steps, each step's reads done before the next, as
     * they would be in the time a step stands for.
     */
    advance: async (ms: number, step = 500) => {
      for (let t = 0; t < ms; t += step) {
        await page.clock.runFor(Math.min(step, ms - t));
        await quiet();
      }
    },
  };
};

const T0 = new Date("2026-12-05T10:00:00Z").getTime();

/**
 * Open the page on a clock of the test's, then stop the clock once the env shows: from there
 * only `advance` moves it. What the pause made due is read, and forgotten, before this returns.
 */
const openPaused = async (page: Page, reads: ReturnType<typeof watchReads>) => {
  await page.clock.install({ time: T0 });
  await open(page);
  await expect(page.locator(".panel")).toContainText("web");
  await page.clock.pauseAt(T0 + 120_000);
  await reads.advance(100);
  reads.clear();
};

const setHidden = (page: Page, hidden: boolean) =>
  page.evaluate((hidden) => {
    Object.defineProperty(document, "hidden", { value: hidden, configurable: true });
    Object.defineProperty(document, "visibilityState", {
      value: hidden ? "hidden" : "visible",
      configurable: true,
    });
    document.dispatchEvent(new Event("visibilitychange"));
  }, hidden);

test("a live event reads again only what it touches, one refresh at a time", async ({ page }) => {
  const send = await liveEvents(page);
  const reads = watchReads(page);
  await mockApi(page);
  await openPaused(page, reads);

  await send({ kind: "http", verdict: "allow", host: "deb.debian.org" });
  await reads.advance(2500);
  expect(reads.paths()).toEqual(["/api/envs/web/egress"]);
  expect(reads.of("/api/envs/web/egress")).toBe(1);

  // Within 2 s of the last refresh, the next waits.
  await send({ kind: "request", request_id: 7 });
  await reads.advance(1000);
  expect(reads.of("/api/envs/web/requests")).toBe(0);
  await reads.advance(1000);
  expect(reads.of("/api/envs/web/requests")).toBe(1);
  expect(reads.of("/api/overview")).toBe(1);

  await send({ kind: "lifecycle", message: "policy reloaded" });
  await reads.advance(2000);
  expect(reads.of("/api/envs/web")).toBe(1);
  expect(reads.of("/api/envs/web/project")).toBe(1);
  expect(reads.of("/api/envs/web/egress")).toBe(1);
  expect(reads.of("/api/envs/web/requests")).toBe(1);
});

test("nothing is read while the tab is hidden, and what it missed is read on its return", async ({
  page,
}) => {
  const reads = watchReads(page);
  await mockApi(page);
  await openPaused(page, reads);

  await setHidden(page, true);
  await reads.advance(30_000, 5000);
  expect(reads.paths()).toEqual([]);

  await setHidden(page, false);
  await reads.advance(500);
  expect(reads.paths()).toEqual([
    "/api/envs/web",
    "/api/envs/web/egress",
    "/api/envs/web/requests",
    "/api/overview",
  ]);
});

test("with browser notifications on, a hidden tab reads the overview alone", async ({ page }) => {
  await page.addInitScript(() => {
    class Granted {
      static permission = "granted";
      static requestPermission = () => Promise.resolve("granted");
    }
    Object.defineProperty(window, "Notification", { value: Granted });
  });
  const reads = watchReads(page);
  await mockApi(page);
  await openPaused(page, reads);

  await setHidden(page, true);
  await reads.advance(30_000, 5000);
  expect(reads.paths()).toEqual(["/api/overview"]);
});

test("a stopped env is read again only once it starts", async ({ page }) => {
  let state = "exited";
  const overview = fixture("overview");
  const reads = watchReads(page);
  await mockApi(page, [
    {
      method: "GET",
      path: /^\/api\/overview$/,
      body: () => ({
        ...overview,
        envs: overview.envs.map((e) => ({ ...e, dev: state, gate: state })),
      }),
    },
    {
      method: "GET",
      path: /^\/api\/envs\/web$/,
      body: () => ({ ...fixture("env"), dev: state, gate: state }),
    },
  ]);
  await openPaused(page, reads);

  await reads.advance(70_000, 5000);
  expect(reads.paths()).toEqual(["/api/overview"]);

  // Started elsewhere: the next overview says so, and everything the env shows is read.
  state = "running";
  reads.clear();
  await reads.advance(8000);
  for (const part of ["", "/egress", "/requests", "/project"]) {
    expect(reads.of(`/api/envs/web${part}`)).toBe(1);
  }
});

test("a host's attempts are read again only when its egress moved", async ({ page }) => {
  let hosts = fixture("egress");
  const reads = watchReads(page);
  await mockApi(page, [
    { method: "GET", path: /^\/api\/envs\/web\/egress$/, body: () => hosts },
    { method: "GET", path: /^\/api\/envs\/web\/events$/, body: () => [] },
  ]);
  await openPaused(page, reads);
  await page.getByRole("row", { name: /example\.com/ }).click();
  await expect(page.locator(".panel")).toContainText("example.com");
  await reads.quiet();
  reads.clear();

  await reads.advance(10_000);
  expect(reads.of("/api/envs/web/egress")).toBe(1);
  expect(reads.of("/api/envs/web/events")).toBe(0);

  hosts = hosts.map((h) => ({ ...h, denied: h.denied + 1, last_seen: "2026-12-05T10:02:00Z" }));
  await reads.advance(10_000);
  expect(reads.of("/api/envs/web/egress")).toBe(2);
  expect(reads.of("/api/envs/web/events")).toBe(1);
});

test("the env panel shows how to connect", async ({ page }) => {
  await mockApi(page);
  await open(page);
  await page.getByRole("button", { name: /^web/ }).click();
  await expect(page.getByText(command("umpio open -e web"), { exact: true })).toBeVisible();
});

test("a new env waits until its folder's umpio.toml is on screen", async ({ page }) => {
  const writes = await mockApi(page);
  const proposal = fixture("detect");
  let answer = () => {};
  const answered = new Promise<void>((resolve) => (answer = resolve));
  await page.route("**/api/detect", async (route) => {
    await answered;
    await route.fulfill({ json: proposal });
  });
  await open(page);
  await page.getByRole("button", { name: "New env" }).click();

  const folder = page.getByPlaceholder("~/dev/my-project");
  await folder.fill("~/dev/api");
  const create = page.getByRole("button", { name: "Create", exact: true });
  await expect(create).toBeDisabled();
  await folder.press("Enter");

  answer();
  await expect(page.getByText("api.stripe.com (read)")).toBeVisible();
  await expect(create).toBeEnabled();
  expect(writes).toHaveLength(0);
  await create.click();

  await expect.poll(() => writes.length).toBe(1);
  expect(writes[0]).toMatchObject({
    path: "/api/envs",
    body: { dir: "~/dev/api", project_sha: proposal.project_sha },
  });
});

test("an env cloned from a remote shows where it comes from and pulls only in a terminal", async ({
  page,
}) => {
  await mockApi(page);
  const overview = fixture("overview");
  await page.route(
    (url) => url.pathname === "/api/overview",
    (route) =>
      route.fulfill({ json: { ...overview, envs: [...overview.envs, fixture("remote")] } }),
  );
  const detail = { ...fixture("env"), name: "api", path: "/home/me/.config/umpio/envs/api.toml" };
  await page.route(
    (url) => url.pathname === "/api/envs/api",
    (route) => route.fulfill({ json: detail }),
  );
  await page.route(
    (url) => /^\/api\/envs\/api\/(egress|requests)$/.test(url.pathname),
    (route) => route.fulfill({ json: [] }),
  );
  await page.route(
    (url) => url.pathname === "/api/envs/api/project",
    (route) =>
      route.fulfill({
        json: {
          ...fixture("project"),
          state: "unread",
          accepted: [["presets", "npm"]],
        },
      }),
  );
  await open(page);
  await page.getByRole("button", { name: /^web/ }).click();
  await expect(page.getByRole("button", { name: "Pull changes…" })).toBeVisible();

  await page.getByRole("button", { name: /^api/ }).click();
  await expect(page.getByText("cloned from", { exact: true }).first()).toBeVisible();
  await expect(page.getByText("acme/api", { exact: true })).toBeVisible();
  await expect(page.getByText("(develop)")).toBeVisible();
  await expect(page.getByText(command("umpio pull -e api --to <new folder>"))).toBeVisible();
  await expect(page.getByRole("button", { name: "Pull changes…" })).toHaveCount(0);
  await expect(page.getByText(/in the env's clone, read when it starts/)).toBeVisible();
});

test("a remote in the new-env dialog is made in a terminal", async ({ page }) => {
  const writes = await mockApi(page);
  await page.route("**/api/detect", (route) =>
    route.fulfill({
      json: {
        ...fixture("detect"),
        name: "web",
        remote: "acme/web",
        presets: [],
        tools: [],
        project: null,
        project_sha: null,
      },
    }),
  );
  await open(page);
  await page.getByRole("button", { name: "New env" }).click();
  await page.getByPlaceholder("~/dev/my-project").fill("acme/web");

  await expect(page.getByText(command("umpio init acme/web"))).toBeVisible();
  await expect(page.getByRole("button", { name: "Create", exact: true })).toBeDisabled();
  expect(writes).toHaveLength(0);
});

test("applying umpio.toml names the text that was reviewed", async ({ page }) => {
  await mockApi(page);
  const status = {
    state: "new",
    accepted: [],
    current: [["allow", "api.stripe.com (read)"]],
    diff: [],
    error: null,
    needs: [],
    sha: "ab".repeat(32),
  };
  const posted: unknown[] = [];
  await page.route("**/api/envs/web/project", async (route, req) => {
    if (req.method() === "POST") posted.push(req.postDataJSON());
    await route.fulfill({ json: status });
  });
  await open(page);
  await page.getByRole("button", { name: /^web/ }).click();
  await page.getByRole("button", { name: "Apply", exact: true }).click();

  await expect.poll(() => posted).toEqual([{ action: "accept", sha: status.sha }]);
});

test("a TLS reject hints at a tunnel without choosing one", async ({ page }) => {
  const writes = await mockApi(page);
  const [blocked] = fixture("egress");
  await page.route(
    (url) => url.pathname === "/api/envs/web/egress",
    (route) =>
      route.fulfill({
        json: [{ ...blocked, host: "pinned.example", tls_rejected: true, fix: { kind: "pinned" } }],
      }),
  );
  await open(page);
  await page.getByRole("button", { name: /^web/ }).click();
  await page.getByRole("row", { name: /pinned\.example/ }).click();

  await expect(page.getByText(/rejected our certificate/)).toBeVisible();
  await expect(page.getByRole("switch", { name: "opaque tunnel" })).toHaveAttribute(
    "aria-checked",
    "false",
  );
  await page.getByRole("button", { name: "Allow", exact: true }).click();

  await expect.poll(() => writes.length).toBe(1);
  const body = writes[0].body as { rule: { host: string; access: string; mode?: string } };
  expect(body.rule).toMatchObject({ host: "pinned.example", access: "read" });
  expect(body.rule.mode).toBeUndefined();
});

test("a name the gate found private offers a private rule, off until chosen", async ({ page }) => {
  const writes = await mockApi(page);
  const [blocked] = fixture("egress");
  await page.route(
    (url) => url.pathname === "/api/envs/web/egress",
    (route) =>
      route.fulfill({
        json: [{ ...blocked, host: "kb.example", last_reason: "private_address" }],
      }),
  );
  await open(page);
  await page.getByRole("button", { name: /^web/ }).click();
  await page.getByRole("row", { name: /kb\.example/ }).click();

  const private_ = page.getByRole("switch", { name: "allow private address" });
  await expect(private_).toHaveAttribute("aria-checked", "false");
  await expect(page.getByText(/without this, the rule doesn't reach it/)).toBeVisible();
  await private_.click();
  await page.getByRole("button", { name: "Allow", exact: true }).click();
  // umpio reports the rule's risk; the one question, then it is saved with the yes.
  const ask = page.getByRole("alertdialog");
  await expect(ask).toContainText("reach private addresses");
  await expect(ask).not.toContainText("private/host addresses");
  await ask.getByRole("button", { name: "Allow", exact: true }).click();

  await expect.poll(() => writes.length).toBe(2);
  expect(writes[1].body).toMatchObject({
    rule: { host: "kb.example", allow_private: true },
    force: true,
  });
});

test("a rule without the private address reads as blocked, naming the rule", async ({ page }) => {
  await mockApi(page);
  const [blocked] = fixture("egress");
  await page.route(
    (url) => url.pathname === "/api/envs/web/egress",
    (route) =>
      route.fulfill({
        json: [
          {
            ...blocked,
            host: "kb.example",
            last_reason: "private_address",
            fix: { kind: "not_private", rule: "r1", target: "kb.example" },
          },
        ],
      }),
  );
  await open(page);
  await page.getByRole("button", { name: /^web/ }).click();

  const row = page.getByRole("row", { name: /kb\.example/ });
  await expect(row).toContainText("blocked");
  await expect(row).toContainText("rule r1 doesn't allow its private address");
  await row.click();
  await expect(page.getByText(/allows this host, not the private address/)).toBeVisible();
});

test("a request's risks show before it is approved, and approving accepts them", async ({
  page,
}) => {
  await mockApi(page);
  const request = {
    id: 7,
    host: "*.example.com",
    access: "write",
    reason: "upload build artifacts",
    status: "pending",
    created: new Date().toISOString(),
  };
  await page.route(
    (url) => url.pathname === "/api/envs/web/requests",
    (route) => route.fulfill({ json: [request] }),
  );
  const risks = ["`*.example.com` covers every host under example.com"];
  await page.route(
    (url) => url.pathname === "/api/envs/web/requests/7/risks",
    (route) => route.fulfill({ json: risks }),
  );
  const forced: boolean[] = [];
  await page.route(
    (url) => url.pathname === "/api/envs/web/requests/7/approve",
    (route, req) => {
      const { force, created } = req.postDataJSON() as { force: boolean; created: string };
      expect(created).toBe(request.created);
      forced.push(force);
      return route.fulfill({ json: { host: request.host, access: "write" } });
    },
  );
  await open(page);
  await page.getByRole("button", { name: /^web/ }).click();
  await page.getByRole("button", { name: /access to \*\.example\.com/ }).click();

  await expect(page.getByText(risks[0])).toBeVisible();
  await expect(page.getByRole("button", { name: "Approve", exact: true })).toHaveCount(0);
  await page.getByRole("button", { name: "Approve anyway" }).click();

  await expect.poll(() => forced).toEqual([true]);
});

test("a port request reads as an uninspected tunnel and needs its risk confirmed", async ({
  page,
}) => {
  await mockApi(page);
  const request = {
    id: 8,
    host: "db.example.com",
    port: 5432,
    access: "write",
    reason: "run the migrations",
    status: "pending",
    created: new Date().toISOString(),
  };
  await page.route(
    (url) => url.pathname === "/api/envs/web/requests",
    (route) => route.fulfill({ json: [request] }),
  );
  const risks = [
    "a tunnel to db.example.com:5432 is not inspected: code in the sandbox gets full access to it, any protocol and any data",
  ];
  await page.route(
    (url) => url.pathname === "/api/envs/web/requests/8/risks",
    (route) => route.fulfill({ json: risks }),
  );
  const bodies: { force: boolean; narrow?: unknown }[] = [];
  await page.route(
    (url) => url.pathname === "/api/envs/web/requests/8/approve",
    (route, req) => {
      bodies.push(req.postDataJSON() as { force: boolean; narrow?: unknown });
      return route.fulfill({ json: { host: request.host, port: 5432, mode: "tunnel" } });
    },
  );
  await open(page);
  await page.getByRole("button", { name: /^web/ }).click();
  await page.getByRole("button", { name: /tunnel to db\.example\.com:5432/ }).click();

  await expect(page.getByRole("heading", { name: "db.example.com:5432" })).toBeVisible();
  await expect(page.getByRole("group", { name: "grant" })).toHaveCount(0);
  await expect(page.getByText(risks[0])).toBeVisible();
  await page.getByRole("button", { name: "Approve anyway" }).click();

  await expect.poll(() => bodies.map((b) => b.force)).toEqual([true]);
  expect(bodies.every((b) => b.narrow === undefined)).toBe(true);
});

test("an HTTPS request on another port reads as inspected, websockets too", async ({ page }) => {
  await mockApi(page);
  const request = {
    id: 12,
    host: "nexus.corp.example",
    port: 8443,
    mode: "inspect",
    ws: true,
    access: "read",
    reason: "the npm feed",
    status: "pending",
    created: new Date().toISOString(),
  };
  await page.route(
    (url) => url.pathname === "/api/envs/web/requests",
    (route) => route.fulfill({ json: [request] }),
  );
  await open(page);
  await page.getByRole("button", { name: /^web/ }).click();
  await page
    .getByRole("button", { name: /read access to nexus\.corp\.example:8443, websockets too/ })
    .click();

  await expect(page.getByRole("heading", { name: "nexus.corp.example:8443" })).toBeVisible();
  await expect(page.getByText("read-only")).toBeVisible();
  await expect(page.getByRole("textbox", { name: "paths" })).toBeVisible();
});

test("a write request can be approved as read-only on some of its paths", async ({ page }) => {
  await mockApi(page);
  const request = {
    id: 9,
    host: "api.example.com",
    access: "write",
    reason: "post the results",
    status: "pending",
    created: new Date().toISOString(),
  };
  await page.route(
    (url) => url.pathname === "/api/envs/web/requests",
    (route) => route.fulfill({ json: [request] }),
  );
  const writeRisk = "write access lets code in the sandbox upload data to api.example.com";
  await page.route(
    (url) => url.pathname === "/api/envs/web/requests/9/risks",
    (route, req) => {
      const { narrow } = req.postDataJSON() as { narrow?: { read?: boolean } };
      return route.fulfill({ json: narrow?.read ? [] : [writeRisk] });
    },
  );
  const sent: unknown[] = [];
  await page.route(
    (url) => url.pathname === "/api/envs/web/requests/9/approve",
    (route, req) => {
      sent.push(req.postDataJSON());
      return route.fulfill({ json: { host: request.host, access: "read", paths: ["/v1/**"] } });
    },
  );
  await open(page);
  await page.getByRole("button", { name: /^web/ }).click();
  await page.getByRole("button", { name: /access to api\.example\.com/ }).click();
  await expect(page.getByText(writeRisk)).toBeVisible();
  await page
    .getByRole("group", { name: "grant" })
    .getByRole("button", { name: "read-only" })
    .click();
  await expect(page.getByText(writeRisk)).toHaveCount(0);
  await page.getByRole("textbox", { name: "paths" }).fill("/v1/**");
  await page.getByRole("button", { name: "Approve", exact: true }).click();

  await expect.poll(() => sent.length).toBe(1);
  expect(sent[0]).toMatchObject({
    created: request.created,
    narrow: { read: true, paths: ["/v1/**"] },
  });
});

test("a wildcard request is granted for one host it tried, the command to match", async ({
  page,
}) => {
  await mockApi(page);
  const request = {
    id: 13,
    host: "*.corp.example",
    access: "read",
    reason: "the internal docs",
    status: "pending",
    created: new Date().toISOString(),
  };
  await page.route(
    (url) => url.pathname === "/api/envs/web/requests",
    (route) => route.fulfill({ json: [request] }),
  );
  await page.route(
    (url) => url.pathname === "/api/envs/web/egress",
    (route) => route.fulfill({ json: [{ ...egressHosts[0], host: "docs.corp.example" }] }),
  );
  const sent: unknown[] = [];
  await page.route(
    (url) => url.pathname === "/api/envs/web/requests/13/approve",
    (route, req) => {
      sent.push(req.postDataJSON());
      return route.fulfill({ json: { host: "docs.corp.example", access: "read" } });
    },
  );
  await open(page);
  await page.getByRole("button", { name: /^web/ }).click();
  await page.getByRole("button", { name: /access to \*\.corp\.example/ }).click();
  await page.getByRole("button", { name: "docs.corp.example", exact: true }).click();

  await expect(page.getByRole("textbox", { name: "host", exact: true })).toHaveValue(
    "docs.corp.example",
  );
  await page.getByText("as a command").click();
  await expect(
    page.getByText(command("umpio approve -e web 13 --host docs.corp.example --for 1h")),
  ).toBeVisible();
  await page.getByRole("button", { name: "Approve", exact: true }).click();
  await expect.poll(() => sent.length).toBe(1);
  expect(sent[0]).toMatchObject({ narrow: { host: "docs.corp.example" } });
});

test("a tunnel request may be granted inspected, then narrowed like any other", async ({
  page,
}) => {
  await mockApi(page);
  const request = {
    id: 14,
    host: "nexus.corp.example",
    port: 8443,
    mode: "tunnel",
    access: "write",
    reason: "the npm feed",
    status: "pending",
    created: new Date().toISOString(),
  };
  await page.route(
    (url) => url.pathname === "/api/envs/web/requests",
    (route) => route.fulfill({ json: [request] }),
  );
  const sent: unknown[] = [];
  await page.route(
    (url) => url.pathname === "/api/envs/web/requests/14/approve",
    (route, req) => {
      sent.push(req.postDataJSON());
      return route.fulfill({ json: { host: request.host, port: 8443, access: "read" } });
    },
  );
  await open(page);
  await page.getByRole("button", { name: /^web/ }).click();
  await page.getByRole("button", { name: /tunnel to nexus\.corp\.example:8443/ }).click();
  await expect(page.getByRole("textbox", { name: "paths" })).toHaveCount(0);
  await page.getByRole("group", { name: "how" }).getByRole("button", { name: "inspected" }).click();
  await page
    .getByRole("group", { name: "grant" })
    .getByRole("button", { name: "read-only" })
    .click();
  await page.getByRole("button", { name: "Approve", exact: true }).click();

  await expect.poll(() => sent.length).toBe(1);
  expect(sent[0]).toMatchObject({ narrow: { inspect: true, read: true } });
});

test("a rejection carries the note the sandbox reads", async ({ page }) => {
  await mockApi(page);
  const request = {
    id: 15,
    host: "pastebin.example",
    access: "write",
    reason: "share the logs",
    status: "pending",
    created: new Date().toISOString(),
  };
  await page.route(
    (url) => url.pathname === "/api/envs/web/requests",
    (route) => route.fulfill({ json: [request] }),
  );
  const sent: unknown[] = [];
  await page.route(
    (url) => url.pathname === "/api/envs/web/requests/15/reject",
    (route, req) => {
      sent.push(req.postDataJSON());
      return route.fulfill({ json: { ...request, status: "rejected" } });
    },
  );
  await open(page);
  await page.getByRole("button", { name: /^web/ }).click();
  await page.getByRole("button", { name: /access to pastebin\.example/ }).click();
  await page.getByRole("textbox", { name: "note" }).fill("put the logs in the workspace instead");
  await page.getByRole("button", { name: "Reject", exact: true }).click();

  await expect.poll(() => sent.length).toBe(1);
  expect(sent[0]).toMatchObject({
    created: request.created,
    note: "put the logs in the workspace instead",
  });
});

test("a tunnel request reaches a private address only when that is picked", async ({ page }) => {
  await mockApi(page);
  const request = {
    id: 10,
    host: "k8s.internal.example",
    port: 7443,
    access: "write",
    reason: "the cluster API, on my VPN",
    status: "pending",
    created: new Date().toISOString(),
  };
  await page.route(
    (url) => url.pathname === "/api/envs/web/requests",
    (route) => route.fulfill({ json: [request] }),
  );
  const looked: string[] = [];
  await page.route(
    (url) => url.pathname === "/api/resolve",
    (route, req) => {
      looked.push(req.url());
      return route.fulfill({ json: { private: [], never: false } });
    },
  );
  const sent: unknown[] = [];
  await page.route(
    (url) => url.pathname === "/api/envs/web/requests/10/approve",
    (route, req) => {
      sent.push(req.postDataJSON());
      return route.fulfill({
        json: { host: request.host, port: 7443, mode: "tunnel", allow_private: true },
      });
    },
  );
  await open(page);
  await page.getByRole("button", { name: /^web/ }).click();
  await page.getByRole("button", { name: /k8s\.internal\.example/ }).click();
  const private_ = page.getByRole("switch", { name: "allow private address" });
  await expect(private_).toHaveAttribute("aria-checked", "false");
  await private_.click();
  await page.getByRole("button", { name: "Approve", exact: true }).click();

  await expect.poll(() => sent.length).toBe(1);
  expect(sent[0]).toMatchObject({ created: request.created, private: true });
  // The sandbox chose the name: this machine never looks it up before it is approved.
  expect(looked).toEqual([]);
});

test("a request for private access starts with it on, which the user may turn off", async ({
  page,
}) => {
  await mockApi(page);
  const request = {
    id: 11,
    host: "10.0.0.8",
    port: 6443,
    access: "write",
    private: true,
    reason: "kubectl to the cluster API, on your VPN",
    status: "pending",
    created: new Date().toISOString(),
  };
  await page.route(
    (url) => url.pathname === "/api/envs/web/requests",
    (route) => route.fulfill({ json: [request] }),
  );
  const sent: unknown[] = [];
  await page.route(
    (url) => url.pathname === "/api/envs/web/requests/11/approve",
    (route, req) => {
      sent.push(req.postDataJSON());
      return route.fulfill({ json: { host: request.host, port: 6443, mode: "tunnel" } });
    },
  );
  await open(page);
  await page.getByRole("button", { name: /^web/ }).click();
  await page.getByRole("button", { name: /10\.0\.0\.8:6443 on your network or VPN/ }).click();
  const private_ = page.getByRole("switch", { name: "allow private address" });
  await expect(private_).toHaveAttribute("aria-checked", "true");
  await private_.click();
  await page.getByRole("button", { name: "Approve", exact: true }).click();

  await expect.poll(() => sent.length).toBe(1);
  expect(sent[0]).not.toHaveProperty("private");
});

test("selected requests are approved together, each as it was shown", async ({ page }) => {
  await mockApi(page);
  const created = new Date().toISOString();
  const requests = [
    { id: 3, host: "a.example", access: "read", reason: "docs", status: "pending", created },
    {
      id: 4,
      host: "",
      access: "read",
      reason: "tests need it",
      status: "pending",
      created,
      install: { kind: "package", name: "jq" },
    },
  ];
  await page.route(
    (url) => url.pathname === "/api/envs/web/requests",
    (route) => route.fulfill({ json: requests }),
  );
  const sent: { id: string; body: unknown }[] = [];
  await page.route(
    (url) => /^\/api\/envs\/web\/requests\/\d+\/approve$/.test(url.pathname),
    (route, req) => {
      sent.push({ id: new URL(req.url()).pathname.split("/")[5], body: req.postDataJSON() });
      return route.fulfill({ json: { installed: "installed" } });
    },
  );
  await open(page);
  await page.getByRole("button", { name: /^web/ }).click();
  await page.getByRole("checkbox", { name: "select all" }).check();
  await page.getByRole("button", { name: "Approve 2" }).click();

  await expect.poll(() => sent.length).toBe(2);
  expect(sent[0]).toMatchObject({ id: "3", body: { created, ttl: "60m" } });
  expect(sent[1]).toMatchObject({ id: "4", body: { created } });
  expect((sent[1].body as { ttl?: string }).ttl).toBeUndefined();
});

test("a variable request takes a value, the one it suggests filled in", async ({ page }) => {
  await mockApi(page);
  const created = new Date().toISOString();
  const asked = { host: "", access: "read", status: "pending", created };
  const requests = [
    { ...asked, id: 5, reason: "the app reads it", install: { kind: "var", name: "APP_MODE" } },
    {
      ...asked,
      id: 6,
      reason: "more logs",
      install: { kind: "var", name: "RUST_LOG", value: "debug" },
    },
  ];
  await page.route(
    (url) => url.pathname === "/api/envs/web/requests",
    (route) => route.fulfill({ json: requests }),
  );
  const sent: { id: string; body: unknown }[] = [];
  await page.route(
    (url) => /^\/api\/envs\/web\/requests\/\d+\/approve$/.test(url.pathname),
    (route, req) => {
      sent.push({ id: new URL(req.url()).pathname.split("/")[5], body: req.postDataJSON() });
      return route.fulfill({ json: { installed: "set" } });
    },
  );
  await open(page);
  await page.getByRole("button", { name: /^web/ }).click();
  // A variable request takes a value of its own: none is ticked for a batch.
  await expect(page.getByRole("checkbox", { name: "select all" })).toHaveCount(0);

  await page.getByRole("button", { name: /the variable APP_MODE/ }).click();
  const value = page.getByRole("textbox", { name: "value" });
  await expect(value).toHaveValue("");
  await page.getByRole("button", { name: "Approve" }).click();
  await expect(page.getByText("give the value first")).toBeVisible();
  await expect(value).toBeFocused();
  expect(sent).toHaveLength(0);
  await value.fill("staging");
  await value.press("Enter");
  await expect.poll(() => sent.length).toBe(1);
  expect(sent[0]).toEqual({ id: "5", body: { created, var: "staging" } });

  // On to the next request, its suggested value filled in and shown as the sandbox's.
  await expect(page.getByText("variable request #6")).toBeVisible();
  await expect(value).toHaveValue("debug");
  await expect(page.getByText("value it suggests — written by code in the sandbox")).toBeVisible();
  await page.getByRole("button", { name: "Approve" }).click();
  await expect.poll(() => sent.length).toBe(2);
  expect(sent[1]).toEqual({ id: "6", body: { created, var: "debug" } });
});

/** A pending request for emsdk, whose install the gate denies `storage.googleapis.com` until
 * the user allows it. Returns the approvals sent. */
async function deniedInstall(page: Page): Promise<unknown[]> {
  await mockApi(page);
  const request = {
    id: 7,
    host: "",
    access: "read",
    reason: "builds libopenmpt",
    status: "pending",
    created: new Date().toISOString(),
    install: { kind: "tool", name: "emsdk", version: "6.0.2" },
  };
  await page.route(
    (url) => url.pathname === "/api/envs/web/requests",
    (route) => route.fulfill({ json: [request] }),
  );
  await page.route(
    (url) => url.pathname === "/api/envs/web/installs/log",
    (route) => route.fulfill({ json: ["Error: Downloading URL: HTTP Error 403"] }),
  );
  const sent: unknown[] = [];
  await page.route(
    (url) => url.pathname === "/api/envs/web/requests/7/approve",
    (route, req) => {
      const body = req.postDataJSON() as { install_hosts?: string[]; stop?: boolean };
      sent.push(body);
      return route.fulfill({
        json: body.stop
          ? { installed: "approved: emsdk 6.0.2: added to the env's config, but installing failed" }
          : body.install_hosts
            ? { installed: "approved: emsdk 6.0.2: installed; the env's config keeps it" }
            : {
                install_denied: ["storage.googleapis.com"],
                failed: "mise install in /workspace failed",
              },
      });
    },
  );
  await open(page);
  await page.getByRole("button", { name: /^web/ }).click();
  await page.getByRole("button", { name: /emsdk 6\.0\.2/ }).click();
  await page.getByRole("button", { name: "Approve and install" }).click();
  await expect(page.getByText("The gate denied the install storage.googleapis.com.")).toBeVisible();
  // What it printed is the panel's output, which stays once the install ends.
  await expect(page.getByRole("tab", { name: "output" })).toHaveAttribute("aria-selected", "true");
  await expect(page.locator("pre.log")).toHaveText("Error: Downloading URL: HTTP Error 403");
  return sent;
}

test("an install the gate denied a host retries with the host allowed", async ({ page }) => {
  const sent = await deniedInstall(page);
  await page.getByText("as a command").click();
  await expect(
    page.getByText(command("umpio approve -e web 7 --install-host storage.googleapis.com")),
  ).toBeVisible();
  await page.getByRole("button", { name: "Allow and retry" }).click();

  await expect.poll(() => sent.length).toBe(2);
  expect(sent[1]).toMatchObject({ install_hosts: ["storage.googleapis.com"] });
  await expect(page.getByText(/#7 approved: emsdk 6\.0\.2: installed/)).toBeVisible();
});

test("an install the gate denied a host ends without it on Stop", async ({ page }) => {
  const sent = await deniedInstall(page);
  await page.getByRole("button", { name: "Stop", exact: true }).click();

  await expect.poll(() => sent.length).toBe(2);
  expect(sent[1]).toMatchObject({ stop: true });
  expect((sent[1] as { install_hosts?: string[] }).install_hosts).toBeUndefined();
  await expect(page.getByText(/#7 approved: .*installing failed/)).toBeVisible();
});

test("a push request shows what it pushes before it can be pushed", async ({ page }) => {
  await mockApi(page);
  const created = new Date().toISOString();
  const commit = "41abf0d9894b39c51831e280365087a23a09e698";
  const requests = [
    { id: 3, host: "a.example", access: "read", reason: "docs", status: "pending", created },
    { id: 4, host: "b.example", access: "read", reason: "docs", status: "pending", created },
    {
      id: 8,
      host: "",
      access: "read",
      reason: "run CI on pull requests too",
      status: "pending",
      created,
      install: { kind: "push", dir: "/workspace", branch: "ci-widen", commit },
    },
  ];
  await page.route(
    (url) => url.pathname === "/api/envs/web/requests",
    (route) => route.fulfill({ json: requests }),
  );
  const review = {
    repo: "acme/web",
    remote: "https://github.com/acme/web.git",
    branch: "ci-widen",
    commit,
    from: null,
    against: "main on the remote (a new branch)",
    commits: ["41abf0d widen ci"],
    files: ["M .github/workflows/ci.yml", "A app.txt"],
    ci_diff:
      "--- a/.github/workflows/ci.yml\n+++ b/.github/workflows/ci.yml\n-on: push\n+on: [push, pull_request]\n",
    more: false,
  } satisfies PushReview;
  let answer: (() => void) | null = null;
  await page.route(
    (url) => url.pathname === "/api/envs/web/requests/8/push",
    // Held until the test lets it through: Push stays off while the review is on its way.
    (route) =>
      new Promise<void>((done) => {
        answer = () => void route.fulfill({ json: review }).then(done);
      }),
  );
  const sent: unknown[] = [];
  await page.route(
    (url) => url.pathname === "/api/envs/web/requests/8/approve",
    (route, req) => {
      sent.push(req.postDataJSON());
      return route.fulfill({ json: { installed: "pushed 41abf0d9894b to ci-widen of acme/web" } });
    },
  );
  await open(page);
  await page.getByRole("button", { name: /^web/ }).click();
  // A push takes its review: no batch ticks it, its menu never pushes it.
  await expect(page.getByRole("checkbox", { name: "select request #8" })).toBeDisabled();

  await page.getByRole("button", { name: /push ci-widen/ }).click();
  const pushIt = page.getByRole("button", { name: "Push from this machine" });
  await expect(page.getByText("bringing its commits here to review…")).toBeVisible();
  await expect(pushIt).toBeDisabled();
  await expect.poll(() => answer !== null).toBe(true);
  answer!();
  await expect(page.getByText("+on: [push, pull_request]")).toBeVisible();
  await expect(page.getByText("M .github/workflows/ci.yml")).toBeVisible();
  await expect(page.getByText("main on the remote (a new branch)")).toBeVisible();
  await page.getByText("as a command").click();
  await expect(page.getByText(command("umpio approve -e web 8"), { exact: true })).toBeVisible();
  await pushIt.click();

  await expect.poll(() => sent.length).toBe(1);
  expect(sent[0]).toMatchObject({ created });
  await expect(page.getByText(/#8 pushed 41abf0d9894b to ci-widen of acme\/web/)).toBeVisible();
});

test("the env panel lists what the env installs and why an install failed", async ({ page }) => {
  const printed = ["== 2026-12-01 12:00:00 UTC installing in `web`: emsdk", "Error: 403"];
  await mockApi(page, [
    { method: "GET", path: /^\/api\/envs\/web\/installs\/log$/, body: () => printed },
  ]);
  await open(page);
  await page.getByRole("button", { name: /^web/ }).click();

  await expect(page.getByText("emsdk 6.0.2", { exact: true })).toBeVisible();
  await expect(page.getByText("installed 24.11.1")).toBeVisible();
  await expect(
    page.getByText(/toolchains failed .*: mise install in \/workspace failed; the gate denied/),
  ).toBeVisible();
  await expect(page.getByText(command("umpio up -e web"), { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Show what they printed" }).click();
  await expect(page.getByRole("tab", { name: "output" })).toHaveAttribute("aria-selected", "true");
  await expect(page.locator("pre.log")).toHaveText(printed.join("\n"));
});

test("the env panel lists its variables, a secret by where it is kept", async ({ page }) => {
  await mockApi(page);
  await open(page);
  await page.getByRole("button", { name: /^web/ }).click();

  await expect(page.getByText("RUST_LOG", { exact: true })).toBeVisible();
  await expect(page.getByText("debug", { exact: true })).toBeVisible();
  await expect(page.getByText("op://Dev/local-db/url")).toBeVisible();
  await expect(page.getByText("Any code in the env can read them.")).toBeVisible();
  await expect(page.getByText("set by umpio: GIT_TERMINAL_PROMPT")).toBeVisible();
});

test("the vault is a view of every env's credentials, each with how to change it", async ({
  page,
}) => {
  await mockApi(page);
  await open(page);
  await page.getByRole("button", { name: /^web/ }).click();
  await page.getByRole("button", { name: "no secrets in use" }).click();

  // The surface is the vault now, not the env's egress.
  await expect(page.getByRole("heading", { name: "vault", exact: true })).toBeVisible();
  await expect(page.getByText("web egress")).toHaveCount(0);
  const github = page.getByRole("row", { name: /github/ });
  await expect(github).toContainText("keyring:umpio/github-pat");
  await expect(page.getByRole("row", { name: /custom\.billing/ })).toContainText("missing");
  await expect(page.getByRole("row", { name: /op:\/\/Old\/retired/ })).toContainText("unused");

  await github.click();
  await expect(page.getByText("web: github")).toBeVisible();
  await expect(
    page.getByRole("button", { name: command("umpio repo auth -e web acme/web") }),
  ).toBeVisible();
  await page.getByRole("row", { name: /custom\.billing/ }).click({ button: "right" });
  await expect(page.getByRole("menuitem", { name: /Copy change command/ })).toBeDisabled();
  await page.keyboard.press("Escape");
  await page.keyboard.press("Escape");
  await expect(page.getByText("Pick a credential")).toBeVisible();

  // Picking the env brings its egress and panel back.
  await page.getByRole("button", { name: /^web/ }).click();
  await expect(page.getByRole("heading", { name: "vault", exact: true })).toHaveCount(0);
  await expect(page.getByText("set by umpio: GIT_TERMINAL_PROMPT")).toBeVisible();
});

test("the env panel links the ports forwarded from the env", async ({ page }) => {
  await mockApi(page);
  await open(page);
  await page.getByRole("button", { name: /^web/ }).click();

  await expect(page.getByRole("link", { name: "http://localhost:5173" })).toHaveAttribute(
    "href",
    "http://localhost:5173",
  );
  await expect(page.getByText("3000 is taken on this machine")).toBeVisible();
  await expect(page.getByText(command("umpio forward -e web <port>:3000"))).toBeVisible();
  // A port picked for a server (a login's callback) is forwarded, folded away.
  const picked = page.getByRole("link", { name: "http://localhost:54815" });
  await expect(picked).toBeHidden();
  await page.getByText("and 1 port picked for a server").click();
  await expect(picked).toBeVisible();
});

test("a new access request notifies once the user turned notifications on", async ({ page }) => {
  // A stand-in for the browser's notifications, and a tab out of sight.
  await page.addInitScript(() => {
    const w = window as unknown as { shown: string[]; asked: number };
    w.shown = [];
    w.asked = 0;
    class Stub {
      static permission = "default";
      static requestPermission = () => {
        w.asked += 1;
        Stub.permission = "granted";
        return Promise.resolve("granted");
      };
      onclick: (() => void) | null = null;
      constructor(title: string) {
        w.shown.push(title);
      }
      close() {}
    }
    Object.defineProperty(window, "Notification", { value: Stub });
    document.hasFocus = () => false;
  });
  await mockApi(page);
  let pending = 0;
  const overview = fixture("overview");
  await page.route(
    (url) => url.pathname === "/api/overview",
    (route) =>
      route.fulfill({
        json: { ...overview, envs: overview.envs.map((e) => ({ ...e, pending })) },
      }),
  );
  await open(page);
  const bell = page.getByRole("button", { name: "browser notifications" });
  await expect(bell).toHaveAttribute("aria-pressed", "false");
  expect(await page.evaluate(() => (window as unknown as { asked: number }).asked)).toBe(0);

  await bell.click();
  await expect(bell).toHaveAttribute("aria-pressed", "true");
  pending = 1;

  await expect
    .poll(() => page.evaluate(() => (window as unknown as { shown: string[] }).shown), {
      timeout: 10_000,
    })
    .toEqual(["umpio: web has a request"]);
});

test("with desktop notifications on, the page shows none of its own", async ({ page }) => {
  await mockApi(page);
  await page.route(
    (url) => url.pathname === "/api/overview",
    (route) => route.fulfill({ json: { ...fixture("overview"), desktop_notifications: true } }),
  );
  await open(page);
  await expect(page.getByRole("button", { name: /^web/ })).toBeVisible();
  await expect(page.getByRole("button", { name: "browser notifications" })).toHaveCount(0);
});

test("an env without shares shows the command that adds one", async ({ page }) => {
  await mockApi(page);
  await open(page);
  await page.getByRole("button", { name: /^web/ }).click();
  await expect(page.getByText(command("umpio share add -e web <folder or env>"))).toBeVisible();
});

test("an env's shares show as umpio status says them, with the sync command", async ({ page }) => {
  await mockApi(page);
  await page.route(
    (url) => url.pathname === "/api/envs/web",
    (route) =>
      route.fulfill({
        json: {
          ...fixture("env"),
          shares: ["code from pipeline: live, 3 written, last just now"],
          shares_to: ["docs to prod"],
        },
      }),
  );
  await open(page);
  await page.getByRole("button", { name: /^web/ }).click();
  await expect(page.getByText("/shares/code from pipeline: live, 3 written")).toBeVisible();
  await expect(page.getByText("docs to prod: this env's files reach it")).toBeVisible();
  await expect(page.getByText(command("umpio share sync -e web"))).toBeVisible();
});

test("an env's disk use is measured when its panel shows and on refresh", async ({ page }) => {
  await mockApi(page);
  let reads = 0;
  await page.route(
    (url) => url.pathname === "/api/disk/envs",
    (route) => {
      reads += 1;
      return route.fulfill({ json: fixture("envDisk") });
    },
  );
  await open(page);
  await page.getByRole("button", { name: /^web/ }).click();

  const parts = page.locator("dl.parts");
  await expect(page.getByText("3.0 GB", { exact: true })).toBeVisible();
  await expect(parts).toContainText("workspace");
  await expect(parts).toContainText("2.1 GB");
  await expect(page.getByText("45.5 GB free of 106.8 GB")).toBeVisible();
  await expect(page.getByText(/nearly full/)).toHaveCount(0);
  expect(reads).toBe(1);

  await page.getByRole("button", { name: "measure disk use again" }).click();
  await expect.poll(() => reads).toBe(2);
});

test("a nearly full VM disk is flagged beside the envs, with what frees it", async ({ page }) => {
  await mockApi(page);
  await page.route(
    (url) => url.pathname === "/api/disk",
    (route) =>
      route.fulfill({
        json: {
          ...fixture("disk"),
          space: { size: 106769133568, used: 102569133568, free: 4200000000 },
          low: true,
        },
      }),
  );
  await open(page);
  await expect(page.getByText("4.2 GB free of 106.8 GB")).toBeVisible();
  await expect(page.getByText(/nearly full, and a full disk stops every env/)).toBeVisible();
  await expect(page.getByText(/41 superseded images, up to 18\.3 GB/)).toBeVisible();
  await expect(page.getByText(command("umpio prune"), { exact: true })).toBeVisible();
});

test("first setup lists every runtime, offers the ready ones and runs no install", async ({
  page,
}) => {
  await mockApi(page);
  await page.route(
    (url) => url.pathname === "/api/overview",
    (route) => route.fulfill({ json: { ...fixture("overview"), envs: [] } }),
  );
  await open(page);

  // Listed in setup's order; one that isn't installed is no choice and links to its own page.
  const radios = page.getByRole("radio");
  await expect(radios).toHaveCount(3);
  const apple = page.getByRole("radio", { name: /Apple's container/ });
  const podman = page.getByRole("radio", { name: /podman/ });
  const docker = page.getByRole("radio", { name: /Docker/ });
  await expect(apple).toBeDisabled();
  await expect(docker).toBeDisabled();
  await expect(podman).toBeChecked();
  await expect(page.getByText("every container is a VM of its own")).toBeVisible();
  await expect(page.getByText("umpio runs on 1.7.1 or later:")).toBeVisible();
  await expect(
    page.getByRole("link", { name: "https://github.com/apple/container/releases" }),
  ).toBeVisible();
  await expect(
    page.getByRole("link", { name: "https://docs.docker.com/engine/install/" }),
  ).toBeVisible();
  await expect(page.getByText(command("umpio setup --runtime podman"))).toBeVisible();

  await expect(page.getByText("recommended")).toHaveCount(0);
  await expect(page.getByRole("button", { name: /Install/ })).toHaveCount(0);
  await expect(page.getByText(/brew|winget|sudo/)).toHaveCount(0);
});

test("setup with several runtimes ready starts at the first and follows the pick", async ({
  page,
}) => {
  await mockApi(page);
  await page.route(
    (url) => url.pathname === "/api/overview",
    (route) => route.fulfill({ json: { ...fixture("overview"), envs: [] } }),
  );
  const base = fixture("setup");
  await page.route(
    (url) => url.pathname === "/api/setup",
    (route) =>
      route.fulfill({
        json: {
          ...base,
          runtimes: base.runtimes.map((o, i) => ({
            ...o,
            status: o.ready ? o.status : "29.1.0",
            ready: true,
            selected: i === 0,
          })),
        },
      }),
  );
  await open(page);

  await expect(page.getByRole("radio", { name: /Apple's container/ })).toBeChecked();
  await expect(page.getByText(command("umpio setup --runtime container"))).toBeVisible();
  await page.getByRole("radio", { name: /Docker/ }).check();
  await expect(page.getByText(command("umpio setup --runtime docker"))).toBeVisible();
  await expect(page.getByRole("link")).toHaveCount(0);
});

test("on Apple's container the status bar and the env say each container is its own VM", async ({
  page,
}) => {
  await mockApi(page);
  await page.route(
    (url) => url.pathname === "/api/overview",
    (route) =>
      route.fulfill({
        json: {
          ...fixture("overview"),
          runtime: "Apple's container 1.7.1: each container its own VM",
        },
      }),
  );
  await page.route(
    (url) => url.pathname === "/api/envs/web",
    (route) =>
      route.fulfill({
        json: {
          ...fixture("env"),
          isolation: "a VM of its own (Apple's container; `isolation` doesn't apply)",
        },
      }),
  );
  await open(page);
  await expect(page.getByText("Apple's container 1.7.1: each container its own VM")).toBeVisible();
  await page.getByRole("button", { name: /^web/ }).click();
  await expect(page.getByText(/isolation: a VM of its own \(Apple's container/)).toBeVisible();
});

test("the env says when its user has no sudo, and says nothing while it has", async ({ page }) => {
  await mockApi(page);
  await open(page);
  await page.getByRole("button", { name: /^web/ }).click();
  await expect(page.getByText(/isolation: gVisor/)).toBeVisible();
  await expect(page.getByText(/^sudo:/)).toHaveCount(0);
  let detail = { ...fixture("env"), sudo: false };
  await page.route(
    (url) => url.pathname === "/api/envs/web",
    (route) => route.fulfill({ json: detail }),
  );
  await page.reload();
  await page.getByRole("button", { name: /^web/ }).click();
  await expect(page.getByText("sudo: off, no root for its user", { exact: true })).toBeVisible();
  const recreate = command("umpio up -e web --recreate");
  await expect(page.getByText(recreate, { exact: true })).toHaveCount(0);

  // Turned off after its container was made: it says what applies it.
  detail = { ...detail, sudo_needs_recreate: true };
  await page.reload();
  await page.getByRole("button", { name: /^web/ }).click();
  await expect(
    page.getByText("sudo: off, no root for its user, once its container is made anew:"),
  ).toBeVisible();
  await expect(page.getByText(recreate, { exact: true })).toBeVisible();
});

test("a pull is reviewed, then written, risky files only when ticked", async ({ page }) => {
  await mockApi(page);
  const applied: unknown[] = [];
  const plan = {
    dir: "/home/me/dev/web",
    repo: null,
    entries: [
      { path: "src/app.ts", change: "changed", size: 120, executable: false, risky: null },
      {
        path: ".git/hooks/pre-commit",
        change: "new",
        size: 40,
        executable: true,
        risky: "git runs it",
      },
      { path: "src/mine.ts", change: "conflict", size: 9, executable: false, risky: null },
    ],
    unchanged: 12,
    yours: 1,
    deleted: ["old.ts"],
    refused: [],
    unread: null,
    based: true,
    head_moved: null,
    digest: "d1",
  };
  await page.route(
    (url) => url.pathname === "/api/envs/web/pull",
    (route, req) => {
      if (req.method() !== "POST") {
        return route.fulfill({ json: { plans: [plan], digest: "all" } satisfies PullPlans });
      }
      applied.push(req.postDataJSON());
      return route.fulfill({
        json: { written: 2, skipped: 0, conflicts: 1, failed: [] } satisfies Pulled,
      });
    },
  );
  await open(page);
  await page.getByRole("button", { name: /^web/ }).click();
  await page.getByRole("button", { name: "Pull changes…" }).click();

  await expect(
    page.getByText("3 new or changed, 12 unchanged, 1 changed only in your folder"),
  ).toBeVisible();
  await expect(page.getByText("changed src/app.ts")).toBeVisible();
  await expect(page.getByText("changed in your folder too")).toBeVisible();
  await expect(page.getByText("src/mine.ts")).toBeVisible();
  await expect(page.getByText("1 file deleted in the env, kept in your folder")).toBeVisible();
  await expect(page.getByText("— git runs it")).toBeVisible();
  const risky = page.getByRole("checkbox", { name: "also write risky files" });
  await expect(risky).not.toBeChecked();
  await risky.check();
  await page.getByRole("button", { name: "Write to folder" }).click();

  await expect.poll(() => applied).toEqual([{ digest: "all", include_risky: true }]);
  await expect(page.getByRole("status")).toHaveText("wrote 2 files, kept 1 of yours");
  await expect(page.getByRole("button", { name: "Pull changes…" })).toBeVisible();
});

test("a pull with only risky files writes nothing until they are ticked", async ({ page }) => {
  await mockApi(page);
  const entry = { path: ".envrc", change: "new", size: 9, executable: false, risky: "direnv" };
  await page.route(
    (url) => url.pathname === "/api/envs/web/pull",
    (route) =>
      route.fulfill({
        json: {
          plans: [
            {
              dir: "/d",
              repo: null,
              entries: [entry],
              unchanged: 0,
              yours: 0,
              deleted: [],
              refused: [],
              unread: null,
              based: true,
              head_moved: null,
              digest: "x",
            },
          ],
          digest: "x",
        } satisfies PullPlans,
      }),
  );
  await open(page);
  await page.getByRole("button", { name: /^web/ }).click();
  await page.getByRole("button", { name: "Pull changes…" }).click();

  const write = page.getByRole("button", { name: "Write to folder" });
  await expect(write).toBeDisabled();
  await page.getByRole("checkbox", { name: "also write risky files" }).check();
  await expect(write).toBeEnabled();
  await page.getByRole("button", { name: "Cancel" }).click();
  await expect(write).toHaveCount(0);
});

test("a stopped env greys pull and self-test, saying why", async ({ page }) => {
  await mockApi(page);
  await page.route(
    (url) => url.pathname === "/api/envs/web",
    (route) => route.fulfill({ json: { ...fixture("env"), dev: "stopped" } }),
  );
  await open(page);
  await page.getByRole("button", { name: /^web/ }).click();

  for (const name of ["Pull changes…", "Self-test"]) {
    const button = page.getByRole("button", { name });
    await expect(button).toBeDisabled();
    await expect(button).toHaveAttribute("title", "start the env first");
  }
});

test("an env that pulls when it stops says so, and its stop says what the pull did", async ({
  page,
}) => {
  await mockApi(page);
  const last = "pulled 2 file(s) from `web` into ~/dev/web";
  const now =
    "pulled 3 file(s) from `web` into ~/dev/web; 1 left for you: `umpio up -e web`, then " +
    "`umpio pull -e web` reviews";
  await page.route(
    (url) => url.pathname === "/api/envs/web",
    (route) =>
      route.fulfill({
        json: {
          ...fixture("env"),
          pull_on_stop: true,
          last_pull: { at: "2026-11-20T10:00:00Z", line: last, incomplete: false },
        },
      }),
  );
  await page.route(
    (url) => url.pathname === "/api/envs/web/down",
    (route) =>
      route.fulfill({
        json: { pull: { at: "2026-11-20T11:00:00Z", line: now, incomplete: true } },
      }),
  );
  await open(page);
  await page.getByRole("button", { name: /^web/ }).click();

  await expect(
    page.getByText(/pulls when it stops: what the env changed is written/),
  ).toBeVisible();
  await expect(page.getByText(command("umpio pull --on-stop off -e web"))).toBeVisible();
  await expect(page.getByText(`last pull at a stop: ${last}`)).toBeVisible();

  // Something left to review is said as a problem, in the pull's own words.
  await page.getByRole("button", { name: "Stop", exact: true }).click();
  const status = page.getByRole("status");
  await expect(status).toHaveText(now);
  await expect(status).toHaveClass(/error/);
});

test("an env that doesn't pull when it stops shows no pull of its own", async ({ page }) => {
  await mockApi(page);
  await open(page);
  await page.getByRole("button", { name: /^web/ }).click();
  await expect(page.getByText("copied in: the sandbox never writes here")).toBeVisible();
  await expect(page.getByText(/pulls when it stops/)).toHaveCount(0);
  await expect(page.getByText(/last pull at a stop/)).toHaveCount(0);
});

test("a mounted folder is said as the env's own, with nothing to pull", async ({ page }) => {
  const overview = fixture("overview");
  const web = { ...overview.envs[0], mount: "mounted" };
  await mockApi(page, [
    { method: "GET", path: /^\/api\/overview$/, body: () => ({ ...overview, envs: [web] }) },
  ]);
  await open(page);
  await page.getByRole("button", { name: /^web/ }).click();
  await expect(
    page.getByText("mounted at /workspace: the env reads and writes this folder"),
  ).toBeVisible();
  await expect(page.getByText("mount: mounted")).toBeVisible();
  await expect(page.getByText("copied in: the sandbox never writes here")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Pull changes…" })).toHaveCount(0);
});

test("the self-test report lists each check, a failure flagged", async ({ page }) => {
  await mockApi(page);
  await page.route(
    (url) => url.pathname === "/api/envs/web/selftest",
    (route) =>
      route.fulfill({
        json: {
          ok: false,
          checks: [
            { name: "egress", ok: true, detail: "example.com refused" },
            { name: "metadata", ok: false, detail: "169.254.169.254 answered" },
          ],
        } satisfies SelftestReport,
      }),
  );
  await open(page);
  await page.getByRole("button", { name: /^web/ }).click();
  await page.getByRole("button", { name: "Self-test" }).click();

  await expect(page.getByRole("status")).toHaveText("isolation self-test FAILED");
  const checks = page.locator("ul.checks li");
  await expect(checks.filter({ hasText: "egress" })).toContainText("ok");
  const failed = checks.filter({ hasText: "metadata" });
  await expect(failed).toContainText("FAIL");
  await expect(failed).toContainText("169.254.169.254 answered");
});

test("a rule of yours is revoked by its button or its menu", async ({ page }) => {
  await mockApi(page);
  const env = fixture("env");
  const mine = { origin: "user", access: "read" } as const;
  await page.route(
    (url) => url.pathname === "/api/envs/web",
    (route) =>
      route.fulfill({
        json: {
          ...env,
          rules: [
            { ...mine, id: "u1", host: "api.example.com" },
            { ...mine, id: "u2", host: "cdn.example.com" },
            ...env.rules,
          ],
        },
      }),
  );
  const deleted: string[] = [];
  await page.route(
    (url) => url.pathname.startsWith("/api/envs/web/rules/"),
    (route, req) => {
      deleted.push(`${req.method()} ${new URL(req.url()).pathname}`);
      return route.fulfill({ json: 1 });
    },
  );
  await open(page);
  await page.getByRole("button", { name: /^web/ }).click();
  // The env panel counts them; the rules view lists every one.
  await expect(page.getByText("2 of yours")).toBeVisible();
  await page.getByRole("button", { name: "Show rules" }).click();

  await page.getByRole("button", { name: "revoke api.example.com" }).click();
  await expect.poll(() => deleted).toEqual(["DELETE /api/envs/web/rules/u1"]);
  await expect(page.getByRole("status")).toHaveText("revoked api.example.com");

  await page.getByRole("row").filter({ hasText: "cdn.example.com" }).click({ button: "right" });
  await page.getByRole("menuitem", { name: "Revoke" }).click();
  await expect.poll(() => deleted).toHaveLength(2);
  expect(deleted[1]).toBe("DELETE /api/envs/web/rules/u2");

  // A preset's rule is listed under its origin, with nothing to edit or revoke.
  await expect(page.getByRole("region", { name: "preset:debian" })).toBeVisible();
  const preset = page.getByRole("row").filter({ hasText: "deb.debian.org" }).first();
  await expect(preset.getByRole("button")).toHaveCount(0);
  await preset.click({ button: "right" });
  await expect(page.getByRole("menuitem", { name: /Revoke/ })).toBeDisabled();
  await page.keyboard.press("Escape");
  // Its row shows it in the panel, as it is.
  await preset.click();
  await expect(page.getByText("From preset:debian: umpio's own data")).toBeVisible();
  await expect(page.getByRole("button", { name: "Save", exact: true })).toHaveCount(0);
  // Its egress, and back to it: by the button, and by Escape.
  await page.getByRole("button", { name: "Show its egress" }).click();
  await expect(page.getByRole("heading", { name: "deb.debian.org" })).toBeVisible();
  await page.getByRole("button", { name: "Back to the rule" }).click();
  await expect(page.getByText("From preset:debian: umpio's own data")).toBeVisible();
  await page.getByRole("button", { name: "Show its egress" }).click();
  await page.keyboard.press("Escape");
  await expect(page.getByText("From preset:debian: umpio's own data")).toBeVisible();
});

test("attempts alike are one row, newest first, wrapped and expandable", async ({ page }) => {
  await mockApi(page);
  const [blocked] = fixture("egress");
  const long = "/.well-known/oauth-protected-resource/mcp/with/a/rather/long/path";
  const ev = (status: number, ts: string, path: string) => ({
    seq: 1,
    run: "a",
    ts,
    source: null,
    env: "web",
    kind: "http" as const,
    verdict: "allow" as const,
    method: "GET",
    host: "example.com",
    path,
    status,
    message: status === 502 ? "could not connect to example.com:443" : undefined,
  });
  const now = Date.now();
  const at = (minAgo: number) => new Date(now - minAgo * 60_000).toISOString();
  await page.route(
    (url) => url.pathname === "/api/envs/web/events",
    (route) =>
      route.fulfill({
        // Out of order on purpose: the rows sort newest first whatever order they come in.
        json: [
          ev(200, at(52), "/<b>raw</b>"),
          ev(502, at(50), long),
          ev(200, at(6), `${long}?poll=2`),
          ev(502, at(51), long),
          ev(200, at(5), `${long}?poll=3`),
        ],
      }),
  );
  await open(page);
  await page.getByRole("button", { name: /^web/ }).click();
  await page.getByRole("row", { name: new RegExp(blocked.host.replace(".", "\\.")) }).click();

  const rows = page.locator(".attempt");
  await expect(rows).toHaveCount(3);
  await expect(rows.nth(0)).toContainText(`GET ${long} 2×`);
  await expect(rows.nth(1)).toContainText("502");
  // Sandbox-written paths are text, never markup.
  await expect(rows.nth(2)).toContainText("GET /<b>raw</b>");

  await rows.nth(1).click();
  await expect(rows.nth(1)).toHaveAttribute("aria-expanded", "true");
  await expect(page.getByText("could not connect to example.com:443")).toBeVisible();
});

test("a host with a rule of yours offers it to edit, not a second allow", async ({ page }) => {
  await mockApi(page);
  const env = fixture("env");
  const mine = { id: "u1", origin: "user", host: "example.com", access: "read" } as const;
  await page.route(
    (url) => url.pathname === "/api/envs/web",
    (route) => route.fulfill({ json: { ...env, rules: [mine, ...env.rules] } }),
  );
  await open(page);
  await page.getByRole("button", { name: /^web/ }).click();
  await page.getByRole("row", { name: /example\.com/ }).click();

  await expect(page.getByText("your rule", { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Allow", exact: true })).toHaveCount(0);
  await page.getByRole("button", { name: "Add another rule" }).click();
  await expect(page.getByRole("button", { name: "Allow", exact: true })).toBeVisible();

  await page.getByRole("button", { name: "Edit", exact: true }).click();
  await expect(page.getByRole("button", { name: "Save", exact: true })).toBeDisabled();
  // Cancel, and Escape, go back to the host it was opened from.
  await page.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(page.getByText("your rule", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Edit", exact: true }).click();
  await page.keyboard.press("Escape");
  await expect(page.getByText("your rule", { exact: true })).toBeVisible();
});

test("a rule is added for any host from the rules list", async ({ page }) => {
  const writes = await mockApi(page);
  await open(page);
  await page.getByRole("button", { name: /^web/ }).click();
  await page.getByRole("button", { name: "Add rule" }).first().click();

  await expect(page.getByRole("heading", { name: "new rule" })).toBeVisible();
  const allow = page.getByRole("button", { name: "Allow", exact: true });
  await expect(allow).toBeDisabled();
  await page.getByRole("textbox", { name: "host", exact: true }).fill("kb.example");
  await page.getByRole("switch", { name: "allow private address" }).click();
  await allow.click();
  await page.getByRole("alertdialog").getByRole("button", { name: "Allow", exact: true }).click();

  await expect.poll(() => writes.length).toBe(2);
  expect(writes[1]).toMatchObject({
    method: "POST",
    path: "/api/envs/web/rules",
    body: { rule: { host: "kb.example", access: "read", allow_private: true }, force: true },
  });
  // Saved: back to the env.
  await expect(page.getByRole("heading", { name: "new rule" })).toBeHidden();
});

test("a name on a private address gets the private switch on, and Allow asks first", async ({
  page,
}) => {
  const writes = await mockApi(page);
  await page.route(
    (url) => url.pathname === "/api/resolve",
    (route) => route.fulfill({ json: { private: ["10.10.0.8"], never: false } }),
  );
  await open(page);
  await page.getByRole("button", { name: /^web/ }).click();
  await page.getByRole("button", { name: "Add rule" }).first().click();
  await page.getByRole("textbox", { name: "host", exact: true }).fill("kb.example");

  const private_ = page.getByRole("switch", { name: "allow private address" });
  await expect(private_).toHaveAttribute("aria-checked", "true");
  await expect(page.getByText("resolves to 10.10.0.8, a private address")).toBeVisible();
  await page.getByRole("button", { name: "Allow", exact: true }).click();
  const ask = page.getByRole("alertdialog");
  await expect(ask).toContainText("reach its private address 10.10.0.8");

  // Without it: saved as a plain rule.
  await ask.getByRole("button", { name: "Allow without private" }).click();
  await expect.poll(() => writes.length).toBe(2);
  const rule = (writes[1].body as { rule: { host: string; allow_private?: boolean } }).rule;
  expect(rule.host).toBe("kb.example");
  expect(rule.allow_private).toBeUndefined();
});

test("a rule of yours is edited in place, its expiry and hidden fields kept", async ({ page }) => {
  await mockApi(page);
  const env = fixture("env");
  const expires = new Date(Date.now() + 38 * 60_000).toISOString();
  const mine = {
    id: "u1",
    origin: "user",
    host: "api.example.com",
    access: "read",
    paths: ["/v1/**"],
    expires,
    idle: "2h",
  } as const;
  await page.route(
    (url) => url.pathname === "/api/envs/web",
    (route) => route.fulfill({ json: { ...env, rules: [mine, ...env.rules] } }),
  );
  const puts: { path: string; body: { rule: Record<string, unknown>; force: boolean } }[] = [];
  await page.route(
    (url) => url.pathname === "/api/envs/web/rules/u1",
    (route, req) => {
      const body = req.postDataJSON() as { rule: Record<string, unknown>; force: boolean };
      puts.push({ path: new URL(req.url()).pathname, body });
      return body.force
        ? route.fulfill({ json: { ...body.rule, id: "u2" } })
        : route.fulfill({ status: 409, json: { error: "risks", risks: ["write to a forge"] } });
    },
  );
  await open(page);
  await page.getByRole("button", { name: /^web/ }).click();
  await page.getByRole("button", { name: "rules", exact: true }).click();
  await expect(page.getByText("read-only, /v1/**")).toBeVisible();

  // Escape leaves the form with nothing written.
  await page.getByRole("button", { name: "edit api.example.com" }).click();
  await expect(page.getByRole("heading", { name: "api.example.com" })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("heading", { name: "api.example.com" })).toBeHidden();
  expect(puts).toHaveLength(0);

  await page.getByRole("button", { name: "edit api.example.com" }).click();
  await expect(page.getByRole("combobox", { name: "paths" })).toHaveValue("/v1/**");
  await expect(
    page.getByRole("group", { name: "for" }).getByRole("button", { name: "keep" }),
  ).toHaveAttribute("aria-pressed", "true");
  // Nothing changed yet: nothing to save.
  await expect(page.getByRole("button", { name: "Save", exact: true })).toBeDisabled();
  await page.getByRole("button", { name: "write", exact: true }).click();
  await page.getByRole("button", { name: "Save", exact: true }).click();
  await expect(page.getByText("write to a forge")).toBeVisible();
  await page.getByRole("button", { name: "Save anyway" }).click();

  await expect.poll(() => puts.length).toBe(2);
  expect(puts[1].body.force).toBe(true);
  expect(puts[1].body.rule).toMatchObject({
    host: "api.example.com",
    access: "write",
    paths: ["/v1/**"],
    expires,
    idle: "2h",
  });
  expect(puts[1].body.rule.id).toBeUndefined();
});

test("the vault's unlock, reload and lock each report what came of them", async ({ page }) => {
  await mockApi(page);
  const reloaded = {
    read: 3,
    changed: 1,
    failed: ["op://Dev/billing/key: not found"],
    expires: {},
  } satisfies Reloaded;
  await page.route(
    (url) => /^\/api\/vault\/(unlock|lock|reload)$/.test(url.pathname),
    (route, req) =>
      route.fulfill({ json: req.url().endsWith("/reload") ? reloaded : { ok: true } }),
  );
  await open(page);
  await page.getByRole("button", { name: "no secrets in use" }).click();
  const status = page.getByRole("status");

  await page.getByRole("button", { name: "Reload" }).click();
  await expect(status).toHaveText("read 3: 1 changed; not read: op://Dev/billing/key: not found");
  await expect(status).toHaveClass(/error/);

  await page.getByRole("button", { name: "Unlock", exact: true }).click();
  await expect(status).toHaveText("vault unlocked");
  await expect(status).not.toHaveClass(/error/);

  await page.getByRole("button", { name: "Lock", exact: true }).click();
  await expect(status).toHaveText("vault locked; credentialed hosts now get 403");

  // The env list's vault menu does the same.
  await page.getByRole("button", { name: "no secrets in use" }).click({ button: "right" });
  await expect(page.getByRole("menuitem", { name: /Read secrets again/ })).toBeDisabled();
});

test("the env row's menu starts, stops and copies, a denied clipboard said", async ({ page }) => {
  await page.addInitScript(() => {
    Object.defineProperty(navigator, "clipboard", {
      value: { writeText: () => Promise.reject(new Error("denied")) },
    });
  });
  await mockApi(page);
  const actions: string[] = [];
  await page.route(
    (url) => /^\/api\/envs\/web\/(up|down|open)$/.test(url.pathname),
    (route, req) => {
      actions.push(new URL(req.url()).pathname);
      return route.fulfill({ json: {} });
    },
  );
  await open(page);
  const row = page.getByRole("button", { name: /^web/ });

  await row.click({ button: "right" });
  await expect(page.getByRole("menuitem", { name: /^Start/ })).toBeDisabled();
  await page.getByRole("menuitem", { name: /^Stop/ }).click();
  await expect(page.getByRole("status")).toHaveText("web stopped");
  expect(actions).toEqual(["/api/envs/web/down"]);

  await row.click({ button: "right" });
  await page.getByRole("menuitem", { name: "Open egress for 1 h" }).click();
  await expect.poll(() => actions).toContain("/api/envs/web/open");

  await row.click({ button: "right" });
  await page.getByRole("menuitem", { name: "Copy shell command" }).click();
  await expect(page.getByRole("status")).toHaveText(/denied the clipboard.*umpio shell -e web/);
});

test("a request card's menu approves for an hour, rejects, or opens it", async ({ page }) => {
  await mockApi(page);
  const created = new Date().toISOString();
  const request = { id: 3, host: "a.example", access: "read", reason: "docs", status: "pending" };
  await page.route(
    (url) => url.pathname === "/api/envs/web/requests",
    (route) => route.fulfill({ json: [{ ...request, created }] }),
  );
  const sent: { path: string; body: unknown }[] = [];
  await page.route(
    (url) => /^\/api\/envs\/web\/requests\/3\/(approve|reject)$/.test(url.pathname),
    (route, req) => {
      sent.push({ path: new URL(req.url()).pathname, body: req.postDataJSON() });
      return route.fulfill({ json: { host: "a.example", access: "read" } });
    },
  );
  await open(page);
  await page.getByRole("button", { name: /^web/ }).click();
  const card = page.getByRole("listitem").filter({ hasText: "a.example" });

  await card.click({ button: "right" });
  await page.getByRole("menuitem", { name: "Review…" }).click();
  await expect(page.getByText("access request #3")).toBeVisible();

  await card.click({ button: "right" });
  await page.getByRole("menuitem", { name: /^Approve/ }).click();
  await expect.poll(() => sent).toHaveLength(1);
  expect(sent[0]).toMatchObject({
    path: "/api/envs/web/requests/3/approve",
    body: { created, ttl: "60m" },
  });

  await card.click({ button: "right" });
  await page.getByRole("menuitem", { name: "Reject" }).click();
  await expect.poll(() => sent.map((s) => s.path)).toContain("/api/envs/web/requests/3/reject");
});

test("the new-env dialog says why it can't create yet", async ({ page }) => {
  await mockApi(page);
  await open(page);
  await page.getByRole("button", { name: "New env" }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByText("pick a folder")).toBeVisible();
  await page.getByPlaceholder("~/dev/my-project").press("Enter");
  await expect(page.getByRole("status")).toHaveText("pick a folder");
});

/** A pending write request for api.example.com, listed as the env's only one. */
async function oneRequest(page: Page, id: number): Promise<void> {
  const request = {
    id,
    host: "api.example.com",
    access: "write",
    reason: "post the results",
    status: "pending",
    created: new Date().toISOString(),
  };
  await page.route(
    (url) => url.pathname === "/api/envs/web/requests",
    (route) => route.fulfill({ json: [request] }),
  );
  await open(page);
  await page.getByRole("button", { name: /^web/ }).click();
  await page.getByRole("button", { name: /access to api\.example\.com/ }).click();
}

const approvals = (writes: { path: string }[]) => writes.filter((w) => w.path.endsWith("/approve"));

/** The status bar, beside a request's own check. */
const statusBar = (page: Page) => page.locator("span[role=status]");

test("a request umpio refuses shows why and can't be approved", async ({ page }) => {
  const refused =
    "api.example.com is refused by a [[deny]] rule (no uploads): approving request #20 would open nothing; reject it, or remove the deny first";
  const writes = await mockApi(page, [
    {
      method: "POST",
      path: /^\/api\/envs\/web\/requests\/20\/risks$/,
      status: () => 400,
      body: () => ({ error: refused }),
    },
  ]);
  await oneRequest(page, 20);
  await expect(page.getByText(refused)).toBeVisible();
  const approve = page.getByRole("button", { name: "Approve", exact: true });
  await expect(approve).toBeDisabled();
  await approve.click({ force: true });
  expect(approvals(writes)).toEqual([]);
});

test("a check that couldn't run blocks approving until it runs again", async ({ page }) => {
  let unreachable = true;
  const writes = await mockApi(page, [
    {
      method: "POST",
      path: /^\/api\/envs\/web\/requests\/22\/risks$/,
      abort: () => unreachable,
      body: () => [],
    },
  ]);
  await oneRequest(page, 22);
  await expect(page.getByText(/Couldn't check what approving it risks/)).toBeVisible();
  const approve = page.getByRole("button", { name: "Approve", exact: true });
  await expect(approve).toBeDisabled();
  await approve.click({ force: true });
  expect(approvals(writes)).toEqual([]);

  unreachable = false;
  await page.getByRole("button", { name: "Check again" }).click();
  await expect(page.getByText(/Couldn't check/)).toHaveCount(0);
  await expect(approve).toBeEnabled();
  expect(approvals(writes)).toEqual([]);
});

test("a check still running keeps Approve off", async ({ page }) => {
  const writes = await mockApi(page, [
    { method: "POST", path: /^\/api\/envs\/web\/requests\/23\/risks$/, hang: true, body: () => [] },
  ]);
  await oneRequest(page, 23);
  await expect(page.locator(".check[aria-busy=true]")).toHaveCount(1);
  const approve = page.getByRole("button", { name: "Approve", exact: true });
  await expect(approve).toBeDisabled();
  await page.waitForTimeout(500);
  await expect(approve).toBeDisabled();
  await approve.click({ force: true });
  expect(approvals(writes)).toEqual([]);
});

test("an answer to an earlier choice never enables Approve", async ({ page }) => {
  const writes = await mockApi(page);
  const refused = "read-only is refused here";
  let release = () => {};
  const late = new Promise<void>((done) => (release = done));
  let [asked, answered] = [false, false];
  await page.route(
    (url) => url.pathname === "/api/envs/web/requests/24/risks",
    async (route, req) => {
      const { narrow } = req.postDataJSON() as { narrow?: { read?: boolean } };
      if (narrow?.read) return route.fulfill({ status: 400, json: { error: refused } });
      // The check of the choice as it opened answers last, with nothing to confirm.
      asked = true;
      await late;
      await route.fulfill({ json: [] });
      answered = true;
    },
  );
  await oneRequest(page, 24);
  await expect.poll(() => asked).toBe(true);
  await page
    .getByRole("group", { name: "grant" })
    .getByRole("button", { name: "read-only" })
    .click();
  await expect(page.getByText(refused)).toBeVisible();
  release();
  await expect.poll(() => answered).toBe(true);
  await page.waitForTimeout(200);
  await expect(page.getByText(refused)).toBeVisible();
  await expect(page.getByRole("button", { name: "Approve", exact: true })).toBeDisabled();
  expect(approvals(writes)).toEqual([]);
});

test("approving a batch never confirms risks: one with risks stays ticked to review", async ({
  page,
}) => {
  const created = new Date().toISOString();
  const pending = (id: number, host: string) => ({
    id,
    host,
    access: "write",
    reason: "r",
    status: "pending",
    created,
  });
  const writes = await mockApi(page, [
    {
      method: "GET",
      path: /^\/api\/envs\/web\/requests$/,
      body: () => [pending(3, "upload.example"), pending(4, "api.example.com")],
    },
    {
      method: "POST",
      path: /^\/api\/envs\/web\/requests\/\d+\/approve$/,
      status: (req) => (req.url().includes("/3/") ? 409 : 200),
      body: (req) =>
        req.url().includes("/3/")
          ? { error: "confirm risks", risks: ["write access lets code upload data"] }
          : { host: "api.example.com", access: "write" },
    },
  ]);
  await open(page);
  await page.getByRole("button", { name: /^web/ }).click();
  await page.getByRole("checkbox", { name: "select all" }).check();
  await page.getByRole("button", { name: "Approve 2" }).click();

  await expect(statusBar(page)).toHaveText("approved 1; #3 need review one by one");
  const sent = approvals(writes) as { path: string; body: { force?: boolean } }[];
  expect(sent.map((w) => w.path)).toEqual([
    "/api/envs/web/requests/3/approve",
    "/api/envs/web/requests/4/approve",
  ]);
  expect(sent.every((w) => !w.body.force)).toBe(true);
  await expect(page.getByRole("checkbox", { name: "select request #3" })).toBeChecked();
  await expect(page.getByRole("checkbox", { name: "select request #4" })).not.toBeChecked();
});

test("a request approved from its menu that has risks opens for review", async ({ page }) => {
  const created = new Date().toISOString();
  const writes = await mockApi(page, [
    {
      method: "GET",
      path: /^\/api\/envs\/web\/requests$/,
      body: () => [
        { id: 3, host: "upload.example", access: "write", reason: "r", status: "pending", created },
      ],
    },
    {
      method: "POST",
      path: /^\/api\/envs\/web\/requests\/3\/approve$/,
      status: () => 409,
      body: () => ({ error: "confirm risks", risks: ["write access lets code upload data"] }),
    },
  ]);
  await open(page);
  await page.getByRole("button", { name: /^web/ }).click();
  await page.getByRole("listitem").filter({ hasText: "upload.example" }).click({ button: "right" });
  await page.getByRole("menuitem", { name: /^Approve/ }).click();

  await expect(page.getByText("access request #3")).toBeVisible();
  await expect(statusBar(page)).toHaveText("#3 has risks to confirm");
  const sent = approvals(writes) as { body: { force?: boolean } }[];
  expect(sent).toHaveLength(1);
  expect(sent[0].body.force).toBeFalsy();
});

test("the command beside a request is the choice made, as umpio approve takes it", async ({
  page,
}) => {
  await mockApi(page);
  await oneRequest(page, 9);
  await page.getByText("as a command").click();
  await expect(page.getByText(command("umpio approve -e web 9 --for 1h"))).toBeVisible();
  await page
    .getByRole("group", { name: "grant" })
    .getByRole("button", { name: "read-only" })
    .click();
  await page.getByRole("textbox", { name: "paths" }).fill("/v1/** /v2/items");
  await page.getByRole("switch", { name: "allow private address" }).click();
  await page.getByRole("combobox", { name: "for" }).selectOption({ label: "1 day" });
  await expect(
    page.getByText(
      command("umpio approve -e web 9 --read --path '/v1/**' --path /v2/items --private --for 1d"),
    ),
  ).toBeVisible();
});

test("every command the UI offers to copy is one umpio's tests parse", async ({ page }) => {
  const created = new Date().toISOString();
  await mockApi(page, [
    // None of its own variables, and a umpio.toml with needs: the commands that add them.
    {
      method: "GET",
      path: /^\/api\/envs\/web$/,
      body: () => ({ ...fixture("env"), variables: [] }),
    },
    {
      method: "GET",
      path: /^\/api\/envs\/web\/project$/,
      body: () => ({
        ...fixture("project"),
        state: "accepted",
        current: [["presets", "npm"]],
        needs: ['[credentials.azure]\ntenant = "…"'],
      }),
    },
    {
      method: "GET",
      path: /^\/api\/envs\/web\/requests$/,
      body: () => [
        {
          id: 5,
          host: "",
          access: "read",
          reason: "the app reads it",
          status: "pending",
          created,
          install: { kind: "var", name: "APP_MODE" },
        },
      ],
    },
  ]);
  const shown = new Set<string>();
  const collect = async () => {
    for (const c of await page.locator("button.cmd code").allTextContents()) shown.add(c);
  };
  await open(page);
  await page.getByRole("button", { name: /^web/ }).click();
  for (const shownFirst of ["umpio open -e web", "umpio project needs -e web"]) {
    await expect(page.getByText(command(shownFirst), { exact: true })).toBeVisible();
  }
  await collect();
  await page.getByRole("button", { name: /the variable APP_MODE/ }).click();
  await expect(page.getByText("variable request #5")).toBeVisible();
  await collect();
  await page.getByRole("button", { name: "no secrets in use" }).click();
  for (const row of [/github/, /claude/]) {
    await page.getByRole("row", { name: row }).first().click();
    await expect(page.getByRole("button", { name: /^umpio / }).first()).toBeVisible();
    await collect();
  }
  expect(shown.size).toBeGreaterThan(10);
  expect([...shown].filter((c) => !known(c))).toEqual([]);
});

// Terminals: a shell in the env, in the dock under its surface, over a socket each.

/** Every terminal socket the page opens: what it sent, and the route that answers it. */
type Sockets = {
  routes: WebSocketRoute[];
  sent: Map<WebSocketRoute, (string | Buffer)[]>;
  closed: Set<WebSocketRoute>;
};

const sockets = (): [Sockets, (ws: WebSocketRoute) => void] => {
  const s: Sockets = { routes: [], sent: new Map(), closed: new Set() };
  return [
    s,
    (ws) => {
      s.routes.push(ws);
      s.sent.set(ws, []);
      ws.onMessage((m) => s.sent.get(ws)?.push(m));
      ws.onClose(() => s.closed.add(ws));
      ws.send(binary(PROMPT));
    },
  ];
};

/** What the page typed into socket `ws`, its input bytes joined. */
const typed = (s: Sockets, ws: WebSocketRoute): string =>
  (s.sent.get(ws) ?? [])
    .filter((m): m is Buffer => typeof m !== "string")
    .map((b) => b.toString())
    .join("");

/** The control messages the page sent on `ws`. */
const controls = (s: Sockets, ws: WebSocketRoute): { resize?: number[]; ack?: number }[] =>
  (s.sent.get(ws) ?? [])
    .filter((m): m is string => typeof m === "string")
    .map((m) => JSON.parse(m) as { resize?: number[]; ack?: number });

const dockKey = async (page: Page): Promise<string> =>
  (await page.evaluate(() => /Mac|iPhone|iPad/.test(navigator.platform)))
    ? "Meta+j"
    : "Control+Backquote";

const dockRegion = (page: Page) => page.getByRole("region", { name: "panel" });
/** The status bar's panel toggle, which opens the panel on its terminal while unchanged. */
const terminalToggle = (page: Page) =>
  page.locator("footer.status").getByRole("button", { name: "panel", exact: true });
/** The dock's tabs, and the button that shows the one named `name`. */
const tabs = (page: Page) => dockRegion(page).getByRole("listitem");
const tab = (page: Page, name: string) =>
  dockRegion(page).getByRole("button", { name, exact: true });

test("a shell opens in the dock, and keys and output cross its socket", async ({ page }) => {
  const [s, terminal] = sockets();
  const writes = await mockApi(page, [], terminal);
  await open(page);
  await terminalToggle(page).click();

  await expect.poll(() => s.routes.length).toBe(1);
  const opened = writes.find((w) => w.path === "/api/envs/web/terminals");
  expect(opened?.body).toMatchObject({ cols: expect.any(Number), rows: expect.any(Number) });
  const ws = s.routes[0];
  await expect(dockRegion(page).locator(".xterm-rows")).toContainText("dev@web:/workspace$");
  await expect(tab(page, "shell")).toHaveAttribute("aria-current", "true");

  // Typed keys go as bytes; what comes back is drawn, then acknowledged for the env's window.
  await page.keyboard.type("ls");
  await page.keyboard.press("Enter");
  await expect.poll(() => typed(s, ws)).toBe("ls\r");
  ws.send(binary("README.md  src\r\n"));
  await expect(dockRegion(page).locator(".xterm-rows")).toContainText("README.md");
  await expect.poll(() => controls(s, ws).filter((c) => c.ack === 16).length).toBe(1);
  // It attaches at its size, and tells the env again as the pane grows.
  const at = new URL(ws.url()).searchParams;
  const rows = Number(at.get("rows"));
  expect(Number(at.get("cols"))).toBeGreaterThan(10);
  const sizes = () => controls(s, ws).flatMap((c) => (c.resize ? [c.resize] : []));
  await page.getByRole("button", { name: "maximise panel" }).click();
  await expect(page.locator("main.center")).toBeHidden();
  await expect.poll(() => sizes().at(-1)?.[1] ?? 0).toBeGreaterThan(rows);
});

test("a terminal keeps Escape, and the dock key closes it", async ({ page }) => {
  const [s, terminal] = sockets();
  await mockApi(page, [], terminal);
  await open(page);
  await page.getByRole("row", { name: /example\.com/ }).click();
  await expect(page.getByRole("heading", { name: "example.com" })).toBeVisible();
  const key = await dockKey(page);
  await page.keyboard.press(key);
  await expect.poll(() => s.routes.length).toBe(1);
  await expect(dockRegion(page).locator(".xterm-rows")).toContainText("dev@web");
  await expect(dockRegion(page).locator(".xterm-helper-textarea")).toBeFocused();

  // Escape is the shell's (vim, less): it goes to the env, and the host stays the subject.
  await page.keyboard.press("Escape");
  await expect.poll(() => typed(s, s.routes[0])).toBe("\u001b");
  await expect(page.getByRole("heading", { name: "example.com" })).toBeVisible();

  // The dock key leaves the shell running and gives the keys back.
  await page.keyboard.press(key);
  await expect(dockRegion(page)).toBeHidden();
  await expect(page.getByRole("row", { name: /example\.com/ })).toBeFocused();
  expect(s.closed.size).toBe(0);
  await expect(terminalToggle(page)).toHaveAttribute("title", /panel \((⌘J|Ctrl\+`)\)/);
});

test("a link the sandbox prints opens nothing", async ({ page }) => {
  const [s, terminal] = sockets();
  await mockApi(page, [], terminal);
  const opened: string[] = [];
  page.on("dialog", (d) => {
    opened.push(`dialog ${d.message()}`);
    void d.dismiss();
  });
  page.on("popup", (p) => opened.push(`popup ${p.url()}`));
  await open(page);
  await terminalToggle(page).click();
  await expect.poll(() => s.routes.length).toBe(1);
  s.routes[0].send(binary("\r\n\u001b]8;;https://evil.example/\u0007open me\u001b]8;;\u0007\r\n"));
  // The renderer draws plain text in the row itself, under the layer that takes the pointer: the
  // link's cells start at the row's left edge. A link is found on hover, then clicked.
  const row = dockRegion(page).locator(".xterm-rows > div", { hasText: "open me" });
  await expect(row).toBeVisible();
  const box = await row.boundingBox();
  const [x, y] = [(box?.x ?? 0) + 12, (box?.y ?? 0) + 6];
  await page.mouse.move(x - 4, y);
  await page.mouse.move(x, y);
  await page.waitForTimeout(200);
  await page.mouse.click(x, y);
  await page.keyboard.down("ControlOrMeta");
  await page.mouse.click(x, y);
  await page.keyboard.up("ControlOrMeta");
  await page.waitForTimeout(300);
  expect(opened).toEqual([]);
});

test("closing a tab ends its socket, and an ended shell keeps its tab", async ({ page }) => {
  const [s, terminal] = sockets();
  await mockApi(page, [], terminal);
  await open(page);
  await terminalToggle(page).click();
  await expect.poll(() => s.routes.length).toBe(1);
  await page.getByRole("button", { name: "new shell", exact: true }).click();
  await expect.poll(() => s.routes.length).toBe(2);
  await expect(tab(page, "shell 2")).toHaveAttribute("aria-current", "true");
  const [first, second] = s.routes;

  await page.getByRole("button", { name: "close shell 2" }).click();
  await expect.poll(() => s.closed.has(second)).toBe(true);
  await expect(tab(page, "shell 2")).toHaveCount(0);

  // The env's shell exits: its tab says so until closed, here with a middle click.
  first.send(JSON.stringify({ exit: 0 }));
  await first.close();
  await expect(tabs(page)).toContainText("exited 0");
  await tabs(page).locator(".pick").click({ button: "middle" });
  await expect(tabs(page)).toHaveCount(0);
  await expect(
    dockRegion(page).getByRole("button", { name: "New shell", exact: true }),
  ).toBeVisible();
});

test("a terminal's menu copies, clears and closes it", async ({ page }) => {
  await page.context().grantPermissions(["clipboard-read", "clipboard-write"]);
  const [s, terminal] = sockets();
  await mockApi(page, [], terminal);
  await open(page);
  await terminalToggle(page).click();
  await expect.poll(() => s.routes.length).toBe(1);
  const rows = dockRegion(page).locator(".xterm-rows");
  await expect(rows).toContainText("dev@web");
  const menu = page.getByRole("menu");
  const openMenu = () => dockRegion(page).locator(".xterm-screen").click({ button: "right" });

  // Nothing selected: Copy is greyed with the reason.
  await openMenu();
  await expect(menu).toContainText("shell · web");
  await expect(menu.getByRole("menuitem", { name: /Copy/ })).toBeDisabled();
  await expect(menu.getByRole("menuitem", { name: /Copy/ })).toContainText("select text first");
  await page.keyboard.press("Escape");

  // A word selected (a double click on the prompt) is copied; what it says never shows.
  const prompt = await rows.locator("> div").first().boundingBox();
  await page.mouse.dblclick((prompt?.x ?? 0) + 20, (prompt?.y ?? 0) + 6);
  await openMenu();
  await menu.getByRole("menuitem", { name: /Copy/ }).click();
  await expect(page.getByRole("status")).toHaveText("copied the selection");
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe("dev@web:/workspace$");

  // Clear takes what was printed away.
  s.routes[0].send(binary("line-one\r\nline-two\r\n"));
  await expect(rows).toContainText("line-one");
  await openMenu();
  await menu.getByRole("menuitem", { name: "Clear" }).click();
  await expect(rows).not.toContainText("line-one");

  await openMenu();
  await menu.getByRole("menuitem", { name: "Close" }).click();
  await expect.poll(() => s.closed.size).toBe(1);
  await expect(tabs(page)).toHaveCount(0);
});

test("a shell's tab says how it ended, or offers it back from another tab", async ({ page }) => {
  const [s, terminal] = sockets();
  await mockApi(page, [], terminal);
  await open(page);
  await terminalToggle(page).click();
  await expect.poll(() => s.routes.length).toBe(1);
  for (const n of [2, 3]) {
    await page.getByRole("button", { name: "new shell", exact: true }).click();
    await expect.poll(() => s.routes.length).toBe(n);
  }
  const [cut, exited, elsewhere] = s.routes;

  cut.send(JSON.stringify({ error: "the env sent more than its terminal took" }));
  await cut.close();
  await expect(tabs(page).first()).toContainText("the env sent more than its terminal took");
  exited.send(JSON.stringify({ exit: 3 }));
  await exited.close();
  await expect(tabs(page).nth(1).locator(".end")).toHaveText("exited 3");
  // Another tab took it: this one offers it back, which attaches again.
  elsewhere.send(JSON.stringify({ detached: "elsewhere" }));
  await elsewhere.close();
  await expect(dockRegion(page)).toContainText("shell 3 is shown in another tab");
  await dockRegion(page).getByRole("button", { name: "Show it here" }).click();
  await expect.poll(() => s.routes.length).toBe(4);
  await expect(dockRegion(page)).not.toContainText("shown in another tab");
});

test("a paste goes in messages of at most 64 KiB, joined as it was", async ({ page }) => {
  const [s, terminal] = sockets();
  await mockApi(page, [], terminal);
  await open(page);
  await terminalToggle(page).click();
  await expect.poll(() => s.routes.length).toBe(1);
  const ws = s.routes[0];
  // umpio ends a socket that sends more than 1 MiB at once.
  const paste = "x".repeat(200 * 1024);
  await dockRegion(page)
    .locator(".xterm-helper-textarea")
    .evaluate((area, text) => {
      const data = new DataTransfer();
      data.setData("text/plain", text);
      area.dispatchEvent(new ClipboardEvent("paste", { clipboardData: data, bubbles: true }));
    }, paste);
  await expect.poll(() => typed(s, ws).length).toBe(paste.length);
  expect(typed(s, ws)).toBe(paste);
  const sizes = (s.sent.get(ws) ?? []).filter((m) => typeof m !== "string").map((m) => m.length);
  expect(sizes.length).toBe(4);
  expect(Math.max(...sizes)).toBeLessThanOrEqual(64 * 1024);
});

test("a shell keeps running while another env is shown, and its tab is its env's", async ({
  page,
}) => {
  const [s, terminal] = sockets();
  const overview = fixture("overview");
  const api = { ...overview.envs[0], name: "api", dir: "/home/me/dev/api" };
  const writes = await mockApi(
    page,
    [
      {
        method: "GET",
        path: /^\/api\/overview$/,
        body: () => ({ ...overview, envs: [...overview.envs, api] }),
      },
      { method: "GET", path: /^\/api\/envs\/api$/, body: () => fixture("env") },
      { method: "GET", path: /^\/api\/envs\/api\/(egress|requests)$/, body: () => [] },
      { method: "GET", path: /^\/api\/envs\/api\/project$/, body: () => fixture("project") },
    ],
    terminal,
  );
  await open(page);
  await terminalToggle(page).click();
  await expect.poll(() => s.routes.length).toBe(1);
  await expect(dockRegion(page).locator(".xterm-rows")).toContainText("dev@web");

  await page.getByRole("button", { name: /^api/ }).click();
  await expect(page.locator("main h1")).toHaveText("api");
  await expect(tabs(page)).toHaveCount(0);
  await expect(
    dockRegion(page).getByRole("button", { name: "New shell", exact: true }),
  ).toBeVisible();

  await page.getByRole("button", { name: /^web/ }).click();
  await expect(tab(page, "shell")).toHaveAttribute("aria-current", "true");
  await expect(dockRegion(page).locator(".xterm-rows")).toContainText("dev@web");
  expect(s.closed.size).toBe(0);
  expect(s.routes.length).toBe(1);
  expect(writes.filter((w) => w.path === "/api/envs/web/terminals").length).toBe(1);
});

test("a shell starting shows as its tab, never as an empty dock", async ({ page }) => {
  await mockApi(page, [
    { method: "POST", path: /^\/api\/envs\/web\/terminals$/, body: () => null, hang: true },
  ]);
  await open(page);
  await terminalToggle(page).click();
  await expect(tab(page, "shell")).toBeVisible();
  await expect(
    dockRegion(page).getByRole("button", { name: "New shell", exact: true }),
  ).toHaveCount(0);
});

test("an env that isn't running offers the command that starts it", async ({ page }) => {
  const overview = fixture("overview");
  const writes = await mockApi(page, [
    {
      method: "GET",
      path: /^\/api\/overview$/,
      body: () => ({ ...overview, envs: overview.envs.map((e) => ({ ...e, dev: "stopped" })) }),
    },
  ]);
  await open(page);
  await terminalToggle(page).click();
  await expect(dockRegion(page)).toContainText("env web is not running");
  await expect(dockRegion(page).getByRole("button", { name: /umpio up -e web/ })).toBeVisible();
  await expect(dockRegion(page).getByRole("button", { name: /new shell/i })).toHaveCount(0);
  expect(writes.filter((w) => w.path.endsWith("/terminals"))).toEqual([]);
});

test("a terminal umpio refuses says why in the status bar", async ({ page }) => {
  const why = "env `web` has an older umpio's helper: `umpio up -e web` updates it";
  await mockApi(page, [
    {
      method: "POST",
      path: /^\/api\/envs\/web\/terminals$/,
      body: () => ({ error: why }),
      status: () => 400,
    },
  ]);
  await open(page);
  await terminalToggle(page).click();
  await expect(page.getByRole("status")).toHaveText(why);
  await expect(tabs(page)).toHaveCount(0);
});

test("a dropped socket reconnects, and a reload shows the env's shells again", async ({ page }) => {
  const [s, terminal] = sockets();
  const held = { id: "kept", n: 1, busy: true, viewed: false, exited: null };
  const writes = await mockApi(
    page,
    [{ method: "GET", path: /^\/api\/envs\/web\/terminals$/, body: () => [held] }],
    terminal,
  );
  await open(page);
  // The env holds a shell this page never opened: it is a tab, attached without a new one.
  await expect.poll(() => s.routes.length).toBe(1);
  expect(new URL(s.routes[0].url()).pathname).toBe("/api/envs/web/terminals/kept");
  await terminalToggle(page).click();
  await expect(tab(page, "shell")).toBeVisible();
  // Dropped without a word: it says so, and attaches again.
  await s.routes[0].close();
  await expect(tabs(page).first()).toContainText("reconnecting");
  await expect.poll(() => s.routes.length).toBe(2);
  await expect(tabs(page).first()).not.toContainText("reconnecting");
  await page.reload();
  await expect.poll(() => s.routes.length).toBe(3);
  await expect(tab(page, "shell")).toBeVisible();
  expect(writes.filter((w) => w.method === "POST" && w.path.endsWith("/terminals"))).toEqual([]);
});

test("the panel opened before the env's shells are listed shows one, starting none", async ({
  page,
}) => {
  const [s, terminal] = sockets();
  const held = { id: "kept", n: 1, busy: false, viewed: false, exited: null };
  let list = (): void => {};
  const listed = new Promise<void>((done) => (list = done));
  const writes = await mockApi(
    page,
    [{ method: "GET", path: /^\/api\/envs\/web\/terminals$/, body: () => [held], wait: listed }],
    terminal,
  );
  await open(page);
  await terminalToggle(page).click();
  list();
  await expect.poll(() => s.routes.length).toBe(1);
  expect(new URL(s.routes[0].url()).pathname).toBe("/api/envs/web/terminals/kept");
  await expect(tabs(page)).toHaveCount(1);
  expect(writes.filter((w) => w.method === "POST" && w.path.endsWith("/terminals"))).toEqual([]);
});

test("closing a shell something runs in asks first", async ({ page }) => {
  const [s, terminal] = sockets();
  const writes = await mockApi(
    page,
    [
      {
        method: "GET",
        path: /^\/api\/envs\/web\/terminals$/,
        body: () => [{ id: "t1", n: 1, busy: true, viewed: false, exited: null }],
      },
    ],
    terminal,
  );
  await open(page);
  await terminalToggle(page).click();
  await expect(tab(page, "shell")).toBeVisible();
  await dockRegion(page).getByRole("button", { name: "close shell" }).click();
  const ask = page.getByRole("dialog", { name: "Close shell?" });
  await expect(ask).toContainText("closing ends that too");
  await ask.getByRole("button", { name: "Keep it" }).click();
  await expect(ask).toBeHidden();
  await expect(tabs(page)).toHaveCount(1);
  await dockRegion(page).getByRole("button", { name: "close shell" }).click();
  await ask.getByRole("button", { name: "Close it" }).click();
  await expect(tabs(page)).toHaveCount(0);
  await expect
    .poll(() => writes.filter((w) => w.method === "DELETE").map((w) => w.path))
    .toEqual(["/api/envs/web/terminals/t1"]);
  expect(s.routes.length).toBe(1);
});

test("a shell another tab shows comes back as a tab, taken only when asked", async ({ page }) => {
  const [s, terminal] = sockets();
  const held = { id: "theirs", n: 1, busy: false, viewed: true, exited: null };
  await mockApi(
    page,
    [{ method: "GET", path: /^\/api\/envs\/web\/terminals$/, body: () => [held] }],
    terminal,
  );
  await open(page);
  await terminalToggle(page).click();
  await expect(tabs(page).first()).toContainText("in another tab");
  await expect(dockRegion(page)).toContainText("shell is shown in another tab");
  expect(s.routes.length).toBe(0);
  await dockRegion(page).getByRole("button", { name: "Show it here" }).click();
  await expect.poll(() => s.routes.length).toBe(1);
  await expect(tabs(page).first()).not.toContainText("in another tab");
});

test("an env's menu opens its terminal", async ({ page }) => {
  const [s, terminal] = sockets();
  await mockApi(page, [], terminal);
  await open(page);
  await page.getByRole("button", { name: /^web/ }).first().click({ button: "right" });
  await page.getByRole("menuitem", { name: /Open terminal/ }).click();
  await expect(dockRegion(page)).toBeVisible();
  await expect.poll(() => s.routes.length).toBe(1);
});

test("the command palette runs a command by name and says why one can't run", async ({ page }) => {
  const [s, terminal] = sockets();
  await mockApi(page, [], terminal);
  await open(page);
  // The page is up, with an env shown.
  await expect(terminalToggle(page)).toBeEnabled();
  const mac = await page.evaluate(() => /Mac|iPhone|iPad/.test(navigator.platform));
  await page.keyboard.press(mac ? "Meta+Shift+P" : "Control+Shift+P");
  const palette = page.getByRole("dialog", { name: "Run a command" });
  await expect(palette).toBeVisible();
  await page.keyboard.type("tnew");
  await expect(palette.getByRole("option", { selected: true })).toContainText(
    "Terminal: new shell",
  );
  await page.keyboard.press("Enter");
  await expect(palette).toBeHidden();
  await expect.poll(() => s.routes.length).toBe(1);
  // F1 opens it from inside a terminal too, the command run last first.
  const shell = dockRegion(page).locator(".xterm-helper-textarea");
  await expect(shell).toBeFocused();
  await page.keyboard.press("F1");
  await expect(palette).toBeVisible();
  await expect(palette.getByRole("option").first()).toContainText("Terminal: new shell");
  // A command that can't run is picked like any, says why, and Enter leaves it showing.
  await page.keyboard.type("env: start");
  const start = palette.getByRole("option", { name: /Env: start/ });
  await expect(start).toHaveAttribute("aria-disabled", "true");
  await expect(start).toHaveAttribute("aria-selected", "true");
  await expect(start).toContainText("web is already running");
  await page.keyboard.press("Enter");
  await expect(palette).toBeVisible();
  // Escape closes it, and the terminal has the keys again.
  await page.keyboard.press("Escape");
  await expect(palette).toBeHidden();
  await expect(shell).toBeFocused();
});

/** Drag `handle` (a splitter) by `dx`, `dy`. */
async function drag(page: Page, handle: Locator, dx: number, dy: number): Promise<void> {
  const box = await handle.boundingBox();
  const [x, y] = [(box?.x ?? 0) + (box?.width ?? 0) / 2, (box?.y ?? 0) + (box?.height ?? 0) / 2];
  await page.mouse.move(x, y);
  await page.mouse.down();
  await page.mouse.move(x + dx, y + dy, { steps: 4 });
  await page.mouse.up();
}

const width = async (l: Locator): Promise<number> => (await l.boundingBox())?.width ?? 0;
/** Whole pixels: a default height can be a share of the window, a dragged one is whole. */
const height = async (l: Locator): Promise<number> =>
  Math.round((await l.boundingBox())?.height ?? 0);

test("a split shows shells side by side, joined in the list, its divider dragged", async ({
  page,
}) => {
  const [s, terminal] = sockets();
  await mockApi(page, [], terminal);
  await open(page);
  await terminalToggle(page).click();
  await expect.poll(() => s.routes.length).toBe(1);
  await dockRegion(page).getByRole("button", { name: "split shell" }).click();
  await expect.poll(() => s.routes.length).toBe(2);
  const panes = dockRegion(page).locator(".pane:not([hidden])");
  await expect(panes).toHaveCount(2);
  await expect(tab(page, "shell 2")).toHaveAttribute("aria-current", "true");
  const [a, b] = [await panes.nth(0).boundingBox(), await panes.nth(1).boundingBox()];
  expect(Math.abs((a?.width ?? 0) - (b?.width ?? 0))).toBeLessThan(2);
  expect(b?.x ?? 0).toBeGreaterThan((a?.x ?? 0) + (a?.width ?? 0) - 2);

  // The split key in a shell splits it too, as in VS Code.
  await expect(dockRegion(page).locator(".xterm-helper-textarea").nth(1)).toBeFocused();
  const mac = await page.evaluate(() => /Mac|iPhone|iPad/.test(navigator.platform));
  await page.keyboard.press(mac ? "Meta+Backslash" : "Control+Shift+Digit5");
  await expect.poll(() => s.routes.length).toBe(3);
  await expect(panes).toHaveCount(3);
  await expect(tabs(page).locator(".tree")).toHaveText(["┌", "├", "└"]);

  // A new shell shows alone; picking one of the split shows it whole again.
  await page.getByRole("button", { name: "new shell", exact: true }).click();
  await expect.poll(() => s.routes.length).toBe(4);
  await expect(panes).toHaveCount(1);
  await tab(page, "shell").click();
  await expect(panes).toHaveCount(3);

  // The divider gives one shell room from the next; a double-click shares it out again.
  const third = await width(panes.nth(0));
  await drag(
    page,
    dockRegion(page).getByRole("separator", { name: "resize shell and shell 2" }),
    60,
    0,
  );
  await expect.poll(() => width(panes.nth(0))).toBeGreaterThan(third + 50);
  await dockRegion(page).getByRole("separator", { name: "resize shell and shell 2" }).dblclick();
  await expect.poll(() => width(panes.nth(0))).toBeLessThan(third + 2);

  // Closing one leaves the others side by side.
  await page.getByRole("button", { name: "close shell 3" }).click();
  await expect(panes).toHaveCount(2);
  await expect(tabs(page).locator(".tree")).toHaveText(["┌", "└"]);
});

test("the env list, the side panel and the panel resize by their edges, kept on reload", async ({
  page,
}) => {
  const [, terminal] = sockets();
  await mockApi(page, [], terminal);
  await open(page);
  const nav = page.locator(".shell > .nav");
  const side = page.locator("aside.subject");
  const [navWas, sideWas] = [await width(nav), await width(side)];
  await drag(page, page.getByRole("separator", { name: "resize the env list" }), 60, 0);
  await expect.poll(() => width(nav)).toBe(navWas + 60);
  await drag(page, page.getByRole("separator", { name: "resize the side panel" }), -40, 0);
  await expect.poll(() => width(side)).toBe(sideWas + 40);
  await terminalToggle(page).click();
  const dockWas = await height(dockRegion(page));
  await drag(page, page.getByRole("separator", { name: "resize the panel" }), 0, -50);
  await expect.poll(() => height(dockRegion(page))).toBe(dockWas + 50);

  // Arrows nudge a focused edge, Shift ten times as far.
  const edge = page.getByRole("separator", { name: "resize the env list" });
  await edge.focus();
  await page.keyboard.press("ArrowLeft");
  await expect.poll(() => width(nav)).toBe(navWas + 52);

  await page.reload();
  await expect.poll(() => width(nav)).toBe(navWas + 52);
  await expect.poll(() => width(side)).toBe(sideWas + 40);
  await expect.poll(() => height(dockRegion(page))).toBe(dockWas + 50);
  // A double-click gives a region its own size back.
  await page.getByRole("separator", { name: "resize the env list" }).dblclick();
  await expect.poll(() => width(nav)).toBe(navWas);
});

test("the panel's output follows the env shown, and its tab keeps the view", async ({ page }) => {
  await mockApi(page, [
    {
      method: "GET",
      path: /^\/api\/envs\/web\/installs\/log$/,
      body: () => ["== 2026-12-01 12:00:00 UTC installing in `web`: ripgrep", "done"],
    },
  ]);
  await open(page);
  // The page is up, with an env shown.
  await expect(terminalToggle(page)).toBeEnabled();
  const mac = await page.evaluate(() => /Mac|iPhone|iPad/.test(navigator.platform));
  await page.keyboard.press(mac ? "Meta+Shift+P" : "Control+Shift+P");
  await page.keyboard.type("output");
  await page.keyboard.press("Enter");
  await expect(dockRegion(page).locator("pre.log")).toContainText("installing in `web`: ripgrep");
  // Arrows move between the views; the terminal's toggle in the status bar shows its own.
  const tabsOf = dockRegion(page).getByRole("tab");
  await page.getByRole("tab", { name: "output" }).focus();
  await page.keyboard.press("ArrowLeft");
  await expect(page.getByRole("tab", { name: "terminal" })).toBeFocused();
  await expect(tabsOf.first()).toHaveAttribute("aria-selected", "true");
  await page.getByRole("tab", { name: "output" }).click();
  await page.reload();
  await expect(page.getByRole("tab", { name: "output" })).toHaveAttribute("aria-selected", "true");
  // The panel's toggle closes it on whatever it shows.
  await expect(terminalToggle(page)).toHaveAttribute("aria-pressed", "true");
  await terminalToggle(page).click();
  await expect(dockRegion(page)).toBeHidden();
});

test("settings choose the theme: the system's by default, or light or dark, kept on reload", async ({
  page,
}) => {
  await mockApi(page);
  await page.emulateMedia({ colorScheme: "light" });
  await open(page);
  const html = page.locator("html");
  const top = page.locator("header.top");
  await expect(html).toHaveAttribute("data-theme", "light");
  await expect(top).toHaveCSS("background-color", "rgb(255, 255, 255)");
  // Auto follows the system as it changes.
  await page.emulateMedia({ colorScheme: "dark" });
  await expect(html).toHaveAttribute("data-theme", "dark");
  await expect(top).toHaveCSS("background-color", "rgb(37, 37, 37)");

  await page.getByRole("button", { name: "settings" }).click();
  const dialog = page.getByRole("dialog", { name: "Settings" });
  await expect(dialog.getByRole("button", { name: "auto" })).toHaveAttribute(
    "aria-pressed",
    "true",
  );
  await dialog.getByRole("button", { name: "light" }).click();
  await expect(html).toHaveAttribute("data-theme", "light");
  await expect(top).toHaveCSS("background-color", "rgb(255, 255, 255)");
  await dialog.getByRole("button", { name: "Done" }).click();
  await expect(dialog).toBeHidden();

  // Chosen, it holds against the system's dark, from the first paint of a reload.
  await page.reload();
  await expect(html).toHaveAttribute("data-theme", "light");
  await expect(top).toHaveCSS("background-color", "rgb(255, 255, 255)");
});

test("the env list and the side panel hide and show by their toggles and keys", async ({
  page,
}) => {
  await mockApi(page);
  await open(page);
  const nav = page.locator(".shell > .nav");
  const side = page.locator("aside.subject");
  const status = page.locator("footer.status");
  await expect(nav).toBeVisible();
  await status.getByRole("button", { name: "env list" }).click();
  await expect(nav).toHaveCount(0);
  await expect(status.getByRole("button", { name: "env list" })).toHaveAttribute(
    "aria-pressed",
    "false",
  );
  // The surface takes the room.
  await expect.poll(async () => (await page.locator("main.center").boundingBox())?.x).toBe(0);
  const mac = await page.evaluate(() => /Mac|iPhone|iPad/.test(navigator.platform));
  await page.keyboard.press(mac ? "Meta+b" : "Control+b");
  await expect(nav).toBeVisible();

  await page.keyboard.press(mac ? "Meta+Alt+b" : "Control+Alt+b");
  await expect(side).toHaveCount(0);
  await page.keyboard.press(mac ? "Meta+Alt+b" : "Control+Alt+b");
  // Each has an X that hides it, as VS Code's, in reach as the panel scrolls.
  const sideX = side.getByRole("button", { name: "hide the side panel" });
  const at = (await sideX.boundingBox())?.y ?? 0;
  expect(at - ((await side.boundingBox())?.y ?? 0)).toBeLessThan(12);
  await side.evaluate((el) => el.scrollTo(0, el.scrollHeight));
  expect(await side.evaluate((el) => el.scrollTop)).toBeGreaterThan(0);
  await expect.poll(async () => (await sideX.boundingBox())?.y).toBe(at);
  await sideX.click();
  await expect(side).toHaveCount(0);
  await nav.getByRole("button", { name: "hide the env list" }).click();
  await expect(nav).toHaveCount(0);
  await page.keyboard.press(mac ? "Meta+b" : "Control+b");
  await page.reload();
  await expect(nav).toBeVisible();
  await expect(side).toHaveCount(0);
  // Something picked for it shows it again.
  await page.getByRole("row", { name: /example\.com/ }).click();
  await expect(page.getByRole("heading", { name: "example.com" })).toBeVisible();
  await expect(status.getByRole("button", { name: "side panel" })).toHaveAttribute(
    "aria-pressed",
    "true",
  );
});

test("on a phone's width the env list is a drawer behind the header's menu", async ({ page }) => {
  await page.setViewportSize({ width: 400, height: 800 });
  const overview = fixture("overview");
  const api = { ...overview.envs[0], name: "api", dir: "/home/me/dev/api" };
  await mockApi(page, [
    {
      method: "GET",
      path: /^\/api\/overview$/,
      body: () => ({ ...overview, envs: [...overview.envs, api] }),
    },
    { method: "GET", path: /^\/api\/envs\/api$/, body: () => fixture("env") },
    { method: "GET", path: /^\/api\/envs\/api\/(egress|requests)$/, body: () => [] },
    { method: "GET", path: /^\/api\/envs\/api\/project$/, body: () => fixture("project") },
  ]);
  await open(page);
  const nav = page.locator(".shell > .nav");
  const menu = page.getByRole("button", { name: "envs", exact: true });
  await expect(menu).toBeVisible();
  await expect(nav).toBeHidden();
  // The surface has the width the list had.
  await expect.poll(async () => (await page.locator("main.center").boundingBox())?.x).toBe(0);

  await menu.click();
  await expect(menu).toHaveAttribute("aria-expanded", "true");
  await expect(nav).toBeVisible();
  await expect(nav.locator(".row.selected")).toBeFocused();
  // What is behind its veil is out of reach.
  await expect(page.locator(".work")).toHaveAttribute("inert", "");
  // Picking the env shown closes it too, as does its X.
  await nav.locator(".row.selected").click();
  await expect(nav).toBeHidden();
  await menu.click();
  await nav.getByRole("button", { name: "hide the env list" }).click();
  await expect(nav).toBeHidden();
  await menu.click();
  await page.keyboard.press("Escape");
  await expect(nav).toBeHidden();
  await expect(menu).toBeFocused();

  // It opens on the env shown, wherever that is in the list.
  await menu.click();
  await nav.getByRole("button", { name: /^api/ }).click();
  await expect(nav).toBeHidden();
  await menu.click();
  await expect(nav.locator(".row.selected")).toBeFocused();
  await expect(nav.locator(".row.selected")).toContainText("api");
  await page.keyboard.press("Escape");

  // Picking the vault from it closes it.
  await menu.click();
  await nav.getByRole("button", { name: "no secrets in use" }).click();
  await expect(nav).toBeHidden();
  await expect(page.locator("main h1")).toHaveText("vault");
});

test("a new shell from the palette shows the terminal, whatever the panel showed", async ({
  page,
}) => {
  await page.addInitScript(() => {
    localStorage.setItem("umpio:dock-open", "1");
    localStorage.setItem("umpio:dock-view", "output");
  });
  const [s, terminal] = sockets();
  await mockApi(page, [], terminal);
  await open(page);
  await expect(terminalToggle(page)).toBeEnabled();
  await expect(page.getByRole("tab", { name: "output" })).toHaveAttribute("aria-selected", "true");
  const mac = await page.evaluate(() => /Mac|iPhone|iPad/.test(navigator.platform));
  await page.keyboard.press(mac ? "Meta+Shift+P" : "Control+Shift+P");
  await page.keyboard.type("Terminal: new shell");
  await page.keyboard.press("Enter");
  await expect.poll(() => s.routes.length).toBe(1);
  await expect(page.getByRole("tab", { name: "terminal" })).toHaveAttribute(
    "aria-selected",
    "true",
  );
  await expect(dockRegion(page).locator(".xterm-rows")).toContainText("dev@web");
});

test("a reload keeps each env's splits, an env whose shells come back late included", async ({
  page,
}) => {
  const overview = fixture("overview");
  const api = { ...overview.envs[0], name: "api", dir: "/home/me/dev/api" };
  const held = (id: string, n: number) => ({ id, n, busy: false, viewed: false, exited: null });
  const [s, terminal] = sockets();
  await page.addInitScript(() =>
    sessionStorage.setItem(
      "umpio:terminal-groups",
      JSON.stringify([
        [
          { id: "a1", w: 1 },
          { id: "a2", w: 1 },
        ],
        [
          { id: "b1", w: 1 },
          { id: "b2", w: 1 },
        ],
      ]),
    ),
  );
  await mockApi(
    page,
    [
      {
        method: "GET",
        path: /^\/api\/overview$/,
        body: () => ({ ...overview, envs: [...overview.envs, api] }),
      },
      { method: "GET", path: /^\/api\/envs\/api$/, body: () => fixture("env") },
      { method: "GET", path: /^\/api\/envs\/api\/(egress|requests)$/, body: () => [] },
      { method: "GET", path: /^\/api\/envs\/api\/project$/, body: () => fixture("project") },
      {
        method: "GET",
        path: /^\/api\/envs\/web\/terminals$/,
        body: () => [held("a1", 1), held("a2", 2)],
      },
    ],
    terminal,
  );
  // The other env's shells come back after this env's have attached (and saved the splits).
  await page.route(
    (url) => url.pathname === "/api/envs/api/terminals",
    async (route) => {
      await new Promise((r) => setTimeout(r, 1500));
      await route.fulfill({ json: [held("b1", 1), held("b2", 2)] });
    },
  );
  await open(page);
  await expect.poll(() => s.routes.length).toBe(4);
  await page.getByRole("button", { name: /^api/ }).click();
  await terminalToggle(page).click();
  await expect(dockRegion(page).locator(".pane:not([hidden])")).toHaveCount(2);
  await expect(tabs(page).locator(".tree")).toHaveText(["┌", "└"]);
});
