import type { Page, Request, WebSocketRoute } from "@playwright/test";

import type { UmpioEvent } from "../src/lib/types";
import detect from "./fixtures/detect";
import disk from "./fixtures/disk";
import egress from "./fixtures/egress";
import env from "./fixtures/env";
import envDisk from "./fixtures/envDisk";
import installs from "./fixtures/installs";
import meta from "./fixtures/meta";
import overview from "./fixtures/overview";
import project from "./fixtures/project";
import remote from "./fixtures/remote";
import requests from "./fixtures/requests";
import setup from "./fixtures/setup";
import vault from "./fixtures/vault";

// Fixtures are real `umpio ui` responses (env renamed to `web`), each checked against its
// generated API type by `yarn typecheck`, so one that drifts from the Rust types fails there.
const fixtures = {
  detect,
  disk,
  egress,
  env,
  envDisk,
  installs,
  meta,
  overview,
  project,
  remote,
  requests,
  setup,
  vault,
};

export const fixture = <K extends keyof typeof fixtures>(name: K): (typeof fixtures)[K] =>
  structuredClone(fixtures[name]);

export type Route = {
  method: string;
  path: RegExp;
  body: (req: Request) => unknown;
  /** The status to answer with, 200 unless given. */
  status?: (req: Request) => number;
  /** Never answered: what waits for it stays in its loading state. */
  hang?: boolean;
  /** Answered once this settles. */
  wait?: Promise<unknown>;
  /** Fails as an unreachable backend does, when this says so. */
  abort?: (req: Request) => boolean;
};

type NewRuleBody = { rule: { allow_private?: boolean }; force?: boolean };

/** As umpio answers a rule that reaches private addresses: its risk, until forced. */
const privateRisk = (req: Request): boolean => {
  const b = req.postDataJSON() as NewRuleBody;
  return !!b.rule.allow_private && !b.force;
};

let terminals = 0;

type Binary = Parameters<WebSocketRoute["send"]>[0];

/** `text` as a binary socket message: a Node Buffer, which the UI's typecheck has no types for. */
export const binary = (text: string): Binary =>
  (globalThis as unknown as { Buffer: { from: (s: string) => Binary } }).Buffer.from(text);

/** What a terminal's socket answers unless a test says otherwise: a prompt, as output is, in a
 * binary message (a text message is umpio's own: `{"exit":…}` or `{"error":…}`). */
export const PROMPT = "dev@web:/workspace$ ";

const routes: Route[] = [
  {
    method: "POST",
    path: /^\/api\/envs\/[^/]+\/terminals$/,
    body: () => ({ id: `t${++terminals}`, n: terminals }),
  },
  { method: "GET", path: /^\/api\/envs\/[^/]+\/terminals$/, body: () => [] },
  { method: "DELETE", path: /^\/api\/envs\/[^/]+\/terminals\/[^/]+$/, body: () => null },
  { method: "GET", path: /^\/api\/overview$/, body: () => fixture("overview") },
  { method: "GET", path: /^\/api\/meta$/, body: () => fixture("meta") },
  { method: "GET", path: /^\/api\/vault$/, body: () => fixture("vault") },
  { method: "GET", path: /^\/api\/setup$/, body: () => fixture("setup") },
  { method: "GET", path: /^\/api\/disk$/, body: () => fixture("disk") },
  { method: "GET", path: /^\/api\/disk\/envs$/, body: () => fixture("envDisk") },
  { method: "GET", path: /^\/api\/envs\/web$/, body: () => fixture("env") },
  { method: "GET", path: /^\/api\/envs\/web\/egress$/, body: () => fixture("egress") },
  { method: "GET", path: /^\/api\/envs\/web\/requests$/, body: () => fixture("requests") },
  { method: "GET", path: /^\/api\/envs\/web\/project$/, body: () => fixture("project") },
  { method: "GET", path: /^\/api\/envs\/[^/]+\/installs$/, body: () => fixture("installs") },
  { method: "GET", path: /^\/api\/envs\/[^/]+\/installs\/log$/, body: () => [] },
  // A public name, unless a test says otherwise.
  { method: "GET", path: /^\/api\/resolve$/, body: () => ({ private: [], never: false }) },
  // Nothing to confirm, unless a test says otherwise.
  { method: "POST", path: /^\/api\/envs\/[^/]+\/requests\/\d+\/risks$/, body: () => [] },
  {
    method: "POST",
    path: /^\/api\/envs\/web\/rules$/,
    body: (req) =>
      privateRisk(req)
        ? {
            error: "the rule has risks",
            risks: ["reaches private addresses: hosts on your network or VPN"],
          }
        : { ...(req.postDataJSON() as { rule: object }).rule, id: "r1" },
    status: (req) => (privateRisk(req) ? 409 : 200),
  },
];

/**
 * Hold the page's event stream open (a route answers a stream whole, then it ends) and return
 * a function that sends an event of `web`'s gate down it, as `umpio ui` streams one.
 */
export async function liveEvents(page: Page): Promise<(e: Partial<UmpioEvent>) => Promise<void>> {
  await page.addInitScript(() => {
    const fetch = window.fetch.bind(window);
    const w = window as unknown as { umpioEvent: (line: string) => void };
    window.fetch = (input, init) => {
      const url = input instanceof Request ? input.url : String(input);
      if (new URL(url, location.href).pathname !== "/api/stream") return fetch(input, init);
      const body = new ReadableStream<Uint8Array>({
        start: (c) => {
          w.umpioEvent = (line) => c.enqueue(new TextEncoder().encode(`data: ${line}\n\n`));
        },
      });
      const headers = { "content-type": "text/event-stream" };
      return Promise.resolve(new Response(body, { headers }));
    };
  });
  let seq = 0;
  return async (e) => {
    const event: UmpioEvent = {
      seq: ++seq,
      run: "r1",
      ts: null,
      source: "gate",
      env: "web",
      kind: "http",
      ...e,
    };
    await page.evaluate(
      (line) => (window as unknown as { umpioEvent: (line: string) => void }).umpioEvent(line),
      JSON.stringify(event),
    );
  };
}

/**
 * Serve the API from fixtures; returns the bodies of every write the UI made. A route in
 * `overrides` answers in place of the fixtures' route for the same request; `terminal`
 * answers each terminal's socket.
 */
export async function mockApi(
  page: Page,
  overrides: Route[] = [],
  terminal: (ws: WebSocketRoute) => void = (ws) => ws.send(binary(PROMPT)),
): Promise<{ method: string; path: string; body: unknown }[]> {
  const writes: { method: string; path: string; body: unknown }[] = [];
  await page.routeWebSocket(/\/api\/envs\/[^/]+\/terminals\/[^/?]+(\?.*)?$/, terminal);
  await page.route("**/api/**", async (route, req) => {
    const path = new URL(req.url()).pathname;
    if (path === "/api/stream") {
      await route.fulfill({ status: 200, contentType: "text/event-stream", body: "" });
      return;
    }
    if (req.method() !== "GET") {
      writes.push({ method: req.method(), path, body: req.postDataJSON() });
    }
    const hit = [...overrides, ...routes].find(
      (r) => r.method === req.method() && r.path.test(path),
    );
    if (hit?.hang) return;
    await hit?.wait;
    if (hit?.abort?.(req)) {
      await route.abort("connectionrefused");
      return;
    }
    await route.fulfill(
      hit
        ? {
            status: hit.status?.(req) ?? 200,
            contentType: "application/json",
            body: JSON.stringify(hit.body(req)),
          }
        : { status: 404, contentType: "application/json", body: '{"error":"not mocked"}' },
    );
  });
  return writes;
}
