import { execFileSync } from "node:child_process";
import { join } from "node:path";

import { expect, test } from "@playwright/test";

import type { Overview, VaultView } from "../src/lib/types";

// The README screenshots, taken from a real `luoto ui` and env (`just shots` provides both):
// a request blocked, allowed from the UI and through on the retry; then a credential the
// sandbox never sees, injected by the gate from the vault; then a shell in the env, where the
// gate's answer to a host no rule allows names the request that works.
const url = process.env.LUOTO_UI_URL;
const bin = process.env.LUOTO_BIN ?? "luoto";
const env = process.env.LUOTO_SHOT_ENV ?? "web";
/** The demo credential's ref (`just shots` sets LUOTO_DEMO_TOKEN). */
const DEMO_REF = "env:LUOTO_DEMO_TOKEN";
const out = (name: string) => join(import.meta.dirname, "..", "..", "docs", "screenshots", name);

test.describe.configure({ mode: "serial" });

/** HTTP status of a request made from inside the sandbox. */
const fetchInside = (target: string) =>
  execFileSync(bin, [
    "shell",
    "-e",
    env,
    "--",
    "curl",
    "-s",
    "-o",
    "/dev/null",
    "-w",
    "%{http_code}",
    target,
  ]).toString();

// The README shows the release: the page is told it is `luoto`, whichever build runs it. The
// vault is shared by every env on this machine, not just this LUOTO_HOME's: the page gets it
// (the overview's and the vault view's) with only this env's rows and the demo secret's ref,
// so no real env names or secret refs reach the README.
test.beforeEach(async ({ page }) => {
  await page.route("**/api/overview", async (route) => {
    const response = await route.fetch();
    const body = (await response.json()) as Overview;
    body.instance = "luoto";
    if (body.vault) {
      body.vault.envs = body.vault.envs.filter((e) => e.env === env);
      body.vault.loaded_refs = body.vault.loaded_refs.filter((r) => r === DEMO_REF);
    }
    await route.fulfill({ response, json: body });
  });
  await page.route("**/api/vault", async (route) => {
    const response = await route.fetch();
    const body = (await response.json()) as VaultView;
    body.credentials = body.credentials.filter((c) => c.env === env);
    body.unused = [];
    if (body.status) {
      body.status.envs = body.status.envs.filter((e) => e.env === env);
      body.status.loaded_refs = body.status.loaded_refs.filter((r) => r === DEMO_REF);
    }
    await route.fulfill({ response, json: body });
  });
});

// The page polls: a fetch still in flight when it closes is no failure.
test.afterEach(async ({ page }) => {
  await page.unrouteAll({ behavior: "ignoreErrors" });
});

test("blocked, allowed from the UI, then through", async ({ page }) => {
  test.skip(!url, "needs a running `luoto ui` and env (`just shots`)");
  expect(fetchInside("https://example.com/")).toBe("403");

  for (const scheme of ["light", "dark"] as const) {
    await page.emulateMedia({ colorScheme: scheme });
    await page.goto(url!);
    await page.getByRole("button", { name: new RegExp(`^${env}`) }).click();
    const row = page.getByRole("row", { name: /example\.com/ });
    await expect(row).toContainText("blocked", { timeout: 30_000 });
    await row.click();
    await expect(page.getByRole("heading", { name: "example.com" })).toBeVisible();
    await page.screenshot({ path: out(`egress-blocked-${scheme}.png`) });
  }

  await page.emulateMedia({ colorScheme: "light" });
  await page.getByRole("button", { name: "Allow", exact: true }).click();
  await expect(page.getByText(/allowed example\.com/)).toBeVisible();
  expect(fetchInside("https://example.com/")).toBe("200");
  // The rule allows what was blocked before it: the row reads as allowed, its denial as history.
  await expect(page.getByRole("row", { name: /example\.com/ })).toContainText(
    "blocked before rule",
    { timeout: 30_000 },
  );
  await page.screenshot({ path: out("egress-allowed.png") });
});

test("a credential the sandbox never sees", async ({ page }) => {
  test.skip(!url, "needs a running `luoto ui` and env (`just shots`)");
  // The sandbox sends no token; httpbin answers 200 only because the gate injected the demo
  // credential (`[credentials.custom.demo]`, a dummy value from LUOTO_DEMO_TOKEN).
  expect(fetchInside("https://httpbin.org/bearer")).toBe("200");

  for (const scheme of ["light", "dark"] as const) {
    await page.emulateMedia({ colorScheme: scheme });
    await page.goto(url!);
    await page.getByRole("button", { name: new RegExp(`^${env}`) }).click();
    await expect(page.getByRole("row", { name: /httpbin\.org/ })).toContainText("allowed", {
      timeout: 30_000,
    });
    await page.getByRole("button", { name: /unlocked/ }).click();
    await expect(page.getByText("custom.demo")).toBeVisible();
    await page.screenshot({ path: out(`vault-${scheme}.png`) });
  }
});

test("a shell in the env, in the panel", async ({ page }) => {
  test.skip(!url, "needs a running `luoto ui` and env (`just shots`)");
  // A panel tall enough for the gate's whole answer.
  await page.addInitScript(() =>
    localStorage.setItem(
      "luoto:layout",
      JSON.stringify({ nav: null, subject: null, dock: 440, list: null }),
    ),
  );
  const status = page.locator("footer.status");
  for (const scheme of ["light", "dark"] as const) {
    await page.emulateMedia({ colorScheme: scheme });
    await page.goto(url!);
    // The env picked, then its list hidden: the terminal gets the width for the gate's lines.
    const list = status.getByRole("button", { name: "env list" });
    if ((await list.getAttribute("aria-pressed")) === "false") await list.click();
    await page.getByRole("button", { name: new RegExp(`^${env}`) }).click();
    await list.click();
    // The panel stays open across loads; the env holds the shell, so the second pass shows the
    // same screen.
    const panel = page.getByRole("region", { name: "panel" });
    if (!(await panel.isVisible())) {
      await status.getByRole("button", { name: "panel", exact: true }).click();
    }
    const screen = panel.locator(".xterm-rows");
    // The shell's prompt is up.
    await expect(screen).toHaveText(/\S/, { timeout: 30_000 });
    if (scheme === "light") {
      await panel.locator(".xterm-helper-textarea").focus();
      // A plain prompt whatever the user's shell, with no host (and instance) name in it.
      await page.keyboard.type("exec env PS1='$ ' bash --norc --noprofile");
      await page.keyboard.press("Enter");
      await page.keyboard.type("clear");
      await page.keyboard.press("Enter");
      await expect(screen.locator("> div").first()).toHaveText(/^\$\s*$/);
      await page.keyboard.type("curl -s https://example.net/");
      await page.keyboard.press("Enter");
    }
    await expect(screen).toContainText("sandbox request", { timeout: 30_000 });
    // Beside it, the host as the egress view has it: blocked, with the form that allows it.
    const row = page.getByRole("row", { name: /example\.net/ });
    await expect(row).toContainText("blocked", { timeout: 30_000 });
    await row.click();
    await expect(page.getByRole("heading", { name: "example.net" })).toBeVisible();
    await page.screenshot({ path: out(`terminal-${scheme}.png`) });
  }
});
