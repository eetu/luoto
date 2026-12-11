import { execFileSync } from "node:child_process";
import { join } from "node:path";

import { expect, type Locator, type Page, test } from "@playwright/test";

import type { Overview, VaultView } from "../src/lib/types";
import { Reel } from "./reel";

// The docs' screenshots, taken from a real `umpio ui` and env (`just shots` provides both): a
// request blocked, allowed from the UI and through on the retry; a credential the sandbox
// never sees, injected by the gate from the vault; a shell in the env, where the gate's answer
// to a host no rule allows names the request that works; and the animation in commands.md, a tool
// the shell asks for, approved and installed from the UI.
const url = process.env.UMPIO_UI_URL;
const bin = process.env.UMPIO_BIN ?? "umpio";
const env = process.env.UMPIO_SHOT_ENV ?? "web";
/** The demo credential's ref (`just shots` sets UMPIO_DEMO_TOKEN). */
const DEMO_REF = "env:UMPIO_DEMO_TOKEN";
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

// The docs show the release: the page is told it is `umpio`, whichever build runs it, and
// the env's folder (a temporary one of this machine's) where a project's would be. The vault
// is shared by every env on this machine, not just this UMPIO_HOME's: the page gets it (the
// overview's and the vault view's) with only this env's rows and the demo secret's ref, so no
// real env names or secret refs reach the docs.
test.beforeEach(async ({ page }) => {
  await page.route("**/api/overview", async (route) => {
    const response = await route.fetch();
    const body = (await response.json()) as Overview;
    body.instance = "umpio";
    for (const row of body.envs) if (row.name === env && row.dir) row.dir = `~/dev/${env}`;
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
  test.skip(!url, "needs a running `umpio ui` and env (`just shots`)");
  expect(fetchInside("https://example.com/")).toBe("403");

  await page.goto(url!);
  await page.getByRole("button", { name: new RegExp(`^${env}`) }).click();
  const row = page.getByRole("row", { name: /example\.com/ });
  await expect(row).toContainText("blocked", { timeout: 30_000 });
  await row.click();
  await expect(page.getByRole("heading", { name: "example.com" })).toBeVisible();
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
  test.skip(!url, "needs a running `umpio ui` and env (`just shots`)");
  // The sandbox sends no token; httpbin answers 200 only because the gate injected the demo
  // credential (`[credentials.custom.demo]`, a dummy value from UMPIO_DEMO_TOKEN).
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

/**
 * The env picked, its list hidden so the terminal gets the width for the gate's lines, and
 * the panel open on a shell in it, tall enough for the gate's whole answer.
 */
async function openShell(page: Page): Promise<{ panel: Locator; screen: Locator }> {
  await page.addInitScript(() =>
    localStorage.setItem(
      "umpio:layout",
      JSON.stringify({ nav: null, subject: null, dock: 440, list: null }),
    ),
  );
  await page.goto(url!);
  const status = page.locator("footer.status");
  const list = status.getByRole("button", { name: "env list" });
  if ((await list.getAttribute("aria-pressed")) === "false") await list.click();
  await page.getByRole("button", { name: new RegExp(`^${env}`) }).click();
  await list.click();
  // The panel stays open across loads.
  const panel = page.getByRole("region", { name: "panel" });
  if (!(await panel.isVisible())) {
    await status.getByRole("button", { name: "panel", exact: true }).click();
  }
  const screen = panel.locator(".xterm-rows");
  // The shell's prompt is up.
  await expect(screen).toHaveText(/\S/, { timeout: 30_000 });
  return { panel, screen };
}

/** What the shell's prompt shows: the folder, as fish's own prompt has it. */
const PROMPT = "/workspace>";

/**
 * Fish, the env's default shell, whatever the user's is: its prompt without the user and host
 * (the host carries the instance's name), and no autosuggestions, which would show history
 * ahead of what is typed.
 */
async function fishPrompt(page: Page, panel: Locator, screen: Locator): Promise<void> {
  await panel.locator(".xterm-helper-textarea").focus();
  await page.keyboard.type(
    "exec fish -C 'function fish_prompt; echo -n (set_color $fish_color_cwd)(prompt_pwd)" +
      `(set_color normal)"> "; end; set -g fish_autosuggestion_enabled 0'`,
  );
  await page.keyboard.press("Enter");
  await page.keyboard.type("clear");
  await page.keyboard.press("Enter");
  await expect(screen.locator("> div").first()).toHaveText(/^\/workspace>\s*$/);
}

const squash = (s: string) => s.replace(/\s/g, "");

/** The line of the shell's last prompt as shown, its wrapped rows joined, without whitespace. */
async function promptLine(screen: Locator): Promise<string> {
  const rows = await screen.locator("> div").allTextContents();
  let at = rows.length - 1;
  while (at >= 0 && !rows[at].startsWith(PROMPT)) at--;
  return at < 0 ? "" : squash(rows.slice(at).join(""));
}

/** Types `text` at the prompt a few keys a frame, each taken once the env echoed them. */
async function typeAtPrompt(reel: Reel, page: Page, screen: Locator, text: string) {
  for (let i = 0; i < text.length; i += 3) {
    await page.keyboard.type(text.slice(i, i + 3));
    await expect.poll(() => promptLine(screen)).toBe(squash(PROMPT + text.slice(0, i + 3)));
    await reel.shot(Math.min(3, text.length - i) * 40);
  }
}

test("a shell in the env, in the panel", async ({ page }) => {
  test.skip(!url, "needs a running `umpio ui` and env (`just shots`)");
  for (const scheme of ["light", "dark"] as const) {
    await page.emulateMedia({ colorScheme: scheme });
    const { panel, screen } = await openShell(page);
    // The env holds the shell, so the second pass shows the same screen.
    if (scheme === "light") {
      await fishPrompt(page, panel, screen);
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

test("a tool the shell asks for, approved and installed from the UI", async ({ page }) => {
  test.skip(!url, "needs a running `umpio ui` and env (`just shots`)");
  test.setTimeout(600_000);
  // A steady caret: xterm doesn't blink it then, so frames differ only where the env wrote.
  await page.emulateMedia({ reducedMotion: "reduce" });
  const { panel, screen } = await openShell(page);
  await fishPrompt(page, panel, screen);
  const reel = new Reel(page, test.info().outputPath("frames"));
  const box = await panel.boundingBox();
  if (box) await reel.place(box.x + box.width * 0.6, box.y + box.height * 0.75);
  await reel.shot(800);

  await typeAtPrompt(reel, page, screen, "toilet umpio.");
  await page.keyboard.press("Enter");
  await expect(screen).toContainText("Unknown command");
  await reel.shot(1400);

  await typeAtPrompt(
    reel,
    page,
    screen,
    'sandbox request --package toilet --reason "a banner" --wait',
  );
  await page.keyboard.press("Enter");
  await expect(screen).toContainText("waiting up to", { timeout: 30_000 });
  const ask = page.getByRole("button", { name: /install toilet/ });
  await expect(ask).toBeVisible({ timeout: 30_000 });
  await reel.shot(1800);

  await reel.click(ask);
  const approve = page.getByRole("button", { name: "Approve and install" });
  await expect(approve).toBeEnabled();
  await reel.shot(2400);

  // What the install prints shows in the panel's output as it runs.
  await reel.click(approve);
  await expect(page.getByRole("tab", { name: "output", selected: true })).toBeVisible();
  const installing = page.getByTitle("installing", { exact: true });
  await reel.burst(() => installing.isVisible(), { every: 700, keep: 10, ms: 300 });
  await reel.shot(1800);

  await reel.click(page.getByRole("tab", { name: "terminal" }));
  await expect(screen).toContainText(/Request #\d+ approved/, { timeout: 30_000 });
  await reel.shot(1600);
  // Clicked low and right, the pointer stays clear of the banner.
  const term = panel.locator(".xterm-screen");
  const area = await term.boundingBox();
  await reel.click(term, area ? { x: area.width * 0.8, y: area.height * 0.85 } : undefined);
  // The wordmark's orange dot: what toilet draws past the width of `umpio`, in the accent.
  const width = execFileSync(bin, [
    "shell",
    "-e",
    env,
    "--",
    "toilet",
    "-W",
    "-f",
    "mono9",
    "umpio",
  ])
    .toString()
    .split("\n")
    .reduce((widest, line) => Math.max(widest, [...line.trimEnd()].length), 0);
  const banner =
    `toilet -W -f mono9 umpio. | string replace -r '.{${width}}\\K.+' ` +
    "(set_color f78f08)'$0'(set_color normal)";
  await typeAtPrompt(reel, page, screen, banner);
  await page.keyboard.press("Enter");
  await expect.poll(() => promptLine(screen)).toBe(squash(PROMPT));
  await reel.shot(4500);

  reel.write(out("install-request"));
});
