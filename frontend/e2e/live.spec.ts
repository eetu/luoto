import { type ChildProcess, spawn } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";

import { expect, test } from "@playwright/test";

// The page against a real `umpio ui` (`just test-ui-live`: the debug build, serving the built
// UI): its guard, its CSP, the lazy terminal chunk and the WebSocket's subprotocol, which the
// `ui` project's mocks stand in for. The runtime is a stub in a home of its own: env `web`
// runs, and its `sandbox pty` prints a line, then keeps what the page sends in a file. Echoing
// it back instead would loop: the page acknowledges every byte it draws.

const UMPIO =
  process.env.UMPIO_BIN ?? join(import.meta.dirname, "..", "..", "target", "debug", "umpio");

const STUB = `#!/bin/sh
here=$(dirname "$0")
case "$1" in
  --version|version) echo "Docker version 27.0.0, build stub" ;;
  ps) printf 'umpio-dev-web running\\numpio-dev-web-gate running\\n' ;;
  container) [ "$2" = inspect ] && echo running ;;
  exec)
    case " $* " in
      *" pty check "*) echo 1; exit 0 ;;
      *" pty "*) printf '\\021\\000\\000\\000\\000\\020\\000\\000\\000\\022ready in the env\\r\\n'; cat > "$here/stdin"; exit 0 ;;
    esac
    exit 1 ;;
  inspect|image|volume|network)
    case "$2" in ls|list) ;; *) echo "Error: No such object" >&2; exit 1 ;; esac ;;
esac
exit 0
`;

const freePort = (): Promise<number> =>
  new Promise((done) => {
    const server = createServer();
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      server.close(() => done(typeof address === "object" && address ? address.port : 0));
    });
  });

let dir = "";
let ui: ChildProcess | null = null;
let url = "";

test.beforeAll(async () => {
  dir = mkdtempSync(join(tmpdir(), "umpio-live-"));
  const bin = join(dir, "bin");
  const config = join(dir, "umpio", "config");
  const home = join(dir, "home");
  mkdirSync(bin);
  mkdirSync(join(config, "envs"), { recursive: true });
  mkdirSync(home);
  const stub = join(bin, "docker");
  writeFileSync(stub, STUB);
  chmodSync(stub, 0o755);
  writeFileSync(join(config, "config.toml"), `version = 2\nruntime = '${stub}'\n`);
  writeFileSync(join(config, "envs", "web.toml"), 'version = 2\npresets = ["debian"]\n');
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    HOME: home,
    UMPIO_HOME: join(dir, "umpio"),
    NO_COLOR: "1",
  };
  delete env.UMPIO_RUNTIME;
  const port = await freePort();
  const started = spawn(UMPIO, ["ui", "--port", String(port), "--no-open"], {
    cwd: home,
    env,
    stdio: ["ignore", "pipe", "inherit"],
  });
  ui = started;
  // It prints its link once it listens.
  url = await new Promise<string>((done, fail) => {
    started.on("exit", (code) => fail(new Error(`umpio ui ended (${code}) before its link`)));
    createInterface({ input: started.stdout! }).on("line", (line) => {
      const at = line.indexOf("http://");
      if (at >= 0 && line.includes("#token=")) done(line.slice(at).trim());
    });
  });
});

test.afterAll(() => {
  ui?.kill();
  // The watcher this home started ends once its envs are gone.
  if (dir) rmSync(dir, { recursive: true, force: true });
});

test("the page fetches nothing off this machine, its fonts included", async ({ page }) => {
  const own = new URL(url).origin;
  const off: string[] = [];
  page.on("request", (r) => {
    const at = new URL(r.url());
    if (at.protocol !== "data:" && at.origin !== own) off.push(r.url());
  });
  await page.goto(url);
  await expect
    .poll(() =>
      page.evaluate(() =>
        [...document.fonts].some((f) => f.family.includes("Inter") && f.status === "loaded"),
      ),
    )
    .toBe(true);
  expect(off).toEqual([]);
});

test("an address the page doesn't have is a 404 showing the empty jar", async ({ page }) => {
  const res = await page.goto(`${new URL(url).origin}/envs/nowhere`);
  expect(res?.status()).toBe(404);
  await expect(page.getByRole("heading", { name: "nothing in this jar." })).toBeVisible();
  await expect(page.getByRole("link", { name: "back to your envs" })).toHaveAttribute("href", "/");
});

test("a terminal opens in a real umpio ui, its bytes crossing both ways", async ({ page }) => {
  // Script errors, and what the CSP or the socket refused; the stub's runtime fails the env
  // panel's own calls, which say so as failed requests.
  const said: string[] = [];
  page.on("pageerror", (e) => said.push(e.message));
  page.on("console", (m) => {
    if (m.type() === "error" && /Content Security Policy|WebSocket/i.test(m.text())) {
      said.push(m.text());
    }
  });
  await page.goto(url);
  await page.locator("footer.status").getByRole("button", { name: "panel", exact: true }).click();
  const rows = page.getByRole("region", { name: "panel" }).locator(".xterm-rows");
  // Drawn: the chunk loaded under the CSP, the socket upgraded with the token as its
  // subprotocol and the server's `umpio` answer, and output arrived binary.
  await expect(rows).toContainText("ready in the env");

  await page.keyboard.type("ok");
  const received = () => {
    try {
      return [...readFileSync(join(dir, "bin", "stdin"))];
    } catch {
      return [];
    }
  };
  const has = (frame: number[]) =>
    received().some((_, i, all) => frame.every((b, j) => all[i + j] === b));
  // The keys reached the env as input frames, after the hello with the terminal's size, with
  // an acknowledgement, and the shell is still the tab's.
  await expect.poll(() => has([0, 0, 0, 0, 1, 0x6f]) && has([0, 0, 0, 0, 1, 0x6b])).toBe(true);
  expect(received().slice(0, 7)).toEqual([4, 0, 0, 0, 6, 0, 1]);
  expect(has([2, 0, 0, 0, 4])).toBe(true);
  await expect(page.getByRole("region", { name: "panel" }).getByRole("listitem")).not.toContainText(
    /ended|exited/,
  );
  expect(said).toEqual([]);
});
