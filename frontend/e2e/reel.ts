import { execFileSync } from "node:child_process";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";

import type { Locator, Page } from "@playwright/test";

const SCHEMES = ["light", "dark"] as const;

/** A pointer's move to what it clicks: this many frames, each held this long. */
const MOVE_FRAMES = 10;
const MOVE_MS = 30;

/**
 * ffmpeg's filter: one palette made from every frame, no dithering (the page's flat colours
 * fit it), and each frame stored as the rectangle that changed.
 */
const PALETTE =
  "split[a][b];[a]palettegen=stats_mode=diff[p];[b][p]paletteuse=dither=none:diff_mode=rectangle";

type Frame = { name: string; ms: number };

/**
 * An animation of a real `umpio ui`: a screenshot per frame, each held for its own time, so
 * the env's waits never show. Every frame is taken in both color schemes (the page and its
 * terminals follow the system's as it changes), so one run makes the light and the dark file
 * alike. Screenshots show no mouse: a drawn pointer moves to what is clicked.
 */
export class Reel {
  private readonly frames: Frame[] = [];
  private at = { x: 0, y: 0 };

  constructor(
    private readonly page: Page,
    private readonly dir: string,
  ) {
    mkdirSync(dir, { recursive: true });
  }

  /** The page as it is now, held for `ms`. */
  async shot(ms: number): Promise<void> {
    const name = String(this.frames.length).padStart(4, "0");
    for (const colorScheme of SCHEMES) {
      await this.page.emulateMedia({ colorScheme });
      await this.page.evaluate(
        () => new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done))),
      );
      await this.page.screenshot({ path: join(this.dir, `${name}-${colorScheme}.png`) });
    }
    this.frames.push({ name, ms });
  }

  /**
   * A frame every `every` ms while `busy` holds, of which `keep` stay, spread evenly from the
   * first to the last, each held `ms`.
   */
  async burst(
    busy: () => Promise<boolean>,
    { every, keep, ms }: { every: number; keep: number; ms: number },
  ): Promise<void> {
    const start = this.frames.length;
    while (await busy()) {
      await this.shot(ms);
      await new Promise((done) => setTimeout(done, every));
    }
    const taken = this.frames.splice(start);
    const step = taken.length <= keep ? 1 : (taken.length - 1) / (keep - 1);
    for (let i = 0; i * step < taken.length; i++) this.frames.push(taken[Math.round(i * step)]);
  }

  /** Puts the pointer's tip at (x, y), with no frame. */
  async place(x: number, y: number): Promise<void> {
    await this.draw(x, y, false);
  }

  /** Moves the pointer to `target` (its middle, or `position` within it), then clicks it. */
  async click(target: Locator, position?: { x: number; y: number }): Promise<void> {
    const box = await target.boundingBox();
    if (!box) throw new Error(`nothing to click: ${target.toString()}`);
    const to = position
      ? { x: box.x + position.x, y: box.y + position.y }
      : { x: box.x + box.width / 2, y: box.y + box.height / 2 };
    const from = this.at;
    for (let i = 1; i <= MOVE_FRAMES; i++) {
      const t = i / MOVE_FRAMES;
      const eased = t < 0.5 ? 2 * t * t : 1 - (-2 * t + 2) ** 2 / 2;
      await this.draw(from.x + (to.x - from.x) * eased, from.y + (to.y - from.y) * eased, false);
      await this.shot(MOVE_MS);
    }
    await this.draw(to.x, to.y, true);
    await this.shot(180);
    await target.click({ position, timeout: 10_000 });
    await this.draw(to.x, to.y, false);
  }

  /** Writes `<base>-light.gif` and `<base>-dark.gif`, looping; the frames stay in `dir`. */
  write(base: string): void {
    for (const scheme of SCHEMES) {
      // ffmpeg's concat list, each frame with its hold. The last is named again: concat
      // holds a file only until the next one starts.
      const file = (f: Frame) => `file '${f.name}-${scheme}.png'`;
      const lines = this.frames.flatMap((f) => [file(f), `duration ${f.ms / 1000}`]);
      const last = this.frames.at(-1);
      if (last) lines.push(file(last));
      const list = join(this.dir, `${scheme}.txt`);
      writeFileSync(list, `${lines.join("\n")}\n`);
      const args = ["-v", "error", "-y", "-f", "concat", "-i", list, "-fps_mode", "vfr"];
      args.push("-vf", PALETTE, "-loop", "0", `${base}-${scheme}.gif`);
      try {
        execFileSync("ffmpeg", args, { stdio: ["ignore", "ignore", "pipe"] });
      } catch (e) {
        if ((e as NodeJS.ErrnoException).code === "ENOENT") {
          throw new Error("ffmpeg makes the animation: `brew install ffmpeg`", { cause: e });
        }
        throw e;
      }
    }
  }

  /** The pointer, its tip at (x, y), ringed in the accent while it clicks. */
  private async draw(x: number, y: number, ring: boolean): Promise<void> {
    this.at = { x, y };
    await this.page.evaluate(
      ({ x, y, ring }) => {
        let pointer = document.getElementById("reel-pointer");
        if (!pointer) {
          pointer = document.createElement("div");
          pointer.id = "reel-pointer";
          pointer.innerHTML =
            '<svg width="40" height="40" viewBox="0 0 40 40">' +
            '<circle cx="12" cy="12" r="11" fill="none" stroke-width="2.5"/>' +
            '<path d="M12 12v17l4.2-4 2.8 6.2 2.8-1.2-2.8-6.1h5.8z" fill="#111" stroke="#fff"' +
            ' stroke-width="1.4" stroke-linejoin="round"/></svg>';
          Object.assign(pointer.style, {
            position: "fixed",
            left: "0",
            top: "0",
            zIndex: "2147483647",
            pointerEvents: "none",
          });
          document.body.append(pointer);
        }
        pointer.style.transform = `translate(${x - 12}px, ${y - 12}px)`;
        const circle = pointer.querySelector("circle");
        if (circle) {
          circle.style.stroke = "var(--halo-accent)";
          circle.style.visibility = ring ? "visible" : "hidden";
        }
      },
      { x, y, ring },
    );
  }
}
