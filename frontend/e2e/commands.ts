import { readFileSync } from "node:fs";

// The commands the UI shows that the specs expect, one a line: luoto's own tests parse each
// with its command line (`cli/src/doc_tests.rs`), so one the CLI no longer takes fails there.
const commands = new Set(
  readFileSync(new URL("fixtures/commands.txt", import.meta.url), "utf8")
    .split("\n")
    .filter(Boolean),
);

/** `cmd`, which a spec expects the UI to show; it has to be in `fixtures/commands.txt`. */
export const command = (cmd: string): string => {
  if (!commands.has(cmd)) throw new Error(`\`${cmd}\` is not in e2e/fixtures/commands.txt`);
  return cmd;
};

/** Whether `cmd` is in `fixtures/commands.txt`. */
export const known = (cmd: string): boolean => commands.has(cmd);
