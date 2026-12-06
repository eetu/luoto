// The product's name where the UI uses it as a name: its storage keys and the terminal
// socket's subprotocol (`NAME` in `shared/src/identity.rs`). `src/app.html` can't import
// this, so its theme key is written out there.

export const NAME = "luoto";

/** The key of a value the UI keeps in localStorage or sessionStorage: `luoto:<name>`. */
export function storageKey(name: string): string {
  return `${NAME}:${name}`;
}
