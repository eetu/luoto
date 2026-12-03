/** A Mac (or iPad), whose shortcuts use ⌘ where others use Ctrl. */
export const MAC = typeof navigator !== "undefined" && /Mac|iPhone|iPad/.test(navigator.platform);
