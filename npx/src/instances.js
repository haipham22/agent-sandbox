// Instance naming and port allocation for multiple sandboxes on one host.
// The default instance ("sandbox") keeps the historical ports; each added
// instance takes the next free block of 10 (API/enroll/MCP) + 1 (UI) and the
// next free 100-port app range.

export const BASE = { api: 2376, enroll: 2377, mcp: 2378, ui: 8080, range: 29300 };

/**
 * @param {{index: number, label: string}[]} existing instance indexes already in use
 * @param {string} label the new instance's project label
 * @returns {{container: string, label: string, index: number, api: number, enroll: number, mcp: number, ui: number, rangeStart: number, rangeEnd: number}}
 */
export function allocateInstance(existing, label) {
  const taken = new Set(existing.map((e) => e.index));
  let index = 1; // 0 is the default "sandbox" instance
  while (taken.has(index)) index++;
  const i = index * 10;
  return {
    container: `agent-sandbox-${label}`,
    label,
    index,
    api: BASE.api + i,
    enroll: BASE.enroll + i,
    mcp: BASE.mcp + i,
    ui: BASE.ui + index,
    rangeStart: BASE.range + index * 100,
    rangeEnd: BASE.range + index * 100 + 99,
  };
}

/** Validates a label for use as container name / project name. */
export function validLabel(label) {
  return /^[a-z0-9][a-z0-9_-]{0,31}$/.test(label);
}
