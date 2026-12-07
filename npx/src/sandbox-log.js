// Turns the sandbox container's output into lines worth showing the owner.
// sandboxd writes JSON lines in log/slog's shape (time, level, msg, fields);
// dockerd writes logrus text. By default only sandboxd's own events and
// requests the policy refused are shown; --verbose shows everything.

/**
 * @param {string} line one raw output line
 * @param {boolean} verbose
 * @returns {string|null} the line to print, or null to hide it
 */
export function formatLogLine(line, verbose) {
  const trimmed = line.trim();
  if (!trimmed) return null;
  // A crash is never hidden, verbose or not.
  if (/^(panic:|goroutine \d+|\[signal )/.test(trimmed)) return trimmed;
  // The docker CLI's own output — errors (a port already in use, a missing
  // image) and first-run pull progress — is always worth showing.
  if (/^docker: /.test(trimmed) || /^(Unable to find image|Status: |Digest: )/.test(trimmed) || /: Pulling from /.test(trimmed)) {
    return `  ${trimmed}`;
  }
  let rec;
  try {
    rec = JSON.parse(trimmed);
  } catch {
    return verbose ? `  [dockerd] ${trimmed}` : null;
  }
  if (!rec || typeof rec !== 'object' || typeof rec.msg !== 'string') {
    return verbose ? `  ${trimmed}` : null;
  }
  const isRequest = rec.msg === 'api request';
  if (isRequest && rec.decision === 'allow' && !verbose) return null;

  const time = typeof rec.time === 'string' ? rec.time.slice(11, 19) : '';
  const level = String(rec.level ?? 'INFO').padEnd(5);
  if (isRequest) {
    const who = rec.cn ? ` ${rec.cn}` : '';
    const why = rec.reason ? ` — ${rec.reason}` : '';
    return `${time} ${level} ${rec.decision}${who} ${rec.method} ${rec.path}${why}`;
  }
  const fields = Object.entries(rec)
    .filter(([k]) => !['time', 'level', 'msg'].includes(k))
    .map(([k, v]) => `${k}=${typeof v === 'string' ? v : JSON.stringify(v)}`)
    .join(' ');
  return `${time} ${level} ${rec.msg}${fields ? ' ' + fields : ''}`;
}
