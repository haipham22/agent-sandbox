// The host-side launcher: runs the agent-sandbox container in the foreground
// on this machine's own Docker, prints what the agent machine needs (the MCP
// URL and a one-time token), and stops the sandbox on Ctrl+C. It only drives
// the local docker CLI and the sandbox UI on 127.0.0.1 — nothing else.

import { spawn, spawnSync } from 'node:child_process';
import { networkInterfaces } from 'node:os';
import { createInterface } from 'node:readline';

import { pickHostIP } from './host-ip.js';
import { formatLogLine } from './sandbox-log.js';

export const DEFAULTS = {
  image: 'ghcr.io/haipham22/agent-sandbox:latest',
  name: 'agent-sandbox',
  apiPort: 2376,
  enrollPort: 2377,
  mcpPort: 2378,
  uiPort: 8080,
  uiBind: '127.0.0.1', // the owner page stays on this machine unless --allow-hosts says otherwise
  portRange: '29300-29399',
};

const READY_TIMEOUT_MS = 5 * 60_000; // first run pulls the image
const STOP_TIMEOUT_S = 20;

export class LaunchError extends Error {}

/** Runs docker synchronously and returns trimmed stdout (null on failure). */
function docker(args) {
  const r = spawnSync('docker', args, { encoding: 'utf8' });
  return r.status === 0 ? r.stdout.trim() : null;
}

/** The arguments of `docker run` for the sandbox (exported for tests). */
export function runArgs({ image, name, hostIP, memory, candidates = [], uiBind = DEFAULTS.uiBind }) {
  const d = DEFAULTS;
  const args = [
    'run', '--rm', '--name', name, '--privileged',
    '-p', `${d.apiPort}:${d.apiPort}`,
    '-p', `${d.enrollPort}:${d.enrollPort}`,
    '-p', `${d.mcpPort}:${d.mcpPort}`,
    '-p', `${uiBind}:${d.uiPort}:${d.uiPort}`, // owner page stays local unless --allow-hosts
    '-p', `${d.portRange}:${d.portRange}`,
    // Named volumes: images and certificates survive between runs.
    '-v', `${name}-docker:/var/lib/docker`,
    '-v', `${name}-state:/var/lib/agent-sandbox`,
    '-e', `SANDBOX_HOST_IP=${hostIP}`,
  ];
  // The container cannot see the host's interfaces: hand over the LAN IPs so
  // the owner page offers them as one-click choices.
  if (candidates.length) {
    args.push('-e', `SANDBOX_HOST_IP_CANDIDATES=${candidates.map((c) => `${c.ip}=${c.name}`).join(',')}`);
  }
  if (memory) args.push('--memory', memory);
  args.push(image);
  return args;
}

/** Asks the sandbox UI (127.0.0.1 only) for a one-time token. */
export async function mintToken({ format = 'mcp', label = '' } = {}) {
  const q = new URLSearchParams({ format });
  if (label) q.set('label', label);
  let res;
  try {
    res = await fetch(`http://127.0.0.1:${DEFAULTS.uiPort}/api/connect/token?${q}`, {
      method: 'POST',
      headers: { Accept: 'application/json' },
    });
  } catch {
    throw new LaunchError('the sandbox is not running on this machine — start it with: npx -y @haipham22/agent-sandbox');
  }
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw new LaunchError(body.message ?? `the sandbox refused (HTTP ${res.status})`);
  return body;
}

async function waitReady(child, deadline) {
  while (Date.now() < deadline) {
    if (child.exitCode !== null) return false;
    // sandboxd opens its listeners only after the inner dockerd is ready, so
    // the owner page answering means the whole sandbox is up.
    try {
      const r = await fetch(`http://127.0.0.1:${DEFAULTS.uiPort}/`);
      if (r.ok) return true;
    } catch { /* not up yet */ }
    await new Promise((resolve) => setTimeout(resolve, 1000));
  }
  return false;
}

export function banner(info, { label } = {}) {
  const who = label ? ` (project: ${label})` : '';
  return [
    '',
    `  agent-sandbox is running${who} — Ctrl+C stops it.`,
    '',
    `  Owner page (this machine only):  http://localhost:${DEFAULTS.uiPort}`,
    '',
    '  Send these two things to the person using the agent machine:',
    '',
    '  1. Run once on the agent machine (installs nothing), then restart Claude Code:',
    `       ${info.setup}`,
    '',
    '  2. Paste this token into the agent\'s chat (one-time, expires in 5 minutes):',
    `       ${info.token}`,
    '',
    '  Token expired, or a new session? Click "Generate token" on the owner page,',
    '  or run in ANOTHER terminal (keep this one open):  npx -y @haipham22/agent-sandbox token',
    '',
  ].join('\n');
}

/**
 * Starts the sandbox in the foreground. Resolves with the exit code.
 * @param {{image?: string, hostIP?: string, label?: string, memory?: string, verbose?: boolean, allowHosts?: string, out?: NodeJS.WritableStream}} opts
 */
export async function up(opts = {}) {
  const out = opts.out ?? process.stdout;
  const name = DEFAULTS.name;
  if (docker(['version', '--format', '{{.Server.Version}}']) === null) {
    throw new LaunchError('Docker is not reachable — install or start Docker (Docker Desktop or Docker Engine) and try again');
  }
  const state = docker(['container', 'inspect', '--format', '{{.State.Status}}', name]);
  if (state === 'running') {
    throw new LaunchError(`a sandbox named "${name}" is already running — get a token with: npx -y @haipham22/agent-sandbox token`);
  }
  if (state !== null) docker(['rm', '-f', name]); // leftover from a crash

  const pick = pickHostIP(networkInterfaces());
  let hostIP = opts.hostIP;
  if (!hostIP) {
    if (!pick.ip) throw new LaunchError('no LAN IPv4 address found — pass one with --host-ip <ip>');
    hostIP = pick.ip;
    if (pick.candidates.length > 1) {
      out.write(`  Using LAN IP ${hostIP} (${pick.candidates[0].name}). This machine has ${pick.candidates.length} LAN IPs — if the agent machine is on another network, pick the right one on the owner page.\n`);
    }
  }

  const uiBind = opts.allowHosts ?? DEFAULTS.uiBind;
  if (uiBind !== DEFAULTS.uiBind) {
    out.write(`  --allow-hosts ${uiBind}: the owner page (no login!) is now reachable from ${uiBind} — every machine on the network can open it.\n`);
  }
  const dbgArgs = runArgs({ image: opts.image ?? DEFAULTS.image, name, hostIP, memory: opts.memory, candidates: pick.candidates, uiBind });
  console.error('[dbg] spawn:', 'docker', dbgArgs.join(' '));
  const child = spawn('docker', dbgArgs,
    { stdio: ['ignore', 'pipe', 'pipe'] });
  for (const stream of [child.stdout, child.stderr]) {
    createInterface({ input: stream }).on('line', (line) => {
      const shown = formatLogLine(line, Boolean(opts.verbose));
      if (shown) out.write(shown + '\n');
    });
  }

  let stopping = false;
  const stop = () => {
    if (stopping) { child.kill('SIGKILL'); return; } // second Ctrl+C: give up waiting
    stopping = true;
    out.write('\n  Stopping the sandbox…\n');
    spawn('docker', ['stop', '-t', String(STOP_TIMEOUT_S), name], { stdio: 'ignore' });
  };
  process.on('SIGINT', stop);
  process.on('SIGTERM', stop);

  const exited = new Promise((resolve) => child.on('exit', (code) => resolve(code ?? 1)));
  if (await waitReady(child, Date.now() + READY_TIMEOUT_MS)) {
    try {
      out.write(banner(await mintToken({ format: 'mcp', label: opts.label }), { label: opts.label }) + '\n');
    } catch (err) {
      out.write(`  The sandbox is up but no token could be minted: ${err.message}\n`);
    }
  } else if (child.exitCode === null) {
    out.write('  The sandbox did not become ready in time — run with --verbose to see why.\n');
  }
  const code = await exited;
  process.off('SIGINT', stop);
  process.off('SIGTERM', stop);
  return stopping ? 0 : code;
}

/**
 * Prints a fresh token (MCP) or a docker context command (--shell /
 * --powershell) for a sandbox already running on this machine.
 */
export async function token({ label = '', format = 'mcp', out = process.stdout } = {}) {
  const info = await mintToken({ format, label });
  if (format === 'mcp') {
    out.write(`${info.token}\n\n  One-time, expires in 5 minutes. Paste it into the agent's chat.\n  Not plugged in yet? On the agent machine: ${info.setup}\n`);
  } else {
    out.write(`${info.command}\n`);
  }
}
