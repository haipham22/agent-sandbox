// The host-side launcher: runs the agent-sandbox container in the foreground
// on this machine's own Docker, prints what the agent machine needs (the MCP
// URL and a one-time token), and stops the sandbox on Ctrl+C. It only drives
// the local docker CLI and the sandbox UI on 127.0.0.1 — nothing else.

import { spawn, spawnSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { networkInterfaces } from 'node:os';
import { createInterface } from 'node:readline';

import { pickHostIP } from './host-ip.js';
import { allocateInstance, BASE, validLabel } from './instances.js';
import { formatLogLine } from './sandbox-log.js';

const { version } = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));

/**
 * The image tag a launcher version runs: a published launcher pulls the image
 * built in the same release run (0.2.0 → :0.2.0, 0.2.1-next.57 → :0.2.1-next.57),
 * so launcher and sandboxd never drift apart; a source checkout (*-dev) follows main.
 */
export function imageTag(v) {
  return v.endsWith('-dev') ? 'next' : v;
}

export const DEFAULTS = {
  image: `ghcr.io/haipham22/agent-sandbox:${imageTag(version)}`,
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

/** --allow-kvm: refuse early when the host has no KVM (macOS, Windows, nested VMs without it). */
export function kvmNotice(exists = existsSync, engineOS = () => docker(['info', '--format', '{{.OperatingSystem}}'])) {
  if (!exists('/dev/kvm')) {
    throw new LaunchError('--allow-kvm needs /dev/kvm on this machine (Linux with virtualization enabled); it is not here');
  }
  // Docker Desktop runs containers in its own VM, which has no /dev/kvm even
  // when the host does — the sandbox would start but every KVM container fail.
  if (/docker desktop/i.test(engineOS() ?? '')) {
    throw new LaunchError('--allow-kvm needs Docker Engine running natively on Linux; Docker Desktop runs containers in a VM without /dev/kvm (install docker-ce and use: docker context use default)');
  }
  return '  --allow-kvm: containers in this sandbox may map /dev/kvm (hardware VMs such as Android emulators) — a wider kernel surface than the default.\n';
}

/** The arguments of `docker run` for the sandbox (exported for tests). */
export function runArgs({ image, name, hostIP, memory, candidates = [], uiBind = DEFAULTS.uiBind, inst = null, kvm = false }) {
  const d = DEFAULTS;
  // Every port is published 1:1 (host = container). sandboxd advertises the
  // ports it listens on — in the MCP URL, the docker CLI commands and every
  // "Reachable at http://IP:PORT" — so an added sandbox must listen on its own
  // host ports, or it would point agents at the default sandbox's ports.
  const p = inst
    ? { api: inst.api, enroll: inst.enroll, mcp: inst.mcp, ui: inst.ui, range: `${inst.rangeStart}-${inst.rangeEnd}` }
    : { api: d.apiPort, enroll: d.enrollPort, mcp: d.mcpPort, ui: d.uiPort, range: d.portRange };
  const args = [
    'run', '--rm', '--name', name, '--privileged',
    '-p', `${p.api}:${p.api}`,
    '-p', `${p.enroll}:${p.enroll}`,
    '-p', `${p.mcp}:${p.mcp}`,
    '-p', `${uiBind}:${p.ui}:${p.ui}`, // owner page stays local unless --allow-hosts
    '-p', `${p.range}:${p.range}`,
    // Named volumes: images and certificates survive between runs.
    '-v', `${name}-docker:/var/lib/docker`,
    '-v', `${name}-state:/var/lib/agent-sandbox`,
    '-e', `SANDBOX_HOST_IP=${hostIP}`,
  ];
  if (inst) {
    args.push(
      '-e', `SANDBOX_API_PORT=${p.api}`,
      '-e', `SANDBOX_ENROLL_PORT=${p.enroll}`,
      '-e', `SANDBOX_MCP_PORT=${p.mcp}`,
      '-e', `SANDBOX_UI_PORT=${p.ui}`,
      '-e', `SANDBOX_PORT_RANGE=${p.range}`,
    );
  }
  // The container cannot see the host's interfaces: hand over the LAN IPs so
  // the owner page offers them as one-click choices.
  if (candidates.length) {
    args.push('-e', `SANDBOX_HOST_IP_CANDIDATES=${candidates.map((c) => `${c.ip}=${c.name}`).join(',')}`);
  }
  // --privileged does not reliably carry /dev/kvm into the sandbox (it did
  // not on a Docker 28 Linux host), so map it explicitly, then tell the
  // policy proxy that inner containers may map it too.
  if (kvm) args.push('--device', '/dev/kvm', '-e', 'SANDBOX_ALLOW_KVM=true');
  if (memory) args.push('--memory', memory);
  args.push(image);
  return args;
}

async function waitReady(child, deadline, uiHost = DEFAULTS.uiBind) {
  while (Date.now() < deadline) {
    if (child.exitCode !== null) return false;
    // sandboxd opens its listeners only after the inner dockerd is ready, so
    // the owner page answering means the whole sandbox is up. Probe the same
    // address the UI is published on — with --allow-hosts localhost refuses.
    try {
      const r = await fetch(`http://${uiHost}:${DEFAULTS.uiPort}/`);
      if (r.ok) return true;
    } catch { /* not up yet */ }
    await new Promise((resolve) => setTimeout(resolve, 1000));
  }
  return false;
}

export function banner(info, { label, uiHost = DEFAULTS.uiBind } = {}) {
  const who = label ? ` (project: ${label})` : '';
  const uiURL = `http://${uiHost === DEFAULTS.uiBind ? 'localhost' : uiHost}:${DEFAULTS.uiPort}`;
  return [
    '',
    `  agent-sandbox is running${who} — Ctrl+C stops it.`,
    '',
    `  Owner page${uiHost === DEFAULTS.uiBind ? ' (this machine only)' : ` (via --allow-hosts ${uiHost})`}:  ${uiURL}`,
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
 * @param {{image?: string, hostIP?: string, label?: string, memory?: string, verbose?: boolean, allowHosts?: string, allowKVM?: boolean, out?: NodeJS.WritableStream}} opts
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
  if (opts.allowKVM) out.write(kvmNotice());
  const dbgArgs = runArgs({ image: opts.image ?? DEFAULTS.image, name, hostIP, memory: opts.memory, candidates: pick.candidates, uiBind, kvm: opts.allowKVM });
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
  const uiHost = opts.allowHosts ?? DEFAULTS.uiBind;
  if (await waitReady(child, Date.now() + READY_TIMEOUT_MS, uiHost)) {
    // The UI answers but a mint right after can still lose a race (port
    // proxy, sandbox warming up): retry briefly instead of scaring the user.
    let info = null;
    let lastErr = null;
    for (let i = 0; i < 5 && !info; i++) {
      if (i) await new Promise((resolve) => setTimeout(resolve, 2000));
      try {
        info = await mintToken({ format: 'mcp', label: opts.label, uiHost });
      } catch (err) {
        lastErr = err;
      }
    }
    if (info) {
      out.write(banner(info, { label: opts.label, uiHost }) + '\n');
    } else {
      out.write(`  The sandbox is up but no one-time token could be minted: ${lastErr.message}\n`);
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
export async function token({ label = '', format = 'mcp', sandbox = 'sandbox', expires = '', out = process.stdout } = {}) {
  const uiHost = uiHostOf(sandbox);
  if (expires) {
    const r = await fetch(`http://${uiHost}:${uiPortOf(sandbox)}/api/tokens`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ label, expires }),
    });
    const body = await r.json().catch(() => ({}));
    if (!r.ok) throw new LaunchError(body.message ?? `HTTP ${r.status}`);
    out.write(`${body.token}\n\n  Long-lived access token for "${body.label}"${body.expiresAt ? ` — expires ${body.expiresAt}` : ' — never expires'}.\n  Run once on the agent machine (the token is inside), then restart Claude Code:\n    ${body.setup}\n  Revoke it any time next to the token on the owner page.\n`);
    return;
  }
  const info = await mintToken({ format, label, uiPort: uiPortOf(sandbox), uiHost });
  if (format === 'mcp') {
    out.write(`${info.token}\n\n  One-time, expires in 5 minutes. Paste it into the agent's chat.\n  Not plugged in yet? On the agent machine: ${info.setup}\n`);
  } else {
    out.write(`${info.command}\n`);
  }
}

/** The address an instance's owner page is published on: --allow-hosts binds
    a specific IP (localhost then refuses), anything else keeps 127.0.0.1. */
export function uiHostOf(sandbox) {
  const name = sandbox === 'sandbox' ? 'agent-sandbox' : `agent-sandbox-${sandbox}`;
  const r = spawnSync('docker', ['inspect', '-f', '{{json .HostConfig.PortBindings}}', name], { encoding: 'utf8' });
  let bindings;
  try {
    bindings = JSON.parse(r.stdout || '');
  } catch {
    return DEFAULTS.uiBind;
  }
  const entry = bindings && bindings[`${DEFAULTS.uiPort}/tcp`];
  const ip = entry && entry[0] && entry[0].HostIp;
  return ip && ip !== '0.0.0.0' ? ip : DEFAULTS.uiBind;
}

/** The published owner-page port of one sandbox instance. */
export function uiPortOf(sandbox) {
  const name = sandbox === 'sandbox' ? 'agent-sandbox' : `agent-sandbox-${sandbox}`;
  const p = instancePorts(name);
  if (!p) throw new LaunchError(`no sandbox named "${sandbox}" is running — see: npx -y @haipham22/agent-sandbox list`);
  return p.ui;
}

/** mintToken against a specific instance's owner page. */
export async function mintToken({ format = 'mcp', label = '', uiPort = DEFAULTS.uiPort, uiHost = DEFAULTS.uiBind } = {}) {
  const q = new URLSearchParams({ format });
  if (label) q.set('label', label);
  let res;
  try {
    res = await fetch(`http://${uiHost}:${uiPort}/api/connect/token?${q}`, {
      method: 'POST',
      headers: { Accept: 'application/json' },
    });
  } catch (err) {
    const why = err.cause?.code ?? err.message;
    throw new LaunchError(`cannot reach the owner page (${why}) — if the sandbox is meant to be up, start it with: npx -y @haipham22/agent-sandbox`);
  }
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw new LaunchError(body.message ?? `the sandbox refused (HTTP ${res.status})`);
  return body;
}

/* --- multiple instances --- */

function containerList() {
  const r = spawnSync('docker', ['ps', '-a', '--format', '{{.Names}}\t{{.Status}}', '--filter', 'name=^agent-sandbox'], { encoding: 'utf8' });
  return (r.stdout || '').split('\n').filter(Boolean).map((line) => {
    const [name, status = ''] = line.split('\t');
    return { name, status };
  });
}

/* A sandbox's ports, read from its own SANDBOX_* environment (ports are
   published 1:1, so these are also the host ports). Missing variables mean
   the default sandbox's values. */
export function portsFromEnv(envLines) {
  const env = Object.fromEntries(envLines.filter((l) => l.includes('=')).map((l) => [l.slice(0, l.indexOf('=')), l.slice(l.indexOf('=') + 1)]));
  return {
    mcp: Number(env.SANDBOX_MCP_PORT ?? DEFAULTS.mcpPort),
    ui: Number(env.SANDBOX_UI_PORT ?? DEFAULTS.uiPort),
    range: env.SANDBOX_PORT_RANGE ?? DEFAULTS.portRange,
  };
}

function instancePorts(container) {
  const r = spawnSync('docker', ['inspect', '-f', '{{range .Config.Env}}{{println .}}{{end}}', container], { encoding: 'utf8' });
  if (r.status !== 0) return null;
  return portsFromEnv((r.stdout || '').split('\n'));
}

export function add(label, opts = {}) {
  const out = opts.out ?? process.stdout;
  if (!validLabel(label)) {
    throw new LaunchError(`the label must be lowercase letters, digits, dashes or underscores (max 32): "${label}"`);
  }
  if (docker(['version', '--format', '{{.Server.Version}}']) === null) {
    throw new LaunchError('Docker is not reachable — install or start Docker and try again');
  }
  const mine = containerList().filter((c) => c.name === `agent-sandbox-${label}`);
  if (mine.length && mine[0].status.startsWith('Up')) {
    throw new LaunchError(`a sandbox named "agent-sandbox-${label}" is already running — see: npx -y @haipham22/agent-sandbox list`);
  }
  const existing = containerList()
    .filter((c) => /^agent-sandbox/.test(c.name) && c.name !== 'agent-sandbox')
    .map((c, i) => ({ index: i + 1, label: c.name.replace('agent-sandbox-', '') }));
  const inst = allocateInstance(existing, label);

  const pick = pickHostIP(networkInterfaces());
  let hostIP = opts.hostIP;
  if (!hostIP) {
    if (!pick.ip) throw new LaunchError('no LAN IPv4 address found — pass one with --host-ip <ip>');
    hostIP = pick.ip;
  }
  if (opts.allowKVM) out.write(kvmNotice());
  const args = runArgs({ image: opts.image ?? DEFAULTS.image, name: inst.container, hostIP, memory: opts.memory, uiBind: DEFAULTS.uiBind, inst, kvm: opts.allowKVM });
  // A labelled instance carries its name: the MCP server name, context name
  // and project label inside all follow it.
  const nameIdx = args.indexOf('--name');
  args.splice(nameIdx + 2, 0, '-e', `SANDBOX_NAME=${label}`);
  const child = spawn('docker', args, { stdio: ['ignore', 'pipe', 'pipe'] });
  out.write(`  Starting sandbox "${label}" (MCP :${inst.mcp}, UI :${inst.ui}, app ports ${inst.rangeStart}-${inst.rangeEnd})…\n`);
  out.write(`  Attach to its logs later with:  docker logs -f ${inst.container}\n`);
  child.unref();
  out.write(`  Once it is up (a few seconds), mint its token:\n`);
  out.write(`    npx -y @haipham22/agent-sandbox token --sandbox ${label} --label ${label}\n`);
  out.write(`  Owner page of this instance: http://localhost:${inst.ui} — create more:\n`);
  out.write(`    npx -y @haipham22/agent-sandbox add <another-label>\n`);
  return 0;
}

export function list() {
  const out = opts_list_out();
  const all = containerList().filter((c) => /^agent-sandbox/.test(c.name));
  if (!all.length) { out.write('  No sandboxes yet — start one with: npx -y @haipham22/agent-sandbox up\n'); return 0; }
  for (const c of all) {
    const label = c.name === 'agent-sandbox' ? 'sandbox' : c.name.replace('agent-sandbox-', '');
    const p = /^Up/.test(c.status) ? instancePorts(c.name) : null;
    const where = p ? `  MCP :${p.mcp}  owner page http://localhost:${p.ui}  app ports ${p.range}` : '';
    out.write(`  ${label.padEnd(16)} ${c.status}${where}\n`);
  }
  return 0;
}

let listOut = process.stdout;
export function setListOut(o) { listOut = o; }
function opts_list_out() { return listOut; }

export function down(label) {
  const all = containerList().filter((c) => /^agent-sandbox/.test(c.name));
  const targets = label ? all.filter((c) => c.name === `agent-sandbox-${label}` || c.name === 'agent-sandbox' && label === 'sandbox')
                        : all;
  if (!targets.length) { throw new LaunchError(label ? `no sandbox named "${label}"` : 'no sandboxes running'); }
  for (const t of targets) {
    out_write(`  Stopping ${t.name}…\n`);
    spawn('docker', ['stop', '-t', String(STOP_TIMEOUT_S), t.name], { stdio: 'ignore' });
  }
  return 0;
}

function out_write(s) { process.stdout.write(s); }
