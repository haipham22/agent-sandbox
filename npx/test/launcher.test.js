import assert from 'node:assert/strict';
import { test } from 'node:test';

import { pickHostIP } from '../src/host-ip.js';
import { allocateInstance, validLabel } from '../src/instances.js';
import { banner, imageTag, kvmNotice, LaunchError, portsFromEnv, runArgs, uiHostOf } from '../src/launcher.js';
import { formatLogLine } from '../src/sandbox-log.js';

const v4 = (address, internal = false) => ({ address, family: 'IPv4', internal });

test('pickHostIP prefers wired LAN, skips virtual and overlay interfaces', () => {
  const got = pickHostIP({
    lo: [v4('127.0.0.1', true)],
    docker0: [v4('172.17.0.1')],
    'br-1234': [v4('172.18.0.1')],
    tailscale0: [v4('100.101.1.2')],
    CloudflareWARP: [v4('172.16.0.2')],
    wlp2s0: [v4('192.168.110.41')],
    enx00e04c: [v4('192.168.110.24'), { address: 'fe80::1', family: 'IPv6', internal: false }],
  });
  assert.equal(got.ip, '192.168.110.24');
  assert.deepEqual(got.candidates.map((c) => c.ip), ['192.168.110.24', '192.168.110.41']);
});

test('pickHostIP accepts numeric families and reports when nothing fits', () => {
  assert.equal(pickHostIP({ en0: [{ address: '10.0.0.7', family: 4, internal: false }] }).ip, '10.0.0.7');
  assert.equal(pickHostIP({ tailscale0: [v4('100.64.0.1')], lo: [v4('127.0.0.1', true)] }).ip, null);
  assert.equal(pickHostIP({ eth0: [v4('8.8.8.8')] }).ip, null, 'public addresses are not LAN');
});

test('runArgs publishes the UI on localhost only and keeps state in named volumes', () => {
  const args = runArgs({ image: 'agent-sandbox:dev', name: 'agent-sandbox', hostIP: '192.168.1.5' });
  assert.ok(args.includes('127.0.0.1:8080:8080'));
  assert.ok(args.includes('2378:2378'));
  assert.ok(args.includes('29300-29399:29300-29399'));
  assert.ok(args.includes('agent-sandbox-docker:/var/lib/docker'));
  assert.ok(args.includes('SANDBOX_HOST_IP=192.168.1.5'));
  assert.equal(args.at(-1), 'agent-sandbox:dev');
  assert.ok(!args.includes('--memory'));
  assert.ok(runArgs({ image: 'i', name: 'n', hostIP: 'x', memory: '6g' }).includes('6g'));
  assert.ok(!args.some((a) => a.startsWith('SANDBOX_HOST_IP_CANDIDATES=')), 'no candidates, no env');
  const withIPs = runArgs({ image: 'i', name: 'n', hostIP: '10.0.0.2', candidates: [{ ip: '10.0.0.2', name: 'en0' }, { ip: '10.1.0.9', name: 'wlan0' }] });
  assert.ok(withIPs.includes('SANDBOX_HOST_IP_CANDIDATES=10.0.0.2=en0,10.1.0.9=wlan0'));
});

test('formatLogLine shows sandboxd events and denies, hides noise unless verbose', () => {
  const event = JSON.stringify({ time: '2026-12-07T09:00:01.5Z', level: 'INFO', msg: 'listening', listener: 'MCP (HTTP)', port: 2378 });
  assert.equal(formatLogLine(event, false), '09:00:01 INFO  listening listener=MCP (HTTP) port=2378');

  // A crash is never hidden, verbose or not.
  assert.match(formatLogLine('panic: runtime error: invalid memory address', false), /^panic:/);
  assert.match(formatLogLine('goroutine 1 [running]:', false), /^goroutine/);
  assert.match(formatLogLine('[signal SIGSEGV: segmentation violation]', false), /\[signal/);

  const allow = JSON.stringify({ time: '2026-12-07T09:00:02Z', level: 'INFO', msg: 'api request', decision: 'allow', method: 'GET', path: '/v1/x' });
  assert.equal(formatLogLine(allow, false), null);
  assert.match(formatLogLine(allow, true), /allow GET \/v1\/x/);

  const deny = JSON.stringify({ time: '2026-12-07T09:00:03Z', level: 'WARN', msg: 'api request', decision: 'deny', cn: 'mcp-web', method: 'POST', path: '/containers/create', reason: 'agent-sandbox: nope' });
  assert.equal(formatLogLine(deny, false), '09:00:03 WARN  deny mcp-web POST /containers/create — agent-sandbox: nope');

  const cliErr = 'docker: Error response from daemon: ports are not available: exposing port TCP 0.0.0.0:29308';
  assert.equal(formatLogLine(cliErr, false), `  ${cliErr}`, 'docker CLI errors are never hidden');
  assert.match(formatLogLine('latest: Pulling from haipham22/agent-sandbox', false), /Pulling from/);

  const dockerd = 'time="2026-12-07T09:00:00Z" level=info msg="Starting up"';
  assert.equal(formatLogLine(dockerd, false), null);
  assert.match(formatLogLine(dockerd, true), /\[dockerd\]/);
});

test('banner tells the owner exactly what the agent machine needs', () => {
  const text = banner({ url: 'http://192.168.1.5:2378/mcp', setup: 'claude mcp add --transport http sandbox http://192.168.1.5:2378/mcp', token: 'a'.repeat(64) });
  assert.match(text, /claude mcp add --transport http sandbox http:\/\/192\.168\.1\.5:2378\/mcp/);
  assert.match(text, /a{64}/);
  assert.match(text, /http:\/\/localhost:8080/);

  const exposed = banner({ url: '', setup: '', token: '' }, { uiHost: '100.69.69.72' });
  assert.match(exposed, /http:\/\/100\.69\.69\.72:8080/);
  assert.doesNotMatch(exposed, /this machine only/);

test('uiHostOf falls back to 127.0.0.1 without a container', () => {
  assert.equal(uiHostOf('no-such-sandbox'), '127.0.0.1');
});
});

test('allocateInstance takes the next free block and skips used indexes', () => {
  const first = allocateInstance([], 'web-admin');
  assert.deepEqual(
    { container: first.container, mcp: first.mcp, ui: first.ui, range: [first.rangeStart, first.rangeEnd] },
    { container: 'agent-sandbox-web-admin', mcp: 2388, ui: 8081, range: [29400, 29499] },
  );
  // Index 1 taken (and 3): the next sandbox lands on index 2, never a used block.
  const next = allocateInstance([{ index: 1 }, { index: 3 }], 'qa');
  assert.equal(next.index, 2);
  assert.equal(next.mcp, 2398);
  assert.equal(next.rangeStart, 29500);
});

test('validLabel accepts container-safe names only', () => {
  for (const ok of ['web-admin', 'qa', 'a1_b2']) assert.ok(validLabel(ok), ok);
  for (const bad of ['', 'Web', 'dự-án', '-x', 'a b', '../x', 'x'.repeat(33)]) assert.ok(!validLabel(bad), bad);
});

test('portsFromEnv reads an added sandbox\'s ports and defaults the rest', () => {
  assert.deepEqual(
    portsFromEnv(['PATH=/usr/bin', 'SANDBOX_MCP_PORT=2388', 'SANDBOX_UI_PORT=8081', 'SANDBOX_PORT_RANGE=29400-29499', '']),
    { mcp: 2388, ui: 8081, range: '29400-29499' },
  );
  assert.deepEqual(portsFromEnv(['SANDBOX_HOST_IP=10.0.0.5']), { mcp: 2378, ui: 8080, range: '29300-29399' });
});

test('runArgs publishes an added sandbox 1:1 and tells sandboxd its ports', () => {
  const inst = allocateInstance([], 'web-admin');
  const args = runArgs({ image: 'img', name: inst.container, hostIP: '10.0.0.5', inst });
  const joined = args.join(' ');
  for (const want of ['-p 2388:2388', '-p 127.0.0.1:8081:8081', '-p 29400-29499:29400-29499',
    'SANDBOX_MCP_PORT=2388', 'SANDBOX_UI_PORT=8081', 'SANDBOX_PORT_RANGE=29400-29499', 'SANDBOX_ENROLL_PORT=2387', 'SANDBOX_API_PORT=2386']) {
    assert.ok(joined.includes(want), `missing ${want} in: ${joined}`);
  }
  // The default sandbox keeps its historical ports and needs no overrides.
  const def = runArgs({ image: 'img', name: 'agent-sandbox', hostIP: '10.0.0.5' }).join(' ');
  assert.ok(def.includes('-p 2378:2378') && !def.includes('SANDBOX_MCP_PORT'), def);
});

test('imageTag pins a published launcher to its own image and a checkout to next', () => {
  assert.equal(imageTag('0.2.0'), '0.2.0');
  assert.equal(imageTag('0.2.1-next.57'), '0.2.1-next.57');
  assert.equal(imageTag('0.0.0-dev'), 'next');
});

test('runArgs passes SANDBOX_ALLOW_KVM only with --allow-kvm', () => {
  const base = { image: 'i', name: 'n', hostIP: '10.0.0.5' };
  assert.ok(!runArgs(base).includes('SANDBOX_ALLOW_KVM=true'));
  const args = runArgs({ ...base, kvm: true });
  assert.ok(args.includes('SANDBOX_ALLOW_KVM=true'));
  assert.equal(args[args.indexOf('--device') + 1], '/dev/kvm');
  assert.equal(args.at(-1), 'i', 'the image stays last');
});

test('kvmNotice refuses hosts without KVM and Docker Desktop', () => {
  assert.throws(() => kvmNotice(() => false, () => 'Ubuntu 26.04'), LaunchError);
  assert.throws(() => kvmNotice(() => true, () => 'Docker Desktop'), /Docker Desktop/);
  assert.match(kvmNotice(() => true, () => 'Ubuntu 26.04 LTS'), /allow-kvm/);
});
