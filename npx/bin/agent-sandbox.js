#!/usr/bin/env node
// npx -y @haipham22/agent-sandbox [up]   run the sandbox here (foreground)
// npx -y @haipham22/agent-sandbox token  print a one-time token for the agent

import { parseArgs } from 'node:util';

import { add, down, LaunchError, list, token, up } from '../src/launcher.js';

const HELP = `agent-sandbox — a private Docker daemon for AI agents on other machines

Usage:
  npx -y @haipham22/agent-sandbox [up]          run the sandbox on this machine (Ctrl+C stops it)
  npx -y @haipham22/agent-sandbox token         print a fresh one-time token for the agent
  npx -y @haipham22/agent-sandbox add <label>   start another, fully isolated sandbox (own daemon + ports)
  npx -y @haipham22/agent-sandbox list          show running sandboxes and their ports
  npx -y @haipham22/agent-sandbox down [label]  stop one sandbox, or all of them (volumes are kept)

Options:
  --host-ip <ip>     LAN IP the agent machine reaches this host at (auto-detected)
  --label <name>     project label for the token (letters, digits, dashes)
  --image <ref>      sandbox image (default: the image of this launcher's version)
  --memory <size>    memory limit for the sandbox, e.g. 6g
  --allow-hosts <ip> publish the owner page on this address instead of 127.0.0.1
                     (e.g. 0.0.0.0 = every LAN machine can open it — it has no login)
  --allow-kvm        let containers in the sandbox map /dev/kvm (Android emulators,
                     other hardware VMs); Linux hosts with KVM only
  --verbose          show every log line, including dockerd and allowed requests
  --sandbox <name>   token: address a specific sandbox instance (default: sandbox)
  --expires <dur>    token: 1w | 1m | 3m | 1y | forever | YYYY-MM-DD (long-lived token)
  --shell            token: print a docker context command for macOS/Linux instead
  --powershell       token: print a docker context command for Windows instead
  -h, --help         show this help

The agent machine plugs in the MCP URL once and installs nothing:
  claude mcp add --transport http sandbox http://<host-ip>:2378/mcp
`;

async function main() {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: {
      'host-ip': { type: 'string' },
      label: { type: 'string' },
      image: { type: 'string' },
      'allow-hosts': { type: 'string' },
      'allow-kvm': { type: 'boolean' },
      sandbox: { type: 'string' },
      expires: { type: 'string' },
      memory: { type: 'string' },
      verbose: { type: 'boolean' },
      shell: { type: 'boolean' },
      powershell: { type: 'boolean' },
      help: { type: 'boolean', short: 'h' },
    },
  });
  const cmd = positionals[0] ?? 'up';
  if (values.help || cmd === 'help') {
    process.stdout.write(HELP);
    return 0;
  }
  if (cmd === 'up') {
    return up({ hostIP: values['host-ip'], label: values.label, image: values.image, memory: values.memory, verbose: values.verbose, allowHosts: values['allow-hosts'], allowKVM: values['allow-kvm'] });
  }
  if (cmd === 'token') {
    const format = values.shell ? 'shell' : values.powershell ? 'powershell' : 'mcp';
    await token({ label: values.label, format, sandbox: values.sandbox ?? 'sandbox', expires: values.expires ?? '' });
    return 0;
  }
  if (cmd === 'add') {
    const lbl = positionals[1];
    if (!lbl) { process.stderr.write('agent-sandbox: add needs a label: add <label>\n'); return 2; }
    return add(lbl, { hostIP: values['host-ip'], image: values.image, memory: values.memory, allowKVM: values['allow-kvm'] });
  }
  if (cmd === 'list') return list();
  if (cmd === 'down') return down(positionals[1]);
  process.stderr.write(`agent-sandbox: unknown command "${cmd}"\n\n${HELP}`);
  return 2;
}

main().then(
  (code) => process.exit(code),
  (err) => {
    process.stderr.write(`agent-sandbox: ${err instanceof LaunchError || err?.code === 'ERR_PARSE_ARGS_UNKNOWN_OPTION' ? err.message : err?.stack ?? err}\n`);
    process.exit(1);
  },
);
