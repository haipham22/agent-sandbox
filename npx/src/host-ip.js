// Picks the LAN IP other machines should use to reach this host, from
// os.networkInterfaces(). The sandbox container cannot see the host's
// interfaces, so the launcher detects the IP and passes SANDBOX_HOST_IP.

// Virtual and overlay interfaces other LAN machines cannot reach through.
const SKIP = /^(lo|docker|br-|veth|virbr|vmnet|vboxnet|tailscale|utun|wg|zt|tun|tap|cni|flannel|cali|warp|cloudflare)/i;

/** @param {string} ip */
function isPrivateV4(ip) {
  const [a, b] = ip.split('.').map(Number);
  return a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);
}

/** Wired first (en*, eth*), then Wi-Fi (wl*), then anything else. */
function rank(name) {
  if (/^(en|eth)/i.test(name)) return 0;
  if (/^(wl|wlan|wifi)/i.test(name)) return 1;
  return 2;
}

/**
 * @param {Record<string, Array<{address: string, family: string|number, internal: boolean}>>} interfaces
 * @returns {{ip: string|null, candidates: Array<{name: string, ip: string}>}}
 */
export function pickHostIP(interfaces) {
  const candidates = [];
  for (const [name, addrs] of Object.entries(interfaces ?? {})) {
    if (SKIP.test(name)) continue;
    for (const a of addrs ?? []) {
      const v4 = a.family === 'IPv4' || a.family === 4;
      if (v4 && !a.internal && isPrivateV4(a.address)) candidates.push({ name, ip: a.address });
    }
  }
  candidates.sort((x, y) => rank(x.name) - rank(y.name));
  return { ip: candidates[0]?.ip ?? null, candidates };
}
