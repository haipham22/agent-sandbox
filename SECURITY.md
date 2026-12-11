# Security policy & threat model

agent-sandbox gives an AI agent on another machine access to a Docker daemon.
That is a high-trust action, so here is exactly what the sandbox protects,
what it deliberately does not, and what you should know before exposing it on
your network.

## Reporting a vulnerability

Please use GitHub's **private vulnerability reporting** on this repository
(Security → Report a vulnerability) rather than a public issue. For a project
whose entire purpose is isolation, a public pre-fix disclosure hurts every
user.

## What the sandbox guarantees

1. **Policy proxy (layer 1).** Every Docker API call — from MCP tools and
   from the docker CLI alike — is inspected by the same policy before it
   reaches the sandbox's daemon. Refused: privileged mode, extra
   capabilities, host devices (except `/dev/kvm` when the owner passes
   `--allow-kvm`), host namespace modes, unsafe security options,
   sysctls, custom runtimes, bind mounts of the sandbox's own filesystem
   (including a bind of `/`, which would expose the certificate store),
   any `docker.sock`, ports outside the allowed range, daemon-wide APIs
   (plugins, swarm, secrets…). Refusals quote the reason so the agent can
   adjust instead of working around.
2. **Container boundary (layer 2).** The sandbox is its own container
   (Docker-in-Docker needs `--privileged` — that is why the sandbox is never
   your daemon). Escaping the sandbox from an agent call takes a kernel
   vulnerability. On Docker Desktop, even then, the escape lands inside the
   Docker Desktop VM.
3. **Short-lived access.** MCP sessions unlock with a one-time token (single
   use, 5 minutes) and die with the agent's session (idle 12 h, hard cap
   24 h). The advanced docker-CLI path issues client certificates that live
   ~24 h. **Revoke** on the owner page rotates the certificate authority,
   kills every MCP session and every pending token immediately. Nothing on
   the agent machine outlives a revoke.

## The owner page is a trusted path

The owner UI talks to the sandbox's inner Docker daemon over its unix socket directly, bypassing the policy proxy that constrains agents. Whoever can open the owner page can stop, restart or remove any container in the sandbox and read their logs — this is why the page binds to localhost (or an explicit `--allow-hosts` IP) and refuses cross-site requests. The agent-side policy never applies to it.

## Long-lived access tokens

Access tokens (owner page → *Access tokens*, or `token --expires`) are
optional. They are stored only as SHA-256 hashes in the sandbox's state
volume, shown in full exactly once, and can be revoked one by one. A leaked
access token grants MCP access to that one sandbox until it expires or is
revoked — use short lifetimes and one token per person or project.

## What is deliberately NOT protected

- **MCP runs over plain HTTP on your LAN.** The agent machine installs no
  certificate; in exchange, anyone positioned to sniff your LAN could observe
  a token or hijack a running session. On a hostile network, do not use the
  MCP path — use the mTLS docker CLI path instead (mutual TLS 1.3, short-lived
  client certificates), or run the agent machine on a trusted segment.
- **The owner page has no login.** It is published on `127.0.0.1` only.
  `--allow-hosts 0.0.0.0` (or republishing the port yourself) makes it
  reachable from the whole network — everyone can then mint tokens and wipe
  the sandbox. Only do this on a network you trust.
- **Egress is open.** An agent can reach your LAN and the internet from
  inside the sandbox; the policy protects *your machine from the agent*, not
  the network from the agent. Restricting egress is on the roadmap.
- **Residual risk of Docker Desktop.** Folders Docker Desktop shares with its
  VM (`/Users`, `/home`) are reachable to a sandbox escape that breaks layer 2.
- **KVM passthrough (`--allow-kvm`).** Off by default. When turned on (Linux
  hosts with native Docker Engine only), inner containers may open `/dev/kvm`,
  exposing the host's KVM subsystem to the workload inside the sandbox. Enable
  it only for sandboxes that need hardware virtualization.
- **The MCP client IP is the Docker gateway.** Behind Docker Desktop,
  *Recent connections* shows the gateway address (often `192.168.65.1`), not
  the agent machine's real address. Use project labels to tell agents apart.

## Operational advice

- Treat a connection token like a password: paste it into the agent's chat,
  never into a shared document. Revoke if it went anywhere wrong.
- Use a distinct **project label** per agent/project — sessions are then
  distinguishable in *Recent connections*.
- `Docker-in-Docker` is privileged by necessity. Run the sandbox on a machine
  whose Docker you would be comfortable letting a kernel exploit touch, and
  keep the host's Docker Desktop/engine up to date.
- Log lines (one JSON line per request) never contain environment variables,
  build args or token material.
