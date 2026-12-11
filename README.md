# agent-sandbox

A private Docker daemon for AI agents on other machines in your LAN.

An AI agent (Claude Code, or any MCP client) running on another computer — a
shared Mac, a laptop — often needs to build and run containers on *your*
machine. The usual options are bad: share your `docker.sock` and the agent owns
your whole machine, or open SSH and it owns it anyway.

**agent-sandbox** runs an isolated Docker daemon inside a container on your
machine and serves it to the agent as an **MCP server over HTTP**. The agent
machine plugs in a URL and installs nothing. Every Docker call goes through a
policy proxy, so the agent can build and run freely but can never touch your
real Docker, your containers or your files.

```mermaid
flowchart LR
    agent["AI agent<br>(MCP client)"] -->|"MCP over HTTP<br>one-time token"| mcp
    cli["docker CLI<br>(advanced)"] -->|"mTLS"| proxy
    you["you<br>localhost only"] --> ui

    subgraph host["your machine"]
        subgraph sandbox["agent-sandbox container"]
            mcp["MCP server"] --> proxy
            proxy["policy proxy"] -->|"unix socket"| dockerd["inner dockerd"]
            ui["owner page"]
        end
        apps["agent apps<br>published ports"]
    end

    dockerd --> apps
```

No SSH anywhere, and nothing to install on the agent machine.

## Quick start

**1. On your machine** (needs Docker and Node.js 20+):

```sh
npx -y @haipham22/agent-sandbox
```

It detects your LAN IP, starts the sandbox in the foreground and prints
everything the agent machine needs. **Ctrl+C stops it**; images and
certificates stay in Docker volumes for the next run.

```
  agent-sandbox is running — Ctrl+C stops it.

  Owner page (this machine only):  http://localhost:8080
  MCP URL for the agent machine:   http://192.168.1.20:2378/mcp

  On the agent machine, once (installs nothing):
    claude mcp add --transport http sandbox http://192.168.1.20:2378/mcp

  Token for this session — paste it into the agent's chat (one-time, expires in 5 minutes):
    3f9a…
```

**2. On the agent machine, once:** run the `claude mcp add …` line it printed.

**3. Every session:** paste the token into the agent's chat. The agent calls
the sandbox's `connect` tool with it, and then uses the Docker tools
(`run_container`, `exec`, `container_logs`, `build_image`,
`copy_to_container`, `docker_api`, …). The token is single use and the session
ends with the agent's session; the next session needs a fresh token:

```sh
npx -y @haipham22/agent-sandbox token          # on your machine, while the sandbox runs
```

You can also put the token in the MCP configuration instead of the chat
(`.mcp.json`: `"headers": {"Authorization": "Bearer <token>"}`); replace it
every session. The owner page (`http://localhost:8080`) shows the same token,
the registration command and a ready-made prompt for the agent.

Options: `--host-ip <ip>` (override the detected LAN IP), `--label <name>`
(project label, shown per session under *Recent connections*),
`--memory 6g`, `--allow-kvm`, `--verbose`, `--image <ref>`.

### Managing the sandbox's containers

The owner page lists every container inside the sandbox (running and stopped), shows recent logs and CPU/memory per container, and can stop, start, restart or remove them. The list refreshes itself; logs and stats load on demand. This is the owner's trusted path — it talks to the sandbox's Docker daemon directly and is not limited by the agent-facing policy.

## Access tokens: set up once, no token per session

For a teammate or project that uses the sandbox every day, create an
**access token** on the owner page (*Access tokens*: a label plus 1 week,
1 month, 3 months, 1 year, a date of your choice, or never). The page shows
one command with the token already inside it — run it once on the agent
machine and every later Claude Code session connects on its own:

```sh
claude mcp add --transport http sandbox http://192.168.1.20:2378/mcp \
  --header "Authorization: Bearer <access token>"
```

or mint one from the terminal:

```sh
npx -y @haipham22/agent-sandbox token --label web-admin --expires 1m
```

Access tokens are stored hashed in the sandbox's state volume, so they survive
restarts. The full token is shown once. **Revoke** next to a token cuts only
that project's sessions; *Disconnect everyone* cuts everything.

### Several isolated sandboxes

One Docker daemon has no notion of users: whoever connects sees every
container. To give people or projects their own daemon, start one sandbox per
label:

```sh
npx -y @haipham22/agent-sandbox add web-admin   # second sandbox, own daemon + volumes
npx -y @haipham22/agent-sandbox list            # running sandboxes and their ports
npx -y @haipham22/agent-sandbox down web-admin  # stop one (volumes are kept); no label = all
npx -y @haipham22/agent-sandbox token --sandbox web-admin --expires 3m
```

Each sandbox gets its own block of ports — sandbox *i* uses MCP `2378+10i`,
owner page `8080+i` and app ports `29300+100i`–`29399+100i` (ports already in
use are skipped) — and its own tokens: a token for one sandbox is refused by
every other.

### Advanced: the full docker CLI

MCP tools cover running, building (from files the agent sends) and inspecting
containers. For `docker compose`, builds from a folder on the agent machine or
`exec -it`, the agent machine can use the real docker CLI over **mTLS**
instead: it needs the docker CLI, and it keeps a short-lived client certificate
on disk. Get the command from the owner page (*Advanced — full docker CLI*) or
with `npx -y @haipham22/agent-sandbox token --shell` (`--powershell` for
Windows), run it on the agent machine, then:

```sh
docker --context sandbox compose up
```

On a shared agent machine, export `AGENT_SANDBOX_DIR` first so each person's
certificates land in their own directory.

## What the agent can and cannot do

The policy proxy inspects every Docker API call — from MCP tools and from the
docker CLI alike — before it reaches the inner daemon. A refused call comes
back with a message that explains why and how to fix it, so the agent can
self-correct:

| Requested | Verdict |
|---|---|
| `--privileged`, `--cap-add`, `--device`, `--gpus`, `--device-cgroup-rule` | refused (`--allow-kvm` allows `/dev/kvm` only) |
| `--pid host`, `--ipc host`, `--network host`, other host namespace modes | refused |
| `--security-opt unconfined` / `label=disable`, `--sysctl`, `--cgroup-parent`, custom `--runtime` | refused |
| Bind-mounting `/run`, `/var/run`, `/var/lib/docker`, `/var/lib/agent-sandbox`, `/proc`, `/sys`, `/dev`, or any `docker.sock` | refused |
| Publishing a host port outside `29300-29399` | refused (the reason names the allowed range) |
| `docker exec --privileged` | refused |
| `docker build --network host` | refused (BuildKit `security.insecure` entitlements are off too) |
| Volume `DriverOpts` with `device` or `o=bind` (disguised bind mounts) | refused |
| plugins · swarm · nodes · services · secrets · configs · `POST /system/*` beyond `df` | refused |
| Everything else — pull, build, run, exec, logs, volumes, networks, plain binds | allowed |

Notes:

- **Bind mounts are sandbox files**, never the agent machine's: ship code with
  `copy_to_container` / `build_image` (MCP) or a build context (docker CLI).
- The port range sits below every OS's ephemeral port range, so outgoing
  connections on your machine cannot randomly occupy it.
- Every request is logged as one JSON line (method, path, client identity,
  decision, reason, image) — never environment variables or build args.

## Configuration

`sandboxd` (inside the container) reads these environment variables; see
[`deployment/.env.example`](deployment/.env.example):

| Variable | Default | Meaning |
|---|---|---|
| `SANDBOX_NAME` | `sandbox` | MCP server / docker context name |
| `SANDBOX_HOST_IP` | *(empty)* | your LAN IP (the launcher detects it). Empty = localhost-only |
| `SANDBOX_PORT_RANGE` | `29300-29399` | host ports inner containers may publish |
| `SANDBOX_MCP_PORT` | `2378` | MCP server (HTTP) |
| `SANDBOX_API_PORT` | `2376` | mTLS policy proxy (docker CLI) |
| `SANDBOX_ENROLL_PORT` | `2377` | TLS enrollment for the docker CLI path |
| `SANDBOX_UI_PORT` | `8080` | owner page (publish on `127.0.0.1` only) |
| `SANDBOX_LOG_LEVEL` | `info` | `debug`, `info`, `warn` or `error` |
| `SANDBOX_DATA_DIR` | `/var/lib/agent-sandbox` | certificates inside the container |
| `SANDBOX_DOCKER_ROOT` | `/var/lib/docker` | inner daemon data root |
| `SANDBOX_INNER_SOCKET` | `/run/inner/docker.sock` | inner unix socket |
| `SANDBOX_DOCKERD_BIN` | `dockerd` | dockerd binary to supervise |
| `SANDBOX_ALLOW_KVM` | `false` | allow inner containers to map `/dev/kvm` (`--allow-kvm`) |

## Security model

1. **Policy proxy** — blocks every way of asking for elevated privileges
   *inside* the sandbox, for MCP tools and the docker CLI alike. Escaping the
   sandbox from an agent call takes a kernel vulnerability, not a Docker flag.
2. **Container boundary** — Docker-in-Docker needs `--privileged`, which is
   why the sandbox is its own container and never your daemon. On Docker
   Desktop even a sandbox escape lands inside the Docker Desktop VM; folders it
   shares with the VM (`/Users`, `/home`) remain the residual risk.
3. **Access**
   - **MCP runs over plain HTTP on the LAN**, so the agent machine installs no
     certificate. A session unlocks only with a one-time token (5 minutes to
     use, never reusable) and ends with the agent's session (idle 12 h, at most
     24 h). Browser requests are refused. *Residual risk:* someone able to sniff
     your LAN could see a token or hijack a running session — on an untrusted
     network, use the mTLS docker CLI path instead. **Revoke** on the owner page
     cuts every MCP session and every pending token at once.
   - **Access tokens** (long-lived, optional) trade that one-time property for
     convenience: a leaked access token works until it expires or is revoked.
     Prefer short lifetimes (1 week / 1 month), one token per person or
     project, and revoke when someone leaves. Only a SHA-256 hash is stored.
   - The **docker CLI path** is mutual TLS 1.3 with short-lived client
     certificates.
   - The **owner page** is published on `127.0.0.1` only and has no login;
     republishing it on `0.0.0.0` opens it to the whole network.

**Not protected:** what the agent does *with* its sandbox — it can reach the
LAN and the internet from inside. Restricting egress (e.g. a flag to block LAN
ranges) is on the roadmap.

### Android emulators and other VMs (`--allow-kvm`)

Off by default. `npx -y @haipham22/agent-sandbox --allow-kvm` (or `add <label>
--allow-kvm`) lets containers in that sandbox map exactly `/dev/kvm` — every
other device and `--privileged` stay denied. The agent then runs e.g. an
Android emulator with `run_container` `kvm: true` (or `docker run --device
/dev/kvm`). Needs Docker Engine on a Linux host with KVM; Docker Desktop runs
containers in a VM without `/dev/kvm` and is refused. KVM widens the kernel
surface the agent can reach, so turn it on only for sandboxes that need it.

## Building from source

```sh
make check                      # gofmt, go vet, golangci-lint v2 (via go run, no install)
make test                       # go test ./... -race
docker build -t agent-sandbox:dev .
(cd npx && pnpm test)           # launcher tests (no runtime dependencies)
node npx/bin/agent-sandbox.js --image agent-sandbox:dev
```

Every push to `main` publishes a pre-release: image
`ghcr.io/haipham22/agent-sandbox:<next patch>-next.<run>` (and `:next`) and the
launcher under npm dist-tag `next` (`npx -y @haipham22/agent-sandbox@next`).
A release is one line: bump the [`VERSION`](VERSION) file and push to `main` —
the run publishes `:X.Y.Z`, `:X.Y` and `:latest`, npm dist-tag `latest`, and
creates the `vX.Y.Z` tag with a GitHub Release.
npm publishing is opt-in (`PUBLISH_NPM` variable) and goes through trusted
publishing (OIDC), no token. A launcher always pulls the image of its own
version, so the two never drift.

Requirements: Go 1.26+, Docker, Node.js 20+ with pnpm. Go dependencies:
[`govern`](https://github.com/haipham22/govern) (service lifecycle) and zap
(logging); nothing in the dependency tree speaks SSH.

## Roadmap

- [x] **M1** — supervisor, PKI, policy proxy, Dockerfile
- [x] **M2** — owner page (vi/en): status, connections, revoke, clean up, recent connections, deny log
- [x] **MCP** — MCP server over HTTP, one-time tokens, `npx` launcher
- [x] **M3** — [SECURITY.md](SECURITY.md), multi-arch CI, GHCR image and npm release
- [ ] **M4** — Docker Desktop extension

Found a security issue? Please report it privately via GitHub's
[vulnerability reporting](https://github.com/haipham22/agent-sandbox/security/advisories/new) — see
[SECURITY.md](SECURITY.md).

## License

Copyright © 2026 agent-sandbox contributors — released under
[GPL-3.0](LICENSE).
