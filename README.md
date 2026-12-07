# agent-sandbox

A private Docker daemon for AI agents on other machines in your LAN.

An AI agent (Claude Code, or any tool that drives `docker`) running on another
computer — a shared Mac, a laptop — often needs to build and run containers on
*your* machine. The usual options are bad: share your `docker.sock` and the
agent owns your whole machine, or open SSH and it owns it anyway.

**agent-sandbox** is a single `docker run` that starts an isolated Docker
daemon inside a container on your host. Your agent connects to that sandbox
daemon over mTLS with the plain `docker` CLI (`docker --context sandbox`) and
can build, run and compose freely — while being unable to touch your real
Docker, your containers, or your files.

```
Agent machine (Mac…)                        Your machine (Docker Desktop / Engine)
docker --context sandbox ──mTLS──▶ :2376 ┐
                                         │  container agent-sandbox (--privileged, --memory N)
You: http://localhost:8080 ──────────────┤   └─ sandboxd (Go, PID 1 under tini)
                                         │        ├─ supervises an inner dockerd (unix socket only)
                                         │        ├─ mTLS policy proxy :2376 → inner socket
                                         │        ├─ PKI: CA + server cert (SAN = your LAN IP) + client cert
                                         │        └─ web UI :8080 (status; full UI in progress)
Agent's apps: http://<LAN IP>:39300-39399 ◀─ published port range of the container
```

No SSH anywhere. No MCP server needed on the agent side — the standard Docker
CLI (and `docker compose`) just works.

## Quick start

**1. Start the sandbox on your machine:**

```sh
docker run -d --name agent-sandbox \
  --privileged --memory=6g \
  -p 2376:2376 \
  -p 127.0.0.1:8080:8080 \
  -p 39300-39399:39300-39399 \
  -e SANDBOX_HOST_IP=<your-LAN-IP> \
  ghcr.io/haipham22/agent-sandbox:latest   # or build locally: docker build -t agent-sandbox:dev .
```

`--privileged` is required: this is Docker-in-Docker. The sandbox's power is
bounded by its own container, not by your daemon (see [Security model](#security-model)).

**2. Get the connection command** — either from the UI at
`http://localhost:8080` or straight from the container:

```sh
docker exec agent-sandbox sandboxd connect
```

**3. Paste the command into a terminal on the agent machine** (macOS/Linux
shell; there is also a PowerShell and an agent-prompt variant). It writes the
certificates, creates a `docker` context, and verifies the connection:

```sh
docker --context sandbox run -d -p 39300:80 nginx
curl http://<your-LAN-IP>:39300   # 200 ✓
```

That's it. The agent now has a full Docker CLI pointed at the sandbox: build,
run, compose, exec, logs. Anyone holding the connection command controls the
sandbox — don't paste it into shared chats.

## What the agent can and cannot do

The policy proxy (mTLS, TLS 1.3, client certificate required) inspects every
API call before it reaches the inner daemon. Denied calls return **403** with
a JSON message that explains why and how to fix it — the agent can read and
self-correct:

| Requested | Verdict |
|---|---|
| `--privileged`, `--cap-add`, `--device`, `--gpus`, `--device-cgroup-rule` | 403 |
| `--pid host`, `--ipc host`, `--network host`, other host namespace modes | 403 |
| `--security-opt unconfined` / `label=disable`, `--sysctl`, `--cgroup-parent`, custom `--runtime` | 403 |
| Bind-mounting `/run`, `/var/run`, `/var/lib/docker`, `/var/lib/agent-sandbox`, `/proc`, `/sys`, `/dev`, or any `docker.sock` | 403 |
| Publishing a host port outside `39300-39399` | 403 (the reason names the allowed range) |
| `docker exec --privileged` | 403 |
| `docker build --network host` | 403 (BuildKit `security.insecure` entitlements are off too) |
| Volume `DriverOpts` with `device` or `o=bind` (disguised bind mounts) | 403 |
| plugins · swarm · nodes · services · secrets · configs · `POST /system/*` beyond `df` | 403 |
| Everything else — pull, build, run, compose, exec, logs, volumes, plain binds | allowed |

Notes:

- **Bind mounts are sandbox files.** `docker compose` with `volumes: ./x:/y`
  resolves paths against the *sandbox* filesystem (the inner daemon creates
  the directory if missing), not against the agent machine. Build contexts,
  on the other hand, are streamed from the agent machine and work normally.
- Every request is logged as one JSON line (method, path, client CN,
  decision, reason, image) — never environment variables or build args.

## Configuration

Every flag has an environment variable of the same name; see
[`deployment/.env.example`](deployment/.env.example):

| Variable | Default | Meaning |
|---|---|---|
| `SANDBOX_NAME` | `sandbox` | context name and `~/.agent-sandbox/<name>` on the agent machine |
| `SANDBOX_HOST_IP` | *(empty)* | your LAN IP; goes into the server cert SAN. Empty = localhost-only |
| `SANDBOX_PORT_RANGE` | `39300-39399` | host ports inner containers may publish |
| `SANDBOX_API_PORT` | `2376` | mTLS policy proxy port |
| `SANDBOX_UI_PORT` | `8080` | web UI port (publish on `127.0.0.1` only) |
| `SANDBOX_DATA_DIR` | `/var/lib/agent-sandbox` | PKI + config inside the container |
| `SANDBOX_DOCKER_ROOT` | `/var/lib/docker` | inner daemon data root |
| `SANDBOX_INNER_SOCKET` | `/run/inner/docker.sock` | inner unix socket |
| `SANDBOX_DOCKERD_BIN` | `dockerd` | dockerd binary to supervise |

Housekeeping commands (run inside the container via `docker exec`):

```sh
docker exec agent-sandbox sandboxd status             # certificate store state
docker exec agent-sandbox sandboxd rotate             # new CA + server + client certs;
                                                      # old connections die within seconds, no restart needed
docker exec agent-sandbox sandboxd connect --format=all
```

If your LAN IP changes, `rotate --host-ip=<new-ip>` (or restart with a new
`SANDBOX_HOST_IP`) reissues the server certificate; existing client
certificates keep working because the CA rotates only when you say so.

## Security model

Three layers, and one thing they do not protect:

1. **Policy proxy** — blocks every way of asking for elevated privileges
   *inside* the sandbox. Escaping the sandbox from an agent call requires a
   kernel vulnerability, not a Docker flag.
2. **Container boundary** — dind needs `--privileged`, which is why the
   sandbox is its own container and never your daemon. On Docker Desktop
   (Mac/Windows/Linux) even a sandbox escape lands inside the Docker Desktop
   VM; folders the Desktop shares with the VM (`/Users`, `/home`) remain the
   residual risk.
3. **Network** — client certificate mandatory, TLS 1.3 only, UI published on
   `127.0.0.1` by default. Republishing the UI on `0.0.0.0` opens it to
   everyone on the network; the UI has no login.

**Not protected:** what the agent does *with* its sandbox — it can reach the
LAN and the internet from inside. Restricting egress (e.g. a flag to block
LAN ranges) is on the roadmap.

## Building from source

```sh
make check   # gofmt, go vet, golangci-lint v2 (via go run, no install)
make test    # go test ./... -race
docker build -t agent-sandbox:dev .
```

Requirements: Go 1.26+, Docker. No third-party Go dependencies.

## Roadmap

- [x] **M1** — supervisor, PKI, policy proxy, `sandboxd connect`, Dockerfile
- [ ] **M2** — full web UI (vi/en): IP entry, three copy tabs, revoke, clean up, deny log
- [ ] **M3** — README/SECURITY, `compose.yaml`, multi-arch CI, GHCR release
- [ ] **M4** — Docker Desktop extension

## License

[MIT](LICENSE)
