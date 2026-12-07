// Package connect renders the three connection commands the owner copies to
// the agent machine: a single-line shell command (macOS/Linux), a PowerShell
// equivalent (Windows) and an English prompt that wraps the shell command for
// an AI agent. All three embed the CA and the client certificate as base64, so
// the command is self-contained and works wherever it is pasted.
package connect

import (
	"encoding/base64"
	"fmt"
	"strings"
)

// Format selects which command(s) Render produces.
type Format string

const (
	FormatShell      Format = "shell"
	FormatPowerShell Format = "powershell"
	FormatAgent      Format = "agent"
	FormatMCP        Format = "mcp"
	FormatAll        Format = "all"
)

// ParseFormat validates a --format value. FormatMCP is a UI-only fragment
// format: Render/RenderToken reject it, the UI renders it as two steps.
func ParseFormat(s string) (Format, error) {
	f := Format(strings.ToLower(strings.TrimSpace(s)))
	switch f {
	case FormatShell, FormatPowerShell, FormatAgent, FormatMCP, FormatAll:
		return f, nil
	}
	return "", fmt.Errorf("invalid --format %q (want shell, powershell, agent, mcp or all)", s)
}

// Params are the inputs every renderer needs. For the token-flow renderers
// only CACert and Token are required; ClientCert/ClientKey stay empty so no
// private key material ever reaches the command.
type Params struct {
	Name       string // docker context name, e.g. "sandbox"
	Host       string // IP the agent connects to
	Port       int    // the mTLS policy proxy port
	PortRange  string // allowed publish range, e.g. "39300-39399"
	EnrollPort int    // the TLS enrollment port the token is exchanged on
	Token      string // one-time enrollment token (token flow only)
	Label      string // optional project tag; shown in the echo line of the command
	CACert     []byte // pem (public material, safe to embed)
	ClientCert []byte // pem (direct-embed flow only)
	ClientKey  []byte // pem (direct-embed flow only)
}

const warning = "Anyone holding this command controls the sandbox; do not send it through shared chats."

// tokenNote explains the one-time token contract, printed into every
// token-flow command.
const tokenNote = "The enrollment token is ONE-TIME and expires in 5 minutes — run this command now. " +
	"The certificates it fetches are valid for ~24 hours; the next session needs a fresh command."

func b64(p []byte) string {
	return base64.StdEncoding.EncodeToString(p)
}

// labelSuffix tags the "is ready" echo line with the project label, so
// tenants on a shared machine can tell their enrollments apart.
func (p Params) labelSuffix() string {
	if p.Label == "" {
		return ""
	}
	return " (project: " + p.Label + ")"
}

// shellDir is the POSIX target directory with the shared-machine override:
// the consumer exports AGENT_SANDBOX_DIR to keep their keys separate.
func shellDir(name string) string {
	return "${AGENT_SANDBOX_DIR:-$HOME/.agent-sandbox/" + name + "}"
}

// psDir is the PowerShell equivalent of shellDir.
const psDir = "$D=If ($env:AGENT_SANDBOX_DIR) { $env:AGENT_SANDBOX_DIR } Else { \"$HOME\\.agent-sandbox\\%[1]s\" }"

// Render produces the command text for one format.
func (p Params) Render(f Format) (string, error) {
	switch f {
	case FormatShell:
		return p.Shell(), nil
	case FormatPowerShell:
		return p.PowerShell(), nil
	case FormatAgent:
		return p.Agent(), nil
	case FormatAll:
		return strings.Join([]string{
			"### " + p.Name + " — macOS/Linux (bash/zsh)", p.Shell(), "",
			"### " + p.Name + " — Windows (PowerShell)", p.PowerShell(), "",
			"### " + p.Name + " — prompt for an AI agent", p.Agent(),
		}, "\n"), nil
	}
	return "", fmt.Errorf("unknown format %q", f)
}

// Shell renders the one-line bash/zsh command. It writes the three pem files
// from embedded base64, recreates the docker context, and verifies the
// connection with `docker --context <name> version`. Keys land in
// AGENT_SANDBOX_DIR when the consumer exported it, else ~/.agent-sandbox/<name>.
func (p Params) Shell() string {
	d := shellDir(p.Name)
	fmtCtx := fmt.Sprintf(
		"docker context create %[1]s --docker \"host=tcp://%[2]s:%[3]d,ca=%[4]s/ca.pem,cert=%[4]s/cert.pem,key=%[4]s/key.pem\"",
		p.Name, p.Host, p.Port, d)
	return fmt.Sprintf(
		`# WARNING: %[5]s
mkdir -p %[4]s \
  && printf %%s '%[6]s' | base64 -d > %[4]s/ca.pem \
  && printf %%s '%[7]s' | base64 -d > %[4]s/cert.pem \
  && printf %%s '%[8]s' | base64 -d > %[4]s/key.pem \
  && (docker context rm -f %[1]s >/dev/null 2>&1 || true) \
  && %[9]s \
  && docker --context %[1]s version >/dev/null 2>&1 \
  && echo "agent-sandbox: sandbox '%[1]s'%[10]s at %[2]s:%[3]d is ready — use: docker --context %[1]s <command>" \
  || echo "agent-sandbox: FAILED to set up context '%[1]s' — is the sandbox running and reachable at %[2]s:%[3]d?"`,
		p.Name, p.Host, p.Port, d, warning,
		b64(p.CACert), b64(p.ClientCert), b64(p.ClientKey), fmtCtx, p.labelSuffix())
}

// PowerShell renders the Windows equivalent.
func (p Params) PowerShell() string {
	write := func(file, data string) string {
		return fmt.Sprintf(
			`[IO.File]::WriteAllText("$D\%[1]s",[Text.Encoding]::ASCII.GetString([Convert]::FromBase64String('%[2]s')))`,
			file, data)
	}
	return fmt.Sprintf(
		`# WARNING: %[4]s
%[9]s; New-Item -ItemType Directory -Force $D | Out-Null; %[5]s; %[6]s; %[7]s; docker context rm -f %[2]s 2>$null; docker context create %[2]s --docker "host=tcp://%[3]s:%[8]d,ca=$D\ca.pem,cert=$D\cert.pem,key=$D\key.pem"; docker --context %[2]s version; if ($?) { Write-Host "agent-sandbox: sandbox '%[2]s'%[10]s at %[3]s:%[8]d is ready — use: docker --context %[2]s <command>" } else { Write-Host "agent-sandbox: FAILED to set up context '%[2]s' — is the sandbox running and reachable at %[3]s:%[8]d?" }`,
		"", p.Name, p.Host, warning,
		write("ca.pem", b64(p.CACert)),
		write("cert.pem", b64(p.ClientCert)),
		write("key.pem", b64(p.ClientKey)),
		p.Port, fmt.Sprintf(psDir, p.Name), p.labelSuffix())
}

// Agent renders the English instructions an AI agent should read before it
// runs the shell command.
func (p Params) Agent() string {
	return fmt.Sprintf(
		`# Docker sandbox for AI agents
# You have been handed an isolated Docker daemon ("%[1]s") reachable at %[2]s:%[3]d over mTLS.
#
# How to use it:
# 1. Run the shell command at the bottom in bash or zsh (macOS/Linux). It writes the client
#    certificates to ~/.agent-sandbox/%[1]s (or $AGENT_SANDBOX_DIR if that variable is
#    exported — on a shared machine, export AGENT_SANDBOX_DIR first so your keys land in
#    your own directory) and creates a docker context named "%[1]s".
# 2. Run every docker command against that context: docker --context %[1]s <command>
#    (or export DOCKER_CONTEXT=%[1]s once per shell).
# 3. Publish ports only inside the allowed range %[4]s. An app you publish on host port P is
#    reachable by everyone on the network at http://%[2]s:P.
# 4. Bind mounts only see files inside the sandbox, never the host machine's files.
# 5. If the daemon refuses a request it answers 403 with a JSON body
#    {"message": "agent-sandbox: <reason> — <fix>"}. Read the reason and adjust the command;
#    do not try to work around the sandbox's rules.
# 6. This daemon is meant for you alone. %[5]s
#
%[6]s`,
		p.Name, p.Host, p.Port, p.PortRange, warning, p.Shell())
}

// --- token flow: no private key material in the command ---

// TokenExpiryNote is the header comment block every token-flow command
// starts with.
func (p Params) TokenExpiryNote() string {
	return fmt.Sprintf("# WARNING: %[1]s\n# %[2]s", warning, tokenNote)
}

// TokenShell renders the one-line bash/zsh command for the token flow: it
// writes the public CA certificate from embedded base64, exchanges the
// one-time token for a short-lived cert/key pair (fetched as a tar.gz from
// the enrollment endpoint), then creates and verifies the docker context.
func (p Params) TokenShell() string {
	d := shellDir(p.Name)
	fmtCtx := fmt.Sprintf(
		"docker context create %[1]s --docker \"host=tcp://%[2]s:%[3]d,ca=%[4]s/ca.pem,cert=%[4]s/cert.pem,key=%[4]s/key.pem\"",
		p.Name, p.Host, p.Port, d)
	return fmt.Sprintf(
		`%[5]s
mkdir -p %[4]s \
  && printf %%s '%[6]s' | base64 -d > %[4]s/ca.pem \
  && curl -fsS -X POST --cacert %[4]s/ca.pem -H "Authorization: Bearer %[7]s" https://%[2]s:%[8]d/enroll | tar -xz -C %[4]s \
  && (docker context rm -f %[1]s >/dev/null 2>&1 || true) \
  && %[9]s \
  && docker --context %[1]s version >/dev/null 2>&1 \
  && echo "agent-sandbox: sandbox '%[1]s'%[10]s at %[2]s:%[3]d is ready — use: docker --context %[1]s <command>" \
  || echo "agent-sandbox: FAILED to set up context '%[1]s' — is the sandbox reachable at %[2]s:%[3]d, and is the token still valid (one-time, 5 minutes)? Ask for a fresh command."`,
		p.Name, p.Host, p.Port, d, p.TokenExpiryNote(),
		b64(p.CACert), p.Token, p.EnrollPort, fmtCtx, p.labelSuffix())
}

// TokenPowerShell renders the Windows equivalent of TokenShell. curl.exe and
// tar.exe ship with Windows 10+.
func (p Params) TokenPowerShell() string {
	write := func(file, data string) string {
		return fmt.Sprintf(
			`[IO.File]::WriteAllText("$D\%[1]s",[Text.Encoding]::ASCII.GetString([Convert]::FromBase64String('%[2]s')))`,
			file, data)
	}
	return fmt.Sprintf(
		`%[5]s
%[9]s; New-Item -ItemType Directory -Force $D | Out-Null; %[6]s; curl.exe -fsS -X POST --cacert "$D\ca.pem" -H "Authorization: Bearer %[7]s" https://%[3]s:%[8]d/enroll -o "$D\enroll.tgz"; tar -xzf "$D\enroll.tgz" -C "$D"; docker context rm -f %[2]s 2>$null; docker context create %[2]s --docker "host=tcp://%[3]s:%[10]d,ca=$D\ca.pem,cert=$D\cert.pem,key=$D\key.pem"; docker --context %[2]s version; if ($?) { Write-Host "agent-sandbox: sandbox '%[2]s'%[11]s at %[3]s:%[10]d is ready — use: docker --context %[2]s <command>" } else { Write-Host "agent-sandbox: FAILED to set up context '%[2]s' — is the sandbox reachable at %[3]s:%[10]d, and is the token still valid (one-time, 5 minutes)? Ask for a fresh command." }`,
		"", p.Name, p.Host, warning, p.TokenExpiryNote(),
		write("ca.pem", b64(p.CACert)), p.Token, p.EnrollPort,
		fmt.Sprintf(psDir, p.Name), p.Port, p.labelSuffix())
}

// The token-flow agent prompt is assembled from a shared head and rules plus
// a per-connection-type setup block. Placeholders: %[1]s name, %[2]s host,
// %[3]d API port, %[4]s port range, %[5]s warning, %[6]s embedded commands.
const (
	promptHead = `# Docker sandbox for AI agents
# You have been handed an isolated Docker daemon ("%[1]s") reachable at %[2]s:%[3]d over mTLS.
#
# How to use it:
`
	promptRules = `# 3. Publish ports only inside the allowed range %[4]s. An app you publish on host port P is
#    reachable by everyone on the network at http://%[2]s:P.
# 4. Bind mounts only see files inside the sandbox, never the host machine's files.
# 5. If the daemon refuses a request it answers 403 with a JSON body
#    {"message": "agent-sandbox: <reason> — <fix>"}. Read the reason and adjust the command;
#    do not try to work around the sandbox's rules.
# 6. This daemon is meant for you alone. %[5]s
#
%[6]s`

	setupShell = `# 1. Run the shell command at the bottom in bash or zsh (macOS/Linux), NOW: the enrollment
#    token in it is one-time and expires in 5 minutes. The command writes the CA certificate
#    to ~/.agent-sandbox/%[1]s (or $AGENT_SANDBOX_DIR if exported — on a shared machine,
#    export AGENT_SANDBOX_DIR first so your keys land in your own directory), fetches a
#    short-lived (~24h) client certificate and key from the sandbox's enrollment endpoint
#    with the one-time token, and creates a docker context named "%[1]s". The next session
#    needs a fresh command (the certs expire).
# 2. Run every docker command against that context: docker --context %[1]s <command>
#    (or export DOCKER_CONTEXT=%[1]s once per shell).
`

	setupPowerShell = `# 1. Run the PowerShell command at the bottom (Windows 10+), NOW: the enrollment token in it
#    is one-time and expires in 5 minutes. The command writes the CA certificate to
#    $HOME\.agent-sandbox\%[1]s (or $env:AGENT_SANDBOX_DIR if set — on a shared machine, set
#    it first so your keys land in your own directory), fetches a short-lived (~24h) client
#    certificate and key with the one-time token, and creates a docker context named "%[1]s".
#    The next session needs a fresh command (the certs expire).
# 2. Run every docker command against that context: docker --context %[1]s <command>
#    (or $env:DOCKER_CONTEXT = "%[1]s" once per session).
`

	setupMCP = `# 1. Run the command at the bottom in bash or zsh (macOS/Linux), NOW: the enrollment token
#    in it is one-time and expires in 5 minutes. It writes the CA certificate to
#    ~/.agent-sandbox/%[1]s (or $AGENT_SANDBOX_DIR if exported — on a shared machine, export
#    AGENT_SANDBOX_DIR first so your keys land in your own directory), fetches a short-lived
#    (~24h) client certificate and key with the token, and registers the mcp-server-docker
#    MCP server "%[1]s" for this project in Claude Code (needs claude and uvx). The next
#    session needs a fresh command (the certs expire).
# 2. Reload your MCP servers (restart the session or use /mcp), then use the "%[1]s" MCP
#    server's Docker tools for everything Docker.
`
)

// TokenPrompt renders the English instructions an AI agent reads for the
// token flow and one connection type. It embeds the same one-time token as
// the command the UI shows next to it, so copying the prompt never mints a
// second token.
func (p Params) TokenPrompt(f Format) (string, error) {
	var setup, body string
	switch f {
	case FormatShell, FormatAgent:
		setup, body = setupShell, p.TokenShell()
	case FormatPowerShell:
		setup, body = setupPowerShell, p.TokenPowerShell()
	case FormatMCP:
		setup, body = setupMCP, p.MCPCommand()
	default:
		return "", fmt.Errorf("unknown format %q", f)
	}
	return fmt.Sprintf(promptHead+setup+promptRules,
		p.Name, p.Host, p.Port, p.PortRange, warning, body), nil
}

// TokenAgent is the shell-flavoured TokenPrompt, kept for the "agent" format.
func (p Params) TokenAgent() string {
	s, _ := p.TokenPrompt(FormatShell)
	return s
}

// MCPAddCommand registers mcp-server-docker with Claude Code for the current
// project (claude mcp add defaults to the local, per-project scope). It runs
// in the consumer's shell, so DOCKER_CERT_PATH expands AGENT_SANDBOX_DIR into
// an absolute path before Claude Code stores it.
func (p Params) MCPAddCommand() string {
	return fmt.Sprintf(
		`claude mcp add %[1]s -e DOCKER_HOST=tcp://%[2]s:%[3]d -e DOCKER_TLS_VERIFY=1 -e DOCKER_CERT_PATH="%[4]s" -- uvx mcp-server-docker`,
		p.Name, p.Host, p.Port, shellDir(p.Name))
}

// MCPCommand is the whole MCP setup as ONE command: write the CA, trade the
// one-time token for a short-lived cert/key, then (re)register
// mcp-server-docker for the current project in Claude Code. It does not need
// the docker CLI on the agent machine. "claude mcp remove" first keeps a
// re-run idempotent — the next session pastes a fresh command under the same
// server name.
func (p Params) MCPCommand() string {
	d := shellDir(p.Name)
	return fmt.Sprintf(
		`%[5]s
mkdir -p %[4]s \
  && printf %%s '%[6]s' | base64 -d > %[4]s/ca.pem \
  && curl -fsS -X POST --cacert %[4]s/ca.pem -H "Authorization: Bearer %[7]s" https://%[2]s:%[8]d/enroll | tar -xz -C %[4]s \
  && (claude mcp remove %[1]s >/dev/null 2>&1 || true) \
  && %[9]s \
  && echo "agent-sandbox: MCP server '%[1]s'%[10]s registered for this project — reload MCP servers (/mcp or restart Claude Code) to use it" \
  || echo "agent-sandbox: FAILED to set up MCP server '%[1]s' — is the sandbox reachable at %[2]s:%[8]d, is the token still valid (one-time, 5 minutes), and are claude and uvx installed? Ask for a fresh command."`,
		p.Name, p.Host, p.Port, d, p.TokenExpiryNote(),
		b64(p.CACert), p.Token, p.EnrollPort, p.MCPAddCommand(), p.labelSuffix())
}

// RenderToken produces the token-flow command text for one format. It needs
// Token, EnrollPort and CACert; it never embeds ClientCert/ClientKey.
// FormatMCP is not a command: the UI renders it as two steps (the bootstrap
// command below plus MCPConfigJSON).
func (p Params) RenderToken(f Format) (string, error) {
	switch f {
	case FormatShell:
		return p.TokenShell(), nil
	case FormatPowerShell:
		return p.TokenPowerShell(), nil
	case FormatAgent:
		return p.TokenAgent(), nil
	case FormatMCP:
		return "", fmt.Errorf("format mcp is rendered by the UI as a fragment, not a command")
	}
	return "", fmt.Errorf("unknown format %q", f)
}

// MCPConfigJSON renders the ready-to-paste mcpServers block for MCP clients
// configured by file (Claude Desktop and others) running mcp-server-docker
// against the sandbox. The cert path is the DEFAULT directory written as
// ${HOME}/…: Claude Code's .mcp.json expands ${VAR}, but a bare $HOME is never
// expanded and other clients may expand nothing, so the UI tells consumers to
// use an absolute path there (and the same directory if they exported
// AGENT_SANDBOX_DIR).
func (p Params) MCPConfigJSON() string {
	return fmt.Sprintf(`{
  "mcpServers": {
    "docker": {
      "command": "uvx",
      "args": ["mcp-server-docker"],
      "env": {
        "DOCKER_HOST": "tcp://%[1]s:%[2]d",
        "DOCKER_TLS_VERIFY": "1",
        "DOCKER_CERT_PATH": "${HOME}/.agent-sandbox/%[3]s"
      }
    }
  }
}`, p.Host, p.Port, p.Name)
}
