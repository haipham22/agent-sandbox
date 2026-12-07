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
	FormatAll        Format = "all"
)

// ParseFormat validates a --format value.
func ParseFormat(s string) (Format, error) {
	f := Format(strings.ToLower(strings.TrimSpace(s)))
	switch f {
	case FormatShell, FormatPowerShell, FormatAgent, FormatAll:
		return f, nil
	}
	return "", fmt.Errorf("invalid --format %q (want shell, powershell, agent or all)", s)
}

// Params are the inputs every renderer needs.
type Params struct {
	Name       string // docker context name, e.g. "sandbox"
	Host       string // IP the agent connects to
	Port       int    // the mTLS policy proxy port
	PortRange  string // allowed publish range, e.g. "39300-39399"
	CACert     []byte // pem
	ClientCert []byte // pem
	ClientKey  []byte // pem
}

const warning = "Anyone holding this command controls the sandbox; do not send it through shared chats."

func b64(p []byte) string {
	return base64.StdEncoding.EncodeToString(p)
}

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
// connection with `docker --context <name> version`.
func (p Params) Shell() string {
	d := "$HOME/.agent-sandbox/" + p.Name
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
  && echo "agent-sandbox: sandbox '%[1]s' at %[2]s:%[3]d is ready — use: docker --context %[1]s <command>" \
  || echo "agent-sandbox: FAILED to set up context '%[1]s' — is the sandbox running and reachable at %[2]s:%[3]d?"`,
		p.Name, p.Host, p.Port, d, warning,
		b64(p.CACert), b64(p.ClientCert), b64(p.ClientKey), fmtCtx)
}

// PowerShell renders the Windows equivalent.
func (p Params) PowerShell() string {
	d := "$HOME\\.agent-sandbox\\" + p.Name
	write := func(file, data string) string {
		return fmt.Sprintf(
			`[IO.File]::WriteAllText("$D\%[1]s",[Text.Encoding]::ASCII.GetString([Convert]::FromBase64String('%[2]s')))`,
			file, data)
	}
	return fmt.Sprintf(
		`# WARNING: %[4]s
$D="%[1]s"; New-Item -ItemType Directory -Force $D | Out-Null; %[5]s; %[6]s; %[7]s; docker context rm -f %[2]s 2>$null; docker context create %[2]s --docker "host=tcp://%[3]s:%[8]d,ca=$D\ca.pem,cert=$D\cert.pem,key=$D\key.pem"; docker --context %[2]s version; if ($?) { Write-Host "agent-sandbox: sandbox '%[2]s' at %[3]s:%[8]d is ready — use: docker --context %[2]s <command>" } else { Write-Host "agent-sandbox: FAILED to set up context '%[2]s' — is the sandbox running and reachable at %[3]s:%[8]d?" }`,
		d, p.Name, p.Host, warning,
		write("ca.pem", b64(p.CACert)),
		write("cert.pem", b64(p.ClientCert)),
		write("key.pem", b64(p.ClientKey)),
		p.Port)
}

// Agent renders the English instructions an AI agent should read before it
// runs the shell command.
func (p Params) Agent() string {
	return fmt.Sprintf(
		`# Docker sandbox for AI agents
# You have been handed an isolated Docker daemon ("sandbox %[1]s") reachable at %[2]s:%[3]d over mTLS.
#
# How to use it:
# 1. Run the shell command at the bottom in bash or zsh (macOS/Linux). It writes the client
#    certificates to ~/.agent-sandbox/%[1]s and creates a docker context named "%[1]s".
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
