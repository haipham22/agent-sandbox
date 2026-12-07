package connect

import (
	"encoding/base64"
	"strings"
	"testing"
)

// Fixed certificate material for the golden tests. Base64 of these exact
// bytes must appear in the rendered commands.
var (
	goldenCA   = []byte("-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----\n")
	goldenCert = []byte("-----BEGIN CERTIFICATE-----\nCLIENT\n-----END CERTIFICATE-----\n")
	goldenKey  = []byte("-----BEGIN EC PRIVATE KEY-----\nKEY\n-----END EC PRIVATE KEY-----\n")
)

func goldenParams(t *testing.T) Params {
	t.Helper()
	return Params{
		Name:       "sandbox",
		Host:       "192.168.0.42",
		Port:       2376,
		PortRange:  "39300-39399",
		CACert:     goldenCA,
		ClientCert: goldenCert,
		ClientKey:  goldenKey,
	}
}

func b64std(t *testing.T, b []byte) string {
	t.Helper()
	return base64.StdEncoding.EncodeToString(b)
}

func TestRenderShellGolden(t *testing.T) {
	p := goldenParams(t)
	got := p.Shell()

	ca := b64std(t, goldenCA)
	cert := b64std(t, goldenCert)
	key := b64std(t, goldenKey)
	want := "# WARNING: Anyone holding this command controls the sandbox; do not send it through shared chats.\n" +
		"mkdir -p $HOME/.agent-sandbox/sandbox \\\n" +
		"  && printf %s '" + ca + "' | base64 -d > $HOME/.agent-sandbox/sandbox/ca.pem \\\n" +
		"  && printf %s '" + cert + "' | base64 -d > $HOME/.agent-sandbox/sandbox/cert.pem \\\n" +
		"  && printf %s '" + key + "' | base64 -d > $HOME/.agent-sandbox/sandbox/key.pem \\\n" +
		"  && (docker context rm -f sandbox >/dev/null 2>&1 || true) \\\n" +
		"  && docker context create sandbox --docker \"host=tcp://192.168.0.42:2376,ca=$HOME/.agent-sandbox/sandbox/ca.pem,cert=$HOME/.agent-sandbox/sandbox/cert.pem,key=$HOME/.agent-sandbox/sandbox/key.pem\" \\\n" +
		"  && docker --context sandbox version >/dev/null 2>&1 \\\n" +
		"  && echo \"agent-sandbox: sandbox 'sandbox' at 192.168.0.42:2376 is ready — use: docker --context sandbox <command>\" \\\n" +
		"  || echo \"agent-sandbox: FAILED to set up context 'sandbox' — is the sandbox running and reachable at 192.168.0.42:2376?\""

	if got != want {
		t.Fatalf("shell render drift.\ngot:\n%s\nwant:\n%s", got, want)
	}
}

func TestRenderPowerShellGolden(t *testing.T) {
	p := goldenParams(t)
	got := p.PowerShell()

	if !strings.HasPrefix(got, "# WARNING: ") {
		t.Error("missing warning line")
	}
	for _, want := range []string{
		`$D="$HOME\.agent-sandbox\sandbox"`,
		`New-Item -ItemType Directory -Force $D | Out-Null`,
		`[Convert]::FromBase64String('` + b64std(t, goldenCA) + `')`,
		`[Convert]::FromBase64String('` + b64std(t, goldenCert) + `')`,
		`[Convert]::FromBase64String('` + b64std(t, goldenKey) + `')`,
		`[IO.File]::WriteAllText("$D\ca.pem"`,
		`[IO.File]::WriteAllText("$D\cert.pem"`,
		`[IO.File]::WriteAllText("$D\key.pem"`,
		`docker context rm -f sandbox 2>$null`,
		`docker context create sandbox --docker "host=tcp://192.168.0.42:2376,ca=$D\ca.pem,cert=$D\cert.pem,key=$D\key.pem"`,
		`docker --context sandbox version`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("powerShell render missing %q", want)
		}
	}
	cmd := got
	if i := strings.Index(cmd, "\n"); i >= 0 {
		cmd = cmd[i+1:]
	}
	if strings.Contains(cmd, "\n") {
		t.Errorf("powerShell command should be one line after the warning:\n%s", cmd)
	}
}

func TestRenderAgentGolden(t *testing.T) {
	p := goldenParams(t)
	got := p.Agent()

	for _, want := range []string{
		"# Docker sandbox for AI agents",
		`an isolated Docker daemon ("sandbox")`,
		"docker --context sandbox <command>",
		"DOCKER_CONTEXT=sandbox",
		"Publish ports only inside the allowed range 39300-39399",
		"Bind mounts only see files inside the sandbox",
		`{"message": "agent-sandbox: <reason> — <fix>"}`,
		"do not send it through shared chats",
		"mkdir -p $HOME/.agent-sandbox/sandbox",
		"docker context create sandbox",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("agent render missing %q", want)
		}
	}
	if !strings.Contains(got, p.Shell()) {
		t.Error("agent render must embed the shell command verbatim")
	}
}

func TestRenderAll(t *testing.T) {
	p := goldenParams(t)
	got, err := p.Render(FormatAll)
	if err != nil {
		t.Fatalf("Render all: %v", err)
	}
	for _, want := range []string{"macOS/Linux", "Windows (PowerShell)", "prompt for an AI agent"} {
		if !strings.Contains(got, want) {
			t.Errorf("all render missing section %q", want)
		}
	}
	if !strings.Contains(got, p.Shell()) || !strings.Contains(got, p.PowerShell()) || !strings.Contains(got, p.Agent()) {
		t.Error("all render must contain all three renders")
	}
}

func TestParseFormat(t *testing.T) {
	for _, ok := range []string{"shell", "powershell", "agent", "all", "AGENT", " Shell "} {
		if _, err := ParseFormat(ok); err != nil {
			t.Errorf("ParseFormat(%q) = %v, want ok", ok, err)
		}
	}
	if _, err := ParseFormat("fish"); err == nil {
		t.Error("ParseFormat(fish) must fail")
	}
}

func TestBase64IsPasteSafe(t *testing.T) {
	p := goldenParams(t)
	for _, f := range []Format{FormatShell, FormatPowerShell, FormatAgent, FormatAll} {
		out, err := p.Render(f)
		if err != nil {
			t.Fatalf("render %s: %v", f, err)
		}
		for _, raw := range []string{string(goldenCA), string(goldenCert), string(goldenKey)} {
			if strings.Contains(out, raw) {
				t.Errorf("format %s embeds raw pem instead of base64", f)
			}
		}
	}
}
