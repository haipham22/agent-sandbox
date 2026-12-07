package connect

import (
	"encoding/base64"
	"encoding/json"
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
		PortRange:  "29300-29399",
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
		"mkdir -p ${AGENT_SANDBOX_DIR:-$HOME/.agent-sandbox/sandbox} \\\n" +
		"  && printf %s '" + ca + "' | base64 -d > ${AGENT_SANDBOX_DIR:-$HOME/.agent-sandbox/sandbox}/ca.pem \\\n" +
		"  && printf %s '" + cert + "' | base64 -d > ${AGENT_SANDBOX_DIR:-$HOME/.agent-sandbox/sandbox}/cert.pem \\\n" +
		"  && printf %s '" + key + "' | base64 -d > ${AGENT_SANDBOX_DIR:-$HOME/.agent-sandbox/sandbox}/key.pem \\\n" +
		"  && (docker context rm -f sandbox >/dev/null 2>&1 || true) \\\n" +
		"  && docker context create sandbox --docker \"host=tcp://192.168.0.42:2376,ca=${AGENT_SANDBOX_DIR:-$HOME/.agent-sandbox/sandbox}/ca.pem,cert=${AGENT_SANDBOX_DIR:-$HOME/.agent-sandbox/sandbox}/cert.pem,key=${AGENT_SANDBOX_DIR:-$HOME/.agent-sandbox/sandbox}/key.pem\" \\\n" +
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
		`$D=If ($env:AGENT_SANDBOX_DIR) { $env:AGENT_SANDBOX_DIR } Else { "$HOME\.agent-sandbox\sandbox" }`,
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
		"Publish ports only inside the allowed range 29300-29399",
		"Bind mounts only see files inside the sandbox",
		`{"message": "agent-sandbox: <reason> — <fix>"}`,
		"do not send it through shared chats",
		"mkdir -p ${AGENT_SANDBOX_DIR:-$HOME/.agent-sandbox/sandbox}",
		"export AGENT_SANDBOX_DIR first so your keys land in",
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

// --- token flow: CA + one-time token, never the private key ---

func tokenParams(t *testing.T) Params {
	t.Helper()
	p := goldenParams(t)
	p.EnrollPort = 2377
	p.Token = "onetimetoken"
	// The token flow carries no client material at all.
	p.ClientCert, p.ClientKey = nil, nil
	return p
}

func TestRenderTokenShellGolden(t *testing.T) {
	got := tokenParams(t).TokenShell()

	for _, want := range []string{
		"# WARNING: Anyone holding this command controls the sandbox",
		"ONE-TIME and expires in 5 minutes",
		"valid for ~24 hours",
		b64std(t, goldenCA),
		`printf %s '` + b64std(t, goldenCA) + `' | base64 -d > ${AGENT_SANDBOX_DIR:-$HOME/.agent-sandbox/sandbox}/ca.pem`,
		`curl -fsS -X POST --cacert ${AGENT_SANDBOX_DIR:-$HOME/.agent-sandbox/sandbox}/ca.pem -H "Authorization: Bearer onetimetoken" https://192.168.0.42:2377/enroll | tar -xz -C ${AGENT_SANDBOX_DIR:-$HOME/.agent-sandbox/sandbox}`,
		`docker context create sandbox --docker "host=tcp://192.168.0.42:2376,ca=${AGENT_SANDBOX_DIR:-$HOME/.agent-sandbox/sandbox}/ca.pem,cert=${AGENT_SANDBOX_DIR:-$HOME/.agent-sandbox/sandbox}/cert.pem,key=${AGENT_SANDBOX_DIR:-$HOME/.agent-sandbox/sandbox}/key.pem"`,
		"token still valid (one-time, 5 minutes)",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("token shell render missing %q", want)
		}
	}
	// The private key and its certificate never appear.
	for _, banned := range []string{b64std(t, goldenCert), b64std(t, goldenKey), "CLIENT", "PRIVATE KEY"} {
		if strings.Contains(got, banned) {
			t.Errorf("token shell render leaks %q", banned)
		}
	}
}

func TestRenderTokenPowerShell(t *testing.T) {
	got := tokenParams(t).TokenPowerShell()

	for _, want := range []string{
		b64std(t, goldenCA),
		`$D=If ($env:AGENT_SANDBOX_DIR) { $env:AGENT_SANDBOX_DIR } Else { "$HOME\.agent-sandbox\sandbox" }`,
		"curl.exe -fsS -X POST --cacert \"$D\\ca.pem\" -H \"Authorization: Bearer onetimetoken\" https://192.168.0.42:2377/enroll -o \"$D\\enroll.tgz\"",
		"tar -xzf \"$D\\enroll.tgz\" -C \"$D\"",
		"docker context create sandbox",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("token powerShell render missing %q", want)
		}
	}
	if strings.Contains(got, b64std(t, goldenKey)) {
		t.Error("token powerShell render leaks the client key")
	}
}

func TestRenderTokenAgent(t *testing.T) {
	p := tokenParams(t)
	got := p.TokenAgent()

	for _, want := range []string{
		"# Docker sandbox for AI agents",
		"one-time and expires in 5 minutes",
		"~24h",
		"docker --context sandbox <command>",
		"DOCKER_CONTEXT=sandbox",
		"do not send it through shared chats",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("token agent render missing %q", want)
		}
	}
	if !strings.Contains(got, p.TokenShell()) {
		t.Error("token agent render must embed the token shell command verbatim")
	}
	if strings.Contains(got, b64std(t, goldenKey)) {
		t.Error("token agent render leaks the client key")
	}
}

// Even if a caller leaves the client material in Params, RenderToken must
// never emit it.
func TestRenderTokenNeverEmbedsClientMaterial(t *testing.T) {
	p := goldenParams(t) // ClientCert/ClientKey populated
	p.EnrollPort = 2377
	p.Token = "onetimetoken"
	for _, f := range []Format{FormatShell, FormatPowerShell, FormatAgent} {
		out, err := p.RenderToken(f)
		if err != nil {
			t.Fatalf("render token %s: %v", f, err)
		}
		for _, banned := range []string{b64std(t, goldenCert), b64std(t, goldenKey)} {
			if strings.Contains(out, banned) {
				t.Errorf("format %s leaks client material", f)
			}
		}
		if !strings.Contains(out, b64std(t, goldenCA)) {
			t.Errorf("format %s misses the CA base64", f)
		}
	}
	if _, err := p.RenderToken(FormatAll); err == nil {
		t.Error("RenderToken(all) must fail — all is a CLI-only direct-embed bundle")
	}
}

// --- project label + MCP config ---

func TestLabelSuffixAppearsInEcho(t *testing.T) {
	p := tokenParams(t)
	p.Label = "proj-1"
	got := p.TokenShell()
	if !strings.Contains(got, "sandbox 'sandbox' (project: proj-1) at 192.168.0.42:2376") {
		t.Errorf("label suffix missing from the echo line:\n%s", got)
	}
	// Without a label the echo line stays clean.
	if strings.Contains(tokenParams(t).TokenShell(), "project:") {
		t.Error("no-label render must not carry a project suffix")
	}
}

func TestMCPOverHTTP(t *testing.T) {
	p := tokenParams(t)
	p.MCPPort = 2378
	if got, want := p.MCPAddCommand(), "claude mcp add --transport http sandbox http://192.168.0.42:2378/mcp"; got != want {
		t.Errorf("MCPAddCommand = %q, want %q", got, want)
	}
	// The one-time registration carries no secret.
	if strings.Contains(p.MCPAddCommand(), p.Token) {
		t.Error("the registration command must not carry the token")
	}
	// The access-token variant registers once *with* the token.
	if got, want := p.MCPAddCommandWithToken(), `claude mcp add --transport http sandbox http://192.168.0.42:2378/mcp --header "Authorization: Bearer onetimetoken"`; got != want {
		t.Errorf("MCPAddCommandWithToken = %q, want %q", got, want)
	}
	var cfg struct {
		MCPServers map[string]struct {
			Type    string            `json:"type"`
			URL     string            `json:"url"`
			Headers map[string]string `json:"headers"`
		} `json:"mcpServers"`
	}
	if err := json.Unmarshal([]byte(p.MCPConfigJSON()), &cfg); err != nil {
		t.Fatalf("MCP config is not valid JSON: %v\n%s", err, p.MCPConfigJSON())
	}
	s := cfg.MCPServers["sandbox"]
	if s.Type != "http" || s.URL != "http://192.168.0.42:2378/mcp" || s.Headers["Authorization"] != "Bearer onetimetoken" {
		t.Errorf("MCP config server = %+v", s)
	}
	if strings.Contains(p.MCPConfigJSON(), "PRIVATE KEY") {
		t.Error("MCP config must never contain key material")
	}
	// The agent prompt names the connect tool, carries the token and the URL.
	prompt, err := p.TokenPrompt(FormatMCP)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"connect" tool`, "onetimetoken", "claude mcp add --transport http sandbox http://192.168.0.42:2378/mcp"} {
		if !strings.Contains(prompt, want) {
			t.Errorf("MCP prompt missing %q:\n%s", want, prompt)
		}
	}
}

func TestParseFormatMCP(t *testing.T) {
	if f, err := ParseFormat("mcp"); err != nil || f != FormatMCP {
		t.Errorf("ParseFormat(mcp) = %v, %v; want mcp, nil", f, err)
	}
	// mcp is not a command format: both renderers reject it.
	p := tokenParams(t)
	if _, err := p.RenderToken(FormatMCP); err == nil {
		t.Error("RenderToken(mcp) must fail — the UI renders it as a fragment")
	}
	if _, err := p.Render(FormatMCP); err == nil {
		t.Error("Render(mcp) must fail")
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
