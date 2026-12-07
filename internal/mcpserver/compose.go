// compose support: the agent sends a compose.yaml and its files inline; the
// sandbox runs the real docker compose plugin against the policy proxy (via
// the sandbox's own client certificate), so compose-created containers obey
// the same policy as every other call — port range, no privileged, no
// sensitive binds. One project per call; `compose_up` replaces the project.
package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// projectPattern keeps compose project names filesystem-safe.
var projectPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,39}$`)

const (
	composeRoot     = "/tmp/agent-sandbox-compose"
	composeTimeout  = 15 * time.Minute
	downTimeout     = 2 * time.Minute
	maxComposeFiles = 12 << 20 // total inline files per call
)

// composeUp brings a project up (-d --build) from inline yaml + files.
func (s *Server) composeUp(ctx context.Context, sess *session, raw json.RawMessage) toolResult {
	var a struct {
		Project string            `json:"project"`
		Compose string            `json:"compose"`
		Files   map[string]string `json:"files"`
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		return badArgs(err)
	}
	if strings.TrimSpace(a.Compose) == "" {
		return fail("compose is required: the compose.yaml content")
	}
	project := a.Project
	if project == "" {
		project = s.projectDefault(sess)
	}
	if !projectPattern.MatchString(project) {
		return fail("project must be lowercase letters, digits, dashes or underscores (max 40)")
	}

	dir := filepath.Join(composeRoot, project)
	files := map[string]string{"compose.yaml": a.Compose}
	total := 0
	for name, content := range a.Files {
		clean := filepath.Clean(strings.ReplaceAll(name, "\\", "/"))
		if clean == "." || strings.HasPrefix(clean, "/") || clean == ".." || strings.HasPrefix(clean, "../") {
			return fail("file path %q must be relative and stay inside the project", name)
		}
		files[clean] = content
	}
	for _, c := range files {
		total += len(c)
	}
	if total > maxComposeFiles {
		return fail("files exceed %d MB — send only what the project needs", maxComposeFiles>>20)
	}
	for name, content := range files {
		target := filepath.Join(dir, name)
		if !strings.HasPrefix(target, dir+string(os.PathSeparator)) {
			return fail("file path %q escapes the project directory", name)
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return fail("cannot prepare the project directory: %v", err)
		}
		if err := os.WriteFile(target, []byte(content), 0o644); err != nil {
			return fail("cannot write %s: %v", name, err)
		}
	}
	certs, err := s.clientCertDir()
	if err != nil {
		return fail("%s", err)
	}
	out, err := s.runCompose(ctx, certs, []string{"-p", project, "-f", filepath.Join(dir, "compose.yaml"),
		"up", "-d", "--build", "--wait", "--wait-timeout", "300"}, composeTimeout)
	if err != nil {
		return fail("compose up failed:\n%s\n(If a service was refused above, the reason quotes the sandbox policy.)", tail(out, 4000))
	}
	ps, _ := s.runCompose(ctx, certs, []string{"-p", project, "ps"}, time.Minute)
	return text("Project %q is up.\n%s\n%s", project, tail(strings.TrimSpace(out), 2000), tail(strings.TrimSpace(ps), 2000))
}

// composeDown stops and removes a project (containers, networks, volumes).
func (s *Server) composeDown(ctx context.Context, sess *session, raw json.RawMessage) toolResult {
	var a struct{ Project string }
	if err := json.Unmarshal(raw, &a); err != nil {
		return badArgs(err)
	}
	project := a.Project
	if project == "" {
		project = s.projectDefault(sess)
	}
	if !projectPattern.MatchString(project) {
		return fail("invalid project name")
	}
	certs, err := s.clientCertDir()
	if err != nil {
		return fail("%s", err)
	}
	if out, err := s.runCompose(ctx, certs, []string{"-p", project, "down", "-v", "--remove-orphans"}, downTimeout); err != nil {
		return fail("compose down failed:\n%s", tail(out, 2000))
	}
	return text("Project %q is removed.", project)
}

// projectDefault names a project after the session's label, so the owner's
// connection list and the compose project agree.
func (s *Server) projectDefault(sess *session) string {
	_, cn, _ := s.sessions.state(sess)
	return strings.TrimPrefix(cn, "mcp-")
}

// clientCertDir prepares a directory with the names the docker CLI expects
// (ca.pem / cert.pem / key.pem) from the sandbox's own certificate files.
func (s *Server) clientCertDir() (string, error) {
	dir := "/tmp/agent-sandbox-cli-certs"
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	pairs := [][2]string{
		{"ca.pem", "ca.pem"},
		{"cert.pem", "client-cert.pem"},
		{"key.pem", "client-key.pem"},
	}
	for _, p := range pairs {
		raw, err := os.ReadFile(filepath.Join(s.opts.CertDir, p[1]))
		if err != nil {
			return "", fmt.Errorf("cannot read the sandbox client certificate (%s) — is it enrolled yet? %w", p[1], err)
		}
		if err := os.WriteFile(filepath.Join(dir, p[0]), raw, 0o600); err != nil {
			return "", err
		}
	}
	return dir, nil
}

// runCompose runs one docker compose command against the policy proxy and
// returns its combined output.
func (s *Server) runCompose(ctx context.Context, certDir string, args []string, timeout time.Duration) (string, error) {
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(cctx, "docker", append([]string{"compose"}, args...)...)
	cmd.Env = append(os.Environ(),
		"DOCKER_HOST=tcp://127.0.0.1:"+fmt.Sprint(s.opts.APIPort),
		"DOCKER_TLS_VERIFY=1",
		"DOCKER_CERT_PATH="+certDir,
	)
	var buf bytes.Buffer
	cmd.Stdout, cmd.Stderr = &buf, &buf
	err := cmd.Run()
	return buf.String(), err
}
