package mcpserver

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/haipham22/agent-sandbox/internal/proxy"
)

const (
	// maxResponse caps what one Docker call may return into a tool result.
	maxResponse = 8 << 20
	// maxContext caps a tar archive built from inline files.
	maxContext = 12 << 20

	callTimeout = 2 * time.Minute
	longTimeout = 15 * time.Minute // pulls, builds, waiting for a container
)

// dockerResult is one replayed Docker Engine API response.
type dockerResult struct {
	status int
	body   []byte
}

// message extracts the daemon's (or the policy proxy's) {"message": ...}.
func (d dockerResult) message() string {
	var m struct {
		Message string `json:"message"`
	}
	if json.Unmarshal(d.body, &m) == nil && m.Message != "" {
		return m.Message
	}
	return strings.TrimSpace(string(d.body))
}

func (d dockerResult) ok() bool { return d.status >= 200 && d.status < 300 }

// docker replays one Docker Engine API request through the policy proxy
// in-process, attributed to the session's identity and client IP.
func (s *Server) docker(ctx context.Context, sess *session, method, p string, q url.Values, body io.Reader, contentType string, timeout time.Duration) dockerResult {
	_, cn, _ := s.sessions.state(sess)
	ctx, cancel := context.WithTimeout(proxy.WithClientCN(ctx, cn), timeout)
	defer cancel()
	target := "http://docker" + p
	if len(q) > 0 {
		target += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		return dockerResult{status: http.StatusBadRequest, body: jsonMessage(err.Error())}
	}
	req.RemoteAddr = sess.remote // the agent machine's IP, shown in Recent connections
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	rec := &capture{header: http.Header{}}
	s.opts.Docker.ServeHTTP(rec, req)
	if rec.status == 0 {
		rec.status = http.StatusOK
	}
	if rec.truncated {
		rec.buf.WriteString("\n… (output truncated)")
	}
	return dockerResult{status: rec.status, body: rec.buf.Bytes()}
}

// dockerJSON marshals v as the request body.
func (s *Server) dockerJSON(ctx context.Context, sess *session, method, p string, q url.Values, v any, timeout time.Duration) dockerResult {
	var body io.Reader
	if v != nil {
		raw, err := json.Marshal(v)
		if err != nil {
			return dockerResult{status: http.StatusBadRequest, body: jsonMessage(err.Error())}
		}
		body = bytes.NewReader(raw)
	}
	return s.docker(ctx, sess, method, p, q, body, "application/json", timeout)
}

// capture is a ResponseWriter that keeps the status and a bounded body.
type capture struct {
	header    http.Header
	status    int
	buf       bytes.Buffer
	truncated bool
}

func (c *capture) Header() http.Header { return c.header }

func (c *capture) WriteHeader(code int) {
	if c.status == 0 {
		c.status = code
	}
}

func (c *capture) Write(p []byte) (int, error) {
	if c.status == 0 {
		c.status = http.StatusOK
	}
	room := maxResponse - c.buf.Len()
	if room <= 0 {
		c.truncated = true
		return len(p), nil
	}
	if len(p) > room {
		c.truncated = true
		c.buf.Write(p[:room])
		return len(p), nil
	}
	return c.buf.Write(p)
}

// Flush satisfies http.Flusher for the reverse proxy's streaming.
func (c *capture) Flush() {}

func jsonMessage(msg string) []byte {
	raw, _ := json.Marshal(map[string]string{"message": msg})
	return raw
}

// demux splits Docker's multiplexed stdout/stderr stream (8-byte frame
// headers); a TTY stream (no headers) is returned as is.
func demux(b []byte) string {
	if len(b) < 8 || b[0] > 2 || b[1] != 0 || b[2] != 0 || b[3] != 0 {
		return string(b)
	}
	var out strings.Builder
	for len(b) >= 8 {
		n := int(binary.BigEndian.Uint32(b[4:8]))
		b = b[8:]
		if n > len(b) {
			n = len(b)
		}
		out.Write(b[:n])
		b = b[n:]
	}
	return out.String()
}

// tarFiles builds an in-memory tar of inline files (path → content). Paths
// must be relative and stay inside the archive.
func tarFiles(files map[string]string) ([]byte, error) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	now := time.Now()
	total := 0
	for name, content := range files {
		clean := path.Clean(strings.ReplaceAll(name, "\\", "/"))
		if clean == "." || strings.HasPrefix(clean, "/") || clean == ".." || strings.HasPrefix(clean, "../") {
			return nil, fmt.Errorf("file path %q must be relative and stay inside the context", name)
		}
		total += len(content)
		if total > maxContext {
			return nil, fmt.Errorf("files exceed %d MB — send only what the build needs", maxContext>>20)
		}
		if err := tw.WriteHeader(&tar.Header{Name: clean, Mode: 0o644, Size: int64(len(content)), ModTime: now, Format: tar.FormatPAX}); err != nil {
			return nil, err
		}
		if _, err := io.WriteString(tw, content); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// jsonStream reads a Docker progress stream (one JSON object per line) and
// returns the human-readable text and the first error it reports.
func jsonStream(b []byte) (text string, errMsg string) {
	var out strings.Builder
	dec := json.NewDecoder(bytes.NewReader(b))
	for {
		var m struct {
			Stream   string `json:"stream"`
			Status   string `json:"status"`
			Progress string `json:"progress"`
			ID       string `json:"id"`
			Error    string `json:"error"`
		}
		if err := dec.Decode(&m); err != nil {
			break
		}
		switch {
		case m.Error != "":
			if errMsg == "" {
				errMsg = m.Error
			}
		case m.Stream != "":
			out.WriteString(m.Stream)
		case m.Status != "" && m.Progress == "":
			if m.ID != "" {
				out.WriteString(m.ID + ": ")
			}
			out.WriteString(m.Status + "\n")
		}
	}
	return out.String(), errMsg
}

// splitImage turns "repo[:tag]" into repo and tag; a digest stays in repo.
func splitImage(ref string) (string, string) {
	if strings.Contains(ref, "@") {
		return ref, ""
	}
	i := strings.LastIndex(ref, ":")
	if i < 0 || strings.Contains(ref[i:], "/") { // registry port, not a tag
		return ref, "latest"
	}
	return ref[:i], ref[i+1:]
}
