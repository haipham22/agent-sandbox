package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// tool is one MCP tool. open tools work on a locked session (connect only).
type tool struct {
	name        string
	description string
	schema      map[string]any
	open        bool
	run         func(ctx context.Context, sess *session, args json.RawMessage) toolResult
}

type toolResult struct {
	Content []textContent `json:"content"`
	IsError bool          `json:"isError,omitempty"`
}

type textContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

func text(format string, a ...any) toolResult {
	return toolResult{Content: []textContent{{Type: "text", Text: fmt.Sprintf(format, a...)}}}
}

func fail(format string, a ...any) toolResult {
	r := text(format, a...)
	r.IsError = true
	return r
}

func (s *Server) callTool(r *http.Request, sess *session, name string, args json.RawMessage) toolResult {
	for _, t := range s.tools {
		if t.name != name {
			continue
		}
		if unlocked, _, hint := s.sessions.state(sess); !t.open && !unlocked {
			msg := "This session is not connected to the sandbox yet. Ask the user for the one-time token from the sandbox owner and call the connect tool with it."
			if hint != "" {
				msg = "Not connected: " + hint + ". Ask the user for a fresh token and call connect with it (or update the Authorization header and reconnect the MCP server)."
			}
			return fail("%s", msg)
		}
		if len(args) == 0 || string(args) == "null" {
			args = json.RawMessage("{}")
		}
		return t.run(r.Context(), sess, args)
	}
	return fail("unknown tool %q", name)
}

// rules is what an agent must know to use the sandbox well.
func (s *Server) rules() string {
	return fmt.Sprintf("Publish container ports only on host ports %d-%d; a published app is reachable at http://%s:<host port>. "+
		"Bind mounts only see files inside the sandbox, not the agent machine — ship code with copy_to_container or build_image. "+
		"When the sandbox refuses a request, the error says why and how to fix it; adjust instead of working around it.",
		s.opts.PortMin, s.opts.PortMax, s.opts.HostIP())
}

func (s *Server) instructions() string {
	return "This MCP server controls an isolated Docker daemon (agent-sandbox \"" + s.opts.Name + "\"). " +
		"Before anything else, call connect with the one-time token the user pastes (unless the MCP configuration already sent it). " +
		s.rules()
}

// --- JSON schema helpers ---

func obj(props map[string]any, required ...string) map[string]any {
	m := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		m["required"] = required
	}
	return m
}

func str(desc string) map[string]any  { return map[string]any{"type": "string", "description": desc} }
func flag(desc string) map[string]any { return map[string]any{"type": "boolean", "description": desc} }
func num(desc string) map[string]any  { return map[string]any{"type": "integer", "description": desc} }
func strs(desc string) map[string]any {
	return map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": desc}
}
func strMap(desc string) map[string]any {
	return map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}, "description": desc}
}

func (s *Server) toolset() []tool {
	containerArg := str("Container name or id")
	return []tool{
		{name: "connect", open: true, run: s.toolConnect,
			description: "Unlock this session with the one-time token the sandbox owner handed out (the user pastes it into the chat). Call it once, before any other tool. The token cannot be reused; a new session needs a new token.",
			schema:      obj(map[string]any{"token": str("The one-time token")}, "token")},
		{name: "status", run: s.toolStatus,
			description: "Show the sandbox daemon version, container/image counts and this session's identity.",
			schema:      obj(map[string]any{})},
		{name: "list_containers", run: s.toolListContainers,
			description: "List containers in the sandbox.",
			schema:      obj(map[string]any{"all": flag("Include stopped containers (default true)")})},
		{name: "run_container", run: s.toolRunContainer,
			description: "Create and start a container (pulls the image if needed). Publish ports as \"HOST:CONTAINER\" with HOST inside the allowed range.",
			schema: obj(map[string]any{
				"image":   str("Image, e.g. nginx:alpine"),
				"name":    str("Container name"),
				"command": strs("Command and arguments (overrides the image CMD)"),
				"env":     strMap("Environment variables"),
				"ports":   strs("Published ports, e.g. [\"29300:80\", \"29301:53/udp\"]"),
				"volumes": strs("Volumes, e.g. [\"data:/var/lib/data\"] (named) or sandbox paths"),
				"network": str("Network to join"),
				"workdir": str("Working directory"),
				"detach":  flag("Return right after start (default true); false waits for exit and returns the logs"),
				"remove":  flag("Remove the container when it exits"),
			}, "image")},
		{name: "start_container", run: s.simpleContainer(http.MethodPost, "/start", "Started"),
			description: "Start a stopped container.", schema: obj(map[string]any{"container": containerArg}, "container")},
		{name: "stop_container", run: s.simpleContainer(http.MethodPost, "/stop", "Stopped"),
			description: "Stop a running container.", schema: obj(map[string]any{"container": containerArg}, "container")},
		{name: "remove_container", run: s.toolRemoveContainer,
			description: "Remove a container.",
			schema:      obj(map[string]any{"container": containerArg, "force": flag("Kill it first if it is running")}, "container")},
		{name: "container_logs", run: s.toolLogs,
			description: "Fetch a container's recent stdout/stderr.",
			schema:      obj(map[string]any{"container": containerArg, "tail": num("Number of lines from the end (default 200)")}, "container")},
		{name: "exec", run: s.toolExec,
			description: "Run a command inside a running container and return its output and exit code (non-interactive).",
			schema: obj(map[string]any{
				"container": containerArg,
				"command":   strs("Command and arguments, e.g. [\"sh\", \"-c\", \"ls -la\"]"),
				"workdir":   str("Working directory"),
				"env":       strMap("Extra environment variables"),
			}, "container", "command")},
		{name: "list_images", run: s.toolListImages,
			description: "List images in the sandbox.", schema: obj(map[string]any{})},
		{name: "pull_image", run: s.toolPull,
			description: "Pull an image into the sandbox.", schema: obj(map[string]any{"image": str("Image, e.g. postgres:16")}, "image")},
		{name: "build_image", run: s.toolBuild,
			description: "Build an image from a Dockerfile and inline files (the agent machine's files are not visible to the sandbox, so send the build context's files here; up to 12 MB).",
			schema: obj(map[string]any{
				"tag":        str("Image tag, e.g. myapp:dev"),
				"dockerfile": str("Dockerfile content (or include a \"Dockerfile\" entry in files)"),
				"files":      strMap("Build context files: relative path → content"),
				"build_args": strMap("Build arguments"),
				"target":     str("Target stage"),
			}, "tag")},
		{name: "copy_to_container", run: s.toolCopy,
			description: "Write files into a container (the target directory must exist), e.g. to ship source code. Up to 12 MB.",
			schema: obj(map[string]any{
				"container": containerArg,
				"path":      str("Existing directory inside the container, e.g. /app"),
				"files":     strMap("Files: path relative to that directory → content"),
			}, "container", "path", "files")},
		{name: "docker_api", run: s.toolDockerAPI,
			description: "Call any Docker Engine API endpoint (volumes, networks, inspect, …). The sandbox's policy applies like for every other tool.",
			schema: obj(map[string]any{
				"method": str("HTTP method (default GET)"),
				"path":   str("API path, e.g. /volumes or /containers/web/json"),
				"query":  strMap("Query parameters"),
				"body":   map[string]any{"description": "JSON request body"},
			}, "path")},
	}
}

// --- tools ---

func (s *Server) toolConnect(_ context.Context, sess *session, raw json.RawMessage) toolResult {
	if unlocked, cn, _ := s.sessions.state(sess); unlocked {
		return text("Already connected to sandbox %q as %s. %s", s.opts.Name, cn, s.rules())
	}
	var a struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(raw, &a)
	label, ok := s.opts.Tokens.Consume(strings.TrimSpace(a.Token))
	if !ok {
		return fail("That token is invalid, expired (5 minutes) or already used. Ask the user for a fresh one: the sandbox page, or `npx -y @haipham22/agent-sandbox token` on the sandbox host.")
	}
	s.sessions.update(sess, func(x *session) { x.unlocked, x.label, x.authHint = true, label, "" })
	_, cn, _ := s.sessions.state(sess)
	s.opts.Logger.Infow("mcp session unlocked", "via", "connect tool", "cn", cn, "remote", sess.remote)
	return text("Connected to sandbox %q as %s. %s", s.opts.Name, cn, s.rules())
}

func (s *Server) toolStatus(ctx context.Context, sess *session, _ json.RawMessage) toolResult {
	_, cn, _ := s.sessions.state(sess)
	ver := s.docker(ctx, sess, http.MethodGet, "/version", nil, nil, "", callTimeout)
	info := s.docker(ctx, sess, http.MethodGet, "/info", nil, nil, "", callTimeout)
	if !ver.ok() || !info.ok() {
		return fail("the sandbox daemon is not answering: %s", ver.message())
	}
	var v struct{ Version, APIVersion string }
	var i struct {
		Containers, ContainersRunning, Images, NCPU int
		MemTotal                                    int64
	}
	_ = json.Unmarshal(ver.body, &v)
	_ = json.Unmarshal(info.body, &i)
	return text("Sandbox %q — Docker %s (API %s), %d CPU, %.1f GB RAM\nContainers: %d (%d running) · Images: %d\nSession: %s from %s, ends after %s idle or at %s.\n%s",
		s.opts.Name, v.Version, v.APIVersion, i.NCPU, float64(i.MemTotal)/(1<<30),
		i.Containers, i.ContainersRunning, i.Images,
		cn, sess.remote, s.opts.IdleTTL, sess.created.Add(s.opts.MaxTTL).Format(time.RFC3339), s.rules())
}

func (s *Server) toolListContainers(ctx context.Context, sess *session, raw json.RawMessage) toolResult {
	a := struct {
		All *bool `json:"all"`
	}{}
	_ = json.Unmarshal(raw, &a)
	q := url.Values{"all": {"1"}}
	if a.All != nil && !*a.All {
		q = nil
	}
	res := s.docker(ctx, sess, http.MethodGet, "/containers/json", q, nil, "", callTimeout)
	if !res.ok() {
		return fail("%s", res.message())
	}
	var list []struct {
		ID, Image, State, Status string
		Names                    []string
		Ports                    []struct {
			PublicPort, PrivatePort int
			Type                    string
		}
	}
	_ = json.Unmarshal(res.body, &list)
	if len(list) == 0 {
		return text("No containers.")
	}
	var b strings.Builder
	for _, c := range list {
		name := ""
		if len(c.Names) > 0 {
			name = strings.TrimPrefix(c.Names[0], "/")
		}
		var ports []string
		seen := map[string]bool{} // Docker lists one mapping per IP family
		for _, p := range c.Ports {
			if p.PublicPort > 0 {
				u := fmt.Sprintf("http://%s:%d→%d/%s", s.opts.HostIP(), p.PublicPort, p.PrivatePort, p.Type)
				if !seen[u] {
					seen[u] = true
					ports = append(ports, u)
				}
			}
		}
		fmt.Fprintf(&b, "%s  %s  %s  %s (%s)  %s\n", shortID(c.ID), name, c.Image, c.State, c.Status, strings.Join(ports, " "))
	}
	return text("%s", b.String())
}

func (s *Server) toolRunContainer(ctx context.Context, sess *session, raw json.RawMessage) toolResult {
	var a struct {
		Image, Name, Network, Workdir string
		Command, Ports, Volumes       []string
		Env                           map[string]string
		Detach, Remove                *bool
	}
	if err := json.Unmarshal(raw, &a); err != nil || a.Image == "" {
		return fail("run_container needs at least an image")
	}
	detach := a.Detach == nil || *a.Detach
	remove := a.Remove != nil && *a.Remove

	exposed := map[string]struct{}{}
	bindings := map[string][]map[string]string{}
	var hostPorts []string
	for _, p := range a.Ports {
		host, cont, ok := strings.Cut(strings.TrimSpace(p), ":")
		if !ok {
			host, cont = "", host
		}
		if !strings.Contains(cont, "/") {
			cont += "/tcp"
		}
		exposed[cont] = struct{}{}
		bindings[cont] = append(bindings[cont], map[string]string{"HostPort": host})
		if host != "" {
			hostPorts = append(hostPorts, host)
		}
	}
	env := make([]string, 0, len(a.Env))
	for k, v := range a.Env {
		env = append(env, k+"="+v)
	}
	sort.Strings(env)

	hostConfig := map[string]any{"PortBindings": bindings, "Binds": a.Volumes, "NetworkMode": a.Network,
		// When waiting for the logs, remove after reading them instead.
		"AutoRemove": remove && detach}
	create := map[string]any{"Image": a.Image, "Env": env, "WorkingDir": a.Workdir, "ExposedPorts": exposed, "HostConfig": hostConfig}
	if len(a.Command) > 0 {
		create["Cmd"] = a.Command
	}
	q := url.Values{}
	if a.Name != "" {
		q.Set("name", a.Name)
	}
	res := s.dockerJSON(ctx, sess, http.MethodPost, "/containers/create", q, create, callTimeout)
	if res.status == http.StatusNotFound && strings.Contains(strings.ToLower(res.message()), "no such image") {
		if r := s.toolPull(ctx, sess, mustJSON(map[string]string{"image": a.Image})); r.IsError {
			return r
		}
		res = s.dockerJSON(ctx, sess, http.MethodPost, "/containers/create", q, create, callTimeout)
	}
	if !res.ok() {
		return fail("%s", res.message())
	}
	var created struct{ ID string }
	_ = json.Unmarshal(res.body, &created)
	id := created.ID
	if st := s.docker(ctx, sess, http.MethodPost, "/containers/"+id+"/start", nil, nil, "", callTimeout); !st.ok() {
		return fail("created %s but it did not start: %s", shortID(id), st.message())
	}
	label := shortID(id)
	if a.Name != "" {
		label = a.Name + " (" + shortID(id) + ")"
	}
	if detach {
		msg := "Started " + label + "."
		for _, hp := range hostPorts {
			msg += fmt.Sprintf("\nReachable at http://%s:%s", s.opts.HostIP(), hp)
		}
		return text("%s", msg)
	}
	wait := s.docker(ctx, sess, http.MethodPost, "/containers/"+id+"/wait", nil, nil, "", longTimeout)
	var w struct{ StatusCode int }
	_ = json.Unmarshal(wait.body, &w)
	logs := s.docker(ctx, sess, http.MethodGet, "/containers/"+id+"/logs", url.Values{"stdout": {"1"}, "stderr": {"1"}}, nil, "", callTimeout)
	if remove {
		s.docker(ctx, sess, http.MethodDelete, "/containers/"+id, url.Values{"force": {"1"}}, nil, "", callTimeout)
	}
	out := text("%s exited with code %d.\n%s", label, w.StatusCode, demux(logs.body))
	out.IsError = w.StatusCode != 0
	return out
}

func (s *Server) simpleContainer(method, suffix, done string) func(context.Context, *session, json.RawMessage) toolResult {
	return func(ctx context.Context, sess *session, raw json.RawMessage) toolResult {
		var a struct{ Container string }
		if err := json.Unmarshal(raw, &a); err != nil || a.Container == "" {
			return fail("container is required")
		}
		res := s.docker(ctx, sess, method, "/containers/"+url.PathEscape(a.Container)+suffix, nil, nil, "", callTimeout)
		if !res.ok() && res.status != http.StatusNotModified {
			return fail("%s", res.message())
		}
		return text("%s %s.", done, a.Container)
	}
}

func (s *Server) toolRemoveContainer(ctx context.Context, sess *session, raw json.RawMessage) toolResult {
	var a struct {
		Container string
		Force     bool
	}
	if err := json.Unmarshal(raw, &a); err != nil || a.Container == "" {
		return fail("container is required")
	}
	q := url.Values{}
	if a.Force {
		q.Set("force", "1")
	}
	res := s.docker(ctx, sess, http.MethodDelete, "/containers/"+url.PathEscape(a.Container), q, nil, "", callTimeout)
	if !res.ok() {
		return fail("%s", res.message())
	}
	return text("Removed %s.", a.Container)
}

func (s *Server) toolLogs(ctx context.Context, sess *session, raw json.RawMessage) toolResult {
	var a struct {
		Container string
		Tail      int
	}
	if err := json.Unmarshal(raw, &a); err != nil || a.Container == "" {
		return fail("container is required")
	}
	if a.Tail <= 0 {
		a.Tail = 200
	}
	q := url.Values{"stdout": {"1"}, "stderr": {"1"}, "tail": {strconv.Itoa(a.Tail)}}
	res := s.docker(ctx, sess, http.MethodGet, "/containers/"+url.PathEscape(a.Container)+"/logs", q, nil, "", callTimeout)
	if !res.ok() {
		return fail("%s", res.message())
	}
	out := demux(res.body)
	if out == "" {
		out = "(no output)"
	}
	return text("%s", out)
}

func (s *Server) toolExec(ctx context.Context, sess *session, raw json.RawMessage) toolResult {
	var a struct {
		Container, Workdir string
		Command            []string
		Env                map[string]string
	}
	if err := json.Unmarshal(raw, &a); err != nil || a.Container == "" || len(a.Command) == 0 {
		return fail("container and command are required")
	}
	env := make([]string, 0, len(a.Env))
	for k, v := range a.Env {
		env = append(env, k+"="+v)
	}
	sort.Strings(env)
	create := s.dockerJSON(ctx, sess, http.MethodPost, "/containers/"+url.PathEscape(a.Container)+"/exec", nil,
		map[string]any{"AttachStdout": true, "AttachStderr": true, "Cmd": a.Command, "WorkingDir": a.Workdir, "Env": env}, callTimeout)
	if !create.ok() {
		return fail("%s", create.message())
	}
	var e struct{ ID string }
	_ = json.Unmarshal(create.body, &e)
	run := s.dockerJSON(ctx, sess, http.MethodPost, "/exec/"+e.ID+"/start", nil, map[string]any{"Detach": false, "Tty": false}, longTimeout)
	if !run.ok() {
		return fail("%s", run.message())
	}
	insp := s.docker(ctx, sess, http.MethodGet, "/exec/"+e.ID+"/json", nil, nil, "", callTimeout)
	var st struct{ ExitCode int }
	_ = json.Unmarshal(insp.body, &st)
	out := text("exit code %d\n%s", st.ExitCode, demux(run.body))
	out.IsError = st.ExitCode != 0
	return out
}

func (s *Server) toolListImages(ctx context.Context, sess *session, _ json.RawMessage) toolResult {
	res := s.docker(ctx, sess, http.MethodGet, "/images/json", nil, nil, "", callTimeout)
	if !res.ok() {
		return fail("%s", res.message())
	}
	var list []struct {
		ID       string
		RepoTags []string
		Size     int64
	}
	_ = json.Unmarshal(res.body, &list)
	if len(list) == 0 {
		return text("No images.")
	}
	var b strings.Builder
	for _, im := range list {
		tags := strings.Join(im.RepoTags, ", ")
		if tags == "" {
			tags = "<none>"
		}
		fmt.Fprintf(&b, "%s  %s  %.1f MB\n", shortID(strings.TrimPrefix(im.ID, "sha256:")), tags, float64(im.Size)/(1<<20))
	}
	return text("%s", b.String())
}

func (s *Server) toolPull(ctx context.Context, sess *session, raw json.RawMessage) toolResult {
	var a struct{ Image string }
	if err := json.Unmarshal(raw, &a); err != nil || a.Image == "" {
		return fail("image is required")
	}
	repo, tag := splitImage(a.Image)
	q := url.Values{"fromImage": {repo}}
	if tag != "" {
		q.Set("tag", tag)
	}
	res := s.docker(ctx, sess, http.MethodPost, "/images/create", q, nil, "", longTimeout)
	if !res.ok() {
		return fail("%s", res.message())
	}
	if _, e := jsonStream(res.body); e != "" {
		return fail("pull %s: %s", a.Image, e)
	}
	return text("Pulled %s.", a.Image)
}

func (s *Server) toolBuild(ctx context.Context, sess *session, raw json.RawMessage) toolResult {
	var a struct {
		Tag, Dockerfile, Target string
		Files                   map[string]string
		BuildArgs               map[string]string `json:"build_args"`
	}
	if err := json.Unmarshal(raw, &a); err != nil || a.Tag == "" {
		return fail("tag is required")
	}
	files := map[string]string{}
	for k, v := range a.Files {
		files[k] = v
	}
	if a.Dockerfile != "" {
		files["Dockerfile"] = a.Dockerfile
	}
	if _, ok := files["Dockerfile"]; !ok {
		return fail("send the Dockerfile content in dockerfile (or a \"Dockerfile\" entry in files)")
	}
	ctxTar, err := tarFiles(files)
	if err != nil {
		return fail("%s", err)
	}
	q := url.Values{"t": {a.Tag}, "dockerfile": {"Dockerfile"}, "rm": {"1"}}
	if a.Target != "" {
		q.Set("target", a.Target)
	}
	if len(a.BuildArgs) > 0 {
		q.Set("buildargs", string(mustJSON(a.BuildArgs)))
	}
	res := s.docker(ctx, sess, http.MethodPost, "/build", q, bytes.NewReader(ctxTar), "application/x-tar", longTimeout)
	if !res.ok() {
		return fail("%s", res.message())
	}
	out, e := jsonStream(res.body)
	if e != "" {
		return fail("build failed: %s\n%s", e, tail(out, 4000))
	}
	return text("Built %s.\n%s", a.Tag, tail(out, 2000))
}

func (s *Server) toolCopy(ctx context.Context, sess *session, raw json.RawMessage) toolResult {
	var a struct {
		Container, Path string
		Files           map[string]string
	}
	if err := json.Unmarshal(raw, &a); err != nil || a.Container == "" || a.Path == "" || len(a.Files) == 0 {
		return fail("container, path and files are required")
	}
	archive, err := tarFiles(a.Files)
	if err != nil {
		return fail("%s", err)
	}
	res := s.docker(ctx, sess, http.MethodPut, "/containers/"+url.PathEscape(a.Container)+"/archive",
		url.Values{"path": {a.Path}}, bytes.NewReader(archive), "application/x-tar", callTimeout)
	if !res.ok() {
		return fail("%s", res.message())
	}
	return text("Wrote %d file(s) into %s:%s.", len(a.Files), a.Container, a.Path)
}

func (s *Server) toolDockerAPI(ctx context.Context, sess *session, raw json.RawMessage) toolResult {
	var a struct {
		Method, Path string
		Query        map[string]string
		Body         json.RawMessage
	}
	if err := json.Unmarshal(raw, &a); err != nil || !strings.HasPrefix(a.Path, "/") {
		return fail("path is required and must start with /")
	}
	method := strings.ToUpper(a.Method)
	if method == "" {
		method = http.MethodGet
	}
	q := url.Values{}
	for k, v := range a.Query {
		q.Set(k, v)
	}
	var body *bytes.Reader
	if len(a.Body) > 0 && string(a.Body) != "null" {
		body = bytes.NewReader(a.Body)
	}
	var res dockerResult
	if body != nil {
		res = s.docker(ctx, sess, method, a.Path, q, body, "application/json", callTimeout)
	} else {
		res = s.docker(ctx, sess, method, a.Path, q, nil, "", callTimeout)
	}
	out := text("HTTP %d\n%s", res.status, tail(string(res.body), 64<<10))
	out.IsError = !res.ok()
	return out
}

// --- small helpers ---

func shortID(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

func tail(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return "…" + s[len(s)-n:]
}

func mustJSON(v any) json.RawMessage {
	raw, err := json.Marshal(v)
	if err != nil {
		// Only maps of strings are passed in.
		panic("agent-sandbox/mcp: " + err.Error())
	}
	return raw
}
