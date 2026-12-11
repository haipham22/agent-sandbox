package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// maxFailedConnects ends a session that keeps guessing tokens.
const maxFailedConnects = 10

// containerRef is what Docker accepts as a container name or id; anything
// else (slashes, "..") is refused before it reaches a URL path.
var containerRef = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)

// badArgs explains a tool call whose arguments do not decode (wrong types),
// instead of a misleading "x is required".
func badArgs(err error) toolResult {
	return fail("invalid arguments: %v", err)
}

// containerArg validates the container argument of a tool call.
func containerArg(name string) (toolResult, bool) {
	if name == "" {
		return fail("container is required"), false
	}
	if !containerRef.MatchString(name) {
		return fail("%q is not a container name or id (letters, digits, _ . - only)", name), false
	}
	return toolResult{}, true
}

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
		"Containers keep running after this session ends — remove the ones you no longer need with remove_container. "+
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
			description: "Unlock this session with the token the sandbox owner handed out (the user pastes it into the chat). Call it once, before any other tool. Not needed when the MCP registration already sends an access token in its Authorization header. A one-time token cannot be reused; a new session needs a new one.",
			schema:      obj(map[string]any{"token": str("The token from the sandbox owner (one-time or access token)")}, "token")},
		{name: "status", run: s.toolStatus,
			description: "Show the sandbox daemon version, container/image counts and this session's identity.",
			schema:      obj(map[string]any{})},
		{name: "list_containers", run: s.toolListContainers,
			description: "List containers in the sandbox.",
			schema:      obj(map[string]any{"all": flag("Include stopped containers (default true)")})},
		{name: "run_container", run: s.toolRunContainer,
			description: fmt.Sprintf("Create and start a container (pulls the image if needed). Publish ports as \"HOST:CONTAINER\" with HOST in %d-%d (the session instructions give the URL to open). The container keeps running after this session ends.", s.opts.PortMin, s.opts.PortMax),
			schema: obj(map[string]any{
				"image":   str("Image, e.g. nginx:alpine"),
				"name":    str("Container name"),
				"command": strs("Command and arguments (overrides the image CMD)"),
				"env":     strMap("Environment variables"),
				"ports":   strs("Published ports, e.g. [\"29300:80\", \"29301:53/udp\"] or a range [\"29300-29310:3000-3010\"] (equal sizes, mapped in order)"),
				"volumes": strs("Volumes, e.g. [\"data:/var/lib/data\"] (named) or sandbox paths"),
				"network": str("Network to join"),
				"workdir": str("Working directory"),
				"detach":  flag("Return right after start (default true); false waits for exit and returns the logs"),
				"remove":  flag("Remove the container when it exits"),
				"kvm":     flag("Map /dev/kvm into the container for hardware-accelerated VMs, e.g. an Android emulator. Works only when the sandbox owner started the sandbox with --allow-kvm"),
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
		{name: "compose_up", run: s.composeUp,
			description: "Deploy a compose project: send compose.yaml plus every file it needs (Dockerfiles, sources, .env) and it runs docker compose up -d --build --wait inside the sandbox. Build contexts and relative bind mounts resolve inside the sandbox. One project at a time; running it again replaces the project's services.",
			schema: obj(map[string]any{
				"project": str("Project name, lowercase (default: this session's label)"),
				"compose": str("The compose.yaml content"),
				"files":   strMap("Project files: path relative to the project → content (Dockerfile, sources, .env, …)"),
			}, "compose")},
		{name: "compose_down", run: s.composeDown,
			description: "Stop and remove a compose project (containers, networks, volumes).",
			schema:      obj(map[string]any{"project": str("Project name (default: this session's label)")})},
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
	label, ok := s.authenticate(strings.TrimSpace(a.Token))
	if !ok {
		var tooMany bool
		s.sessions.update(sess, func(x *session) { x.failedConnects++; tooMany = x.failedConnects >= maxFailedConnects })
		if tooMany {
			s.sessions.remove(sess.id)
			return fail("Too many wrong tokens: this session is closed. Reconnect the MCP server and paste a fresh token from the user.")
		}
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
		KVM                           bool
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		return badArgs(err)
	}
	// Fields this tool deliberately does not offer must not be smuggled in
	// and silently dropped: the agent should know the sandbox said no.
	var smuggled map[string]json.RawMessage
	_ = json.Unmarshal(raw, &smuggled)
	for _, key := range []string{"privileged", "host_config", "cap_add", "capadd", "cap_drop", "devices",
		"device_requests", "device_cgroup_rules", "security_opt", "sysctls", "cgroup_parent",
		"runtime", "pid_mode", "ipc_mode", "uts_mode", "userns_mode", "cgroupns_mode", "gpus"} {
		if _, present := smuggled[key]; present {
			return fail("run_container does not support %q — the sandbox never grants host-level options; image + ports + env covers running apps", key)
		}
	}
	if a.Image == "" {
		return fail("run_container needs at least an image")
	}
	detach := a.Detach == nil || *a.Detach
	remove := a.Remove != nil && *a.Remove

	exposed, bindings, hostPorts, err := parsePortSpecs(a.Ports)
	if err != nil {
		return fail("%s", err)
	}
	env := make([]string, 0, len(a.Env))
	for k, v := range a.Env {
		env = append(env, k+"="+v)
	}
	sort.Strings(env)

	hostConfig := map[string]any{"PortBindings": bindings, "Binds": a.Volumes, "NetworkMode": a.Network,
		// When waiting for the logs, remove after reading them instead.
		"AutoRemove": remove && detach}
	if a.KVM { // the policy proxy decides: allowed only under --allow-kvm
		hostConfig["Devices"] = []map[string]string{{"PathOnHost": "/dev/kvm", "PathInContainer": "/dev/kvm", "CgroupPermissions": "rwm"}}
	}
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
		// Do not leave a "Created" container behind holding the name: the agent
		// retries with the same name and would hit a conflict otherwise.
		s.docker(ctx, sess, http.MethodDelete, "/containers/"+id, url.Values{"force": {"1"}}, nil, "", callTimeout)
		return fail("%s did not start and was removed: %s", shortID(id), st.message())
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
		if err := json.Unmarshal(raw, &a); err != nil {
			return badArgs(err)
		}
		if r, ok := containerArg(a.Container); !ok {
			return r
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
	if err := json.Unmarshal(raw, &a); err != nil {
		return badArgs(err)
	}
	if r, ok := containerArg(a.Container); !ok {
		return r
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
	if err := json.Unmarshal(raw, &a); err != nil {
		return badArgs(err)
	}
	if r, ok := containerArg(a.Container); !ok {
		return r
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
	if err := json.Unmarshal(raw, &a); err != nil {
		return badArgs(err)
	}
	if r, ok := containerArg(a.Container); !ok {
		return r
	}
	if len(a.Command) == 0 {
		return fail("command is required, e.g. [\"sh\", \"-c\", \"ls\"]")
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
	if err := json.Unmarshal(raw, &a); err != nil {
		return badArgs(err)
	}
	if r, ok := containerArg(a.Container); !ok {
		return r
	}
	if a.Path == "" || len(a.Files) == 0 {
		return fail("path and files are required")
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
	if err := json.Unmarshal(raw, &a); err != nil {
		return badArgs(err)
	}
	if !strings.HasPrefix(a.Path, "/") {
		return fail("path is required and must start with /")
	}
	if clean := path.Clean(a.Path); clean != a.Path {
		return fail("use a clean API path: %q, not %q", clean, a.Path)
	}
	method := strings.ToUpper(a.Method)
	if method == "" {
		method = http.MethodGet
	}
	q := url.Values{}
	for k, v := range a.Query {
		q.Set(k, v)
	}
	// Streaming endpoints never end on their own; a tool call must. Bound
	// them to "what happened until now" instead of hanging for minutes.
	endpoint := strings.TrimPrefix(policyPath(a.Path), "/")
	switch {
	case endpoint == "events" && q.Get("until") == "":
		q.Set("until", strconv.FormatInt(time.Now().Unix(), 10))
	case strings.HasSuffix(endpoint, "/stats") && q.Get("stream") == "":
		q.Set("stream", "false")
	case strings.HasSuffix(endpoint, "/logs") && (q.Get("follow") == "1" || q.Get("follow") == "true"):
		return fail("follow=true never returns inside a tool call — use container_logs (or docker_api without follow) and poll")
	case strings.HasSuffix(endpoint, "/attach"):
		return fail("attach needs an interactive stream, which tool calls cannot hold — use exec or container_logs")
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

// --- port specs ---

// maxPortRange bounds how many ports one range may span.
const maxPortRange = 128

// parsePortSpecs turns "HOST:CONTAINER[/proto]" entries (singles or ranges,
// e.g. "29300-29310:3000-3010") into the create-container body's ExposedPorts
// and PortBindings, plus the host ports for the reply text. Equal-size ranges
// map one to one; a single container port may bind a whole host range.
func parsePortSpecs(specs []string) (map[string]struct{}, map[string][]map[string]string, []string, error) {
	exposed := map[string]struct{}{}
	bindings := map[string][]map[string]string{}
	var hostPorts []string
	for _, spec := range specs {
		hostPart, contPart, ok := strings.Cut(strings.TrimSpace(spec), ":")
		if !ok { // "8000" = expose container port 8000, publish nothing
			hostPart, contPart = "", hostPart
		}
		proto := "/tcp"
		if i := strings.LastIndex(contPart, "/"); i >= 0 {
			proto = contPart[i:]
			contPart = contPart[:i]
		}
		hosts, err := expandPorts(hostPart)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("host side of %q: %w", spec, err)
		}
		containers, err := expandPorts(contPart)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("container side of %q: %w", spec, err)
		}
		switch {
		case len(hosts) > 0 && len(containers) == len(hosts):
			for i, cp := range containers {
				key := cp + proto
				exposed[key] = struct{}{}
				bindings[key] = append(bindings[key], map[string]string{"HostPort": hosts[i]})
				hostPorts = append(hostPorts, hosts[i])
			}
		case len(containers) == 1 && len(hosts) > 0:
			key := containers[0] + proto
			exposed[key] = struct{}{}
			bindings[key] = append(bindings[key], map[string]string{"HostPort": hostPart})
			hostPorts = append(hostPorts, hosts...)
		case len(hosts) == 0:
			for _, cp := range containers {
				exposed[cp+proto] = struct{}{}
			}
		default:
			return nil, nil, nil, fmt.Errorf("port spec %q: %d host ports but %d container ports — use equal ranges",
				spec, len(hosts), len(containers))
		}
	}
	return exposed, bindings, hostPorts, nil
}

// expandPorts enumerates "a" as ["a"] and "a-b" as [a, a+1, …, b]; ports keep
// their string form.
func expandPorts(s string) ([]string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	loStr, hiStr, ranged := strings.Cut(s, "-")
	lo, err := strconv.Atoi(loStr)
	if err != nil {
		return nil, fmt.Errorf("%q is not a port or port range", s)
	}
	hi := lo
	if ranged {
		if hi, err = strconv.Atoi(hiStr); err != nil {
			return nil, fmt.Errorf("%q is not a port or port range", s)
		}
	}
	if lo < 1 || hi > 65535 || lo > hi {
		return nil, fmt.Errorf("%q is not a valid port range", s)
	}
	if hi-lo+1 > maxPortRange {
		return nil, fmt.Errorf("ranges span at most %d ports", maxPortRange)
	}
	out := make([]string, 0, hi-lo+1)
	for p := lo; p <= hi; p++ {
		out = append(out, strconv.Itoa(p))
	}
	return out, nil
}

// --- small helpers ---

// policyPath drops an API version prefix (/v1.51/...) so endpoint checks see
// the bare path.
func policyPath(p string) string {
	if rest, ok := strings.CutPrefix(p, "/v"); ok {
		if i := strings.IndexByte(rest, '/'); i > 0 {
			if _, err := strconv.ParseFloat(rest[:i], 64); err == nil {
				return rest[i:]
			}
		}
	}
	return p
}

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
