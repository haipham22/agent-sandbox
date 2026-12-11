package policy

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"
)

func body(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return b
}

// createBody builds a POST /containers/create body with HostConfig overrides.
func mkCreate(t *testing.T, image string, host map[string]any, extra map[string]any) []byte {
	t.Helper()
	m := map[string]any{"Image": image, "HostConfig": host}
	for k, v := range extra {
		m[k] = v
	}
	return body(t, m)
}

// TestCheckDeny covers every row of the PLAN.md §3 table: at least one deny
// per row, plus a nearby request that must stay allowed.
func TestCheckDeny(t *testing.T) {
	c := DefaultConfig()

	cases := []struct {
		name   string
		method string
		path   string
		query  url.Values
		body   []byte
		reason string // substring expected in the deny message
	}{
		// POST /containers/create — privileged
		{
			name: "create privileged", method: "POST", path: "/containers/create",
			body:   mkCreate(t, "nginx", map[string]any{"Privileged": true}, nil),
			reason: "privileged",
		},
		{
			name: "create cap-add", method: "POST", path: "/containers/create",
			body:   mkCreate(t, "nginx", map[string]any{"CapAdd": []string{"SYS_ADMIN"}}, nil),
			reason: "capabilit",
		},
		{
			name: "create device", method: "POST", path: "/containers/create",
			body:   mkCreate(t, "nginx", map[string]any{"Devices": []any{map[string]string{"PathOnHost": "/dev/kvm"}}}, nil),
			reason: "device",
		},
		{
			name: "create gpu request", method: "POST", path: "/containers/create",
			body:   mkCreate(t, "nginx", map[string]any{"DeviceRequests": []any{map[string]any{"Driver": "nvidia"}}}, nil),
			reason: "gpu",
		},
		{
			name: "create device cgroup rules", method: "POST", path: "/containers/create",
			body:   mkCreate(t, "nginx", map[string]any{"DeviceCgroupRules": []string{"c 195:* rwm"}}, nil),
			reason: "device",
		},
		{
			name: "create pid host", method: "POST", path: "/containers/create",
			body:   mkCreate(t, "nginx", map[string]any{"PidMode": "host"}, nil),
			reason: "pid",
		},
		{
			name: "create ipc host", method: "POST", path: "/containers/create",
			body:   mkCreate(t, "nginx", map[string]any{"IpcMode": "host"}, nil),
			reason: "ipc",
		},
		{
			name: "create uts host", method: "POST", path: "/containers/create",
			body:   mkCreate(t, "nginx", map[string]any{"UTSMode": "host"}, nil),
			reason: "uts",
		},
		{
			name: "create userns host", method: "POST", path: "/containers/create",
			body:   mkCreate(t, "nginx", map[string]any{"UsernsMode": "host"}, nil),
			reason: "userns",
		},
		{
			name: "create cgroupns host", method: "POST", path: "/containers/create",
			body:   mkCreate(t, "nginx", map[string]any{"CgroupnsMode": "host"}, nil),
			reason: "cgroupns",
		},
		{
			name: "create network host", method: "POST", path: "/containers/create",
			body:   mkCreate(t, "nginx", map[string]any{"NetworkMode": "host"}, nil),
			reason: "network",
		},
		{
			name: "create security-opt unconfined", method: "POST", path: "/containers/create",
			body:   mkCreate(t, "nginx", map[string]any{"SecurityOpt": []string{"unconfined"}}, nil),
			reason: "security-opt",
		},
		{
			name: "create security-opt label=disable", method: "POST", path: "/containers/create",
			body:   mkCreate(t, "nginx", map[string]any{"SecurityOpt": []string{"label=disable"}}, nil),
			reason: "security-opt",
		},
		{
			name: "create security-opt seccomp=unconfined", method: "POST", path: "/containers/create",
			body:   mkCreate(t, "nginx", map[string]any{"SecurityOpt": []string{"seccomp=unconfined"}}, nil),
			reason: "security-opt",
		},
		{
			name: "create security-opt apparmor=unconfined", method: "POST", path: "/containers/create",
			body:   mkCreate(t, "nginx", map[string]any{"SecurityOpt": []string{"apparmor=unconfined"}}, nil),
			reason: "security-opt",
		},
		{
			name: "create security-opt SECCOMP=Unconfined", method: "POST", path: "/containers/create",
			body:   mkCreate(t, "nginx", map[string]any{"SecurityOpt": []string{"SECCOMP=Unconfined"}}, nil),
			reason: "security-opt",
		},
		{
			name: "create security-opt seccomp={\"defaultAction\":\"SCMP_ACT_ALLOW\"}", method: "POST", path: "/containers/create",
			body:   mkCreate(t, "nginx", map[string]any{"SecurityOpt": []string{"seccomp={\"defaultAction\":\"SCMP_ACT_ALLOW\"}"}}, nil),
			reason: "security-opt",
		},
		{
			name: "create security-opt systempaths=unconfined", method: "POST", path: "/containers/create",
			body:   mkCreate(t, "nginx", map[string]any{"SecurityOpt": []string{"systempaths=unconfined"}}, nil),
			reason: "security-opt",
		},
		{
			name: "create sysctls", method: "POST", path: "/containers/create",
			body:   mkCreate(t, "nginx", map[string]any{"Sysctls": map[string]string{"net.ipv4.ip_forward": "1"}}, nil),
			reason: "sysctl",
		},
		{
			name: "create cgroup parent", method: "POST", path: "/containers/create",
			body:   mkCreate(t, "nginx", map[string]any{"CgroupParent": "elsewhere"}, nil),
			reason: "cgroup-parent",
		},
		{
			name: "create custom runtime", method: "POST", path: "/containers/create",
			body:   mkCreate(t, "nginx", map[string]any{"Runtime": "youki"}, nil),
			reason: "runtime",
		},
		// POST /containers/create — forbidden bind sources
		{
			name: "create bind docker.sock", method: "POST", path: "/containers/create",
			body:   mkCreate(t, "nginx", map[string]any{"Binds": []string{"/var/run/docker.sock:/s"}}, nil),
			reason: "docker.sock",
		},
		{
			name: "create bind /var/lib/docker", method: "POST", path: "/containers/create",
			body:   mkCreate(t, "nginx", map[string]any{"Binds": []string{"/var/lib/docker:/d"}}, nil),
			reason: "expose",
		},
		{
			name: "create bind /proc", method: "POST", path: "/containers/create",
			body:   mkCreate(t, "nginx", map[string]any{"Binds": []string{"/proc:/p"}}, nil),
			reason: "expose",
		},
		{
			name: "create bind /run parent of inner socket", method: "POST", path: "/containers/create",
			body:   mkCreate(t, "nginx", map[string]any{"Binds": []string{"/run:/r"}}, nil),
			reason: "expose",
		},
		{
			name: "create bind /var/run symlink to /run", method: "POST", path: "/containers/create",
			body:   mkCreate(t, "nginx", map[string]any{"Binds": []string{"/var/run:/vr"}}, nil),
			reason: "expose",
		},
		{
			name: "create mount source /run/inner", method: "POST", path: "/containers/create",
			body: mkCreate(t, "nginx", map[string]any{"Mounts": []any{
				map[string]string{"Type": "bind", "Source": "/run/inner", "Target": "/i"},
			}}, nil),
			reason: "expose",
		},
		{
			name: "create mount source /dev", method: "POST", path: "/containers/create",
			body: mkCreate(t, "nginx", map[string]any{"Mounts": []any{
				map[string]string{"Type": "bind", "Source": "/dev", "Target": "/d"},
			}}, nil),
			reason: "expose",
		},
		// POST /containers/create — ports outside the range
		{
			name: "create port outside range", method: "POST", path: "/containers/create",
			body: mkCreate(t, "nginx", map[string]any{"PortBindings": map[string]any{
				"80/tcp": []any{map[string]string{"HostPort": "8081"}},
			}}, nil),
			reason: "29300-29399",
		},
		{
			name: "create port range straddling limit", method: "POST", path: "/containers/create",
			body: mkCreate(t, "nginx", map[string]any{"PortBindings": map[string]any{
				"80/tcp": []any{map[string]string{"HostPort": "29395-39405"}},
			}}, nil),
			reason: "29300-29399",
		},
		{
			name: "create port unspecified", method: "POST", path: "/containers/create",
			body: mkCreate(t, "nginx", map[string]any{"PortBindings": map[string]any{
				"80/tcp": []any{map[string]any{}},
			}}, nil),
			reason: "29300-29399",
		},
		// POST /containers/{id}/update — "tương tự" row
		{
			name: "update devices", method: "POST", path: "/containers/web/update",
			body:   body(t, map[string]any{"Devices": []any{map[string]string{"PathOnHost": "/dev/kvm"}}}),
			reason: "device",
		},
		{
			name: "update cgroup parent", method: "POST", path: "/containers/web/update",
			body:   body(t, map[string]any{"CgroupParent": "elsewhere"}),
			reason: "cgroup-parent",
		},
		{
			name: "update privileged", method: "POST", path: "/containers/web/update",
			body:   body(t, map[string]any{"Privileged": true}),
			reason: "privileged",
		},
		// POST /containers/{id}/exec
		{
			name: "exec privileged", method: "POST", path: "/containers/web/exec",
			body:   body(t, map[string]any{"Privileged": true, "Cmd": []string{"sh"}}),
			reason: "privileged",
		},
		// POST /build
		{
			name: "build network host", method: "POST", path: "/build",
			query:  url.Values{"networkmode": {"host"}, "t": {"evil"}},
			reason: "network",
		},
		// POST /volumes/create — disguised binds
		{
			name: "volume create device opt", method: "POST", path: "/volumes/create",
			body:   body(t, map[string]any{"DriverOpts": map[string]string{"device": "/etc"}}),
			reason: "bind",
		},
		{
			name: "volume create o=bind", method: "POST", path: "/volumes/create",
			body:   body(t, map[string]any{"DriverOpts": map[string]string{"o": "bind"}}),
			reason: "bind",
		},
		// denied prefixes
		{
			name: "plugins", method: "GET", path: "/plugins", reason: "plugins",
		},
		{
			name: "swarm init", method: "POST", path: "/swarm/init", reason: "swarm",
		},
		{
			name: "nodes", method: "GET", path: "/nodes", reason: "nodes",
		},
		{
			name: "services", method: "GET", path: "/services", reason: "services",
		},
		{
			name: "secrets", method: "GET", path: "/secrets", reason: "secrets",
		},
		{
			name: "configs", method: "GET", path: "/configs", reason: "configs",
		},
		// POST /system/* outside df/info/events
		{
			name: "system prune", method: "POST", path: "/system/prune", reason: "prune",
		},
		{
			name: "system update", method: "POST", path: "/system/update", reason: "reconfigure",
		},
		// version-prefixed requests go through the same rules
		{
			name: "versioned create privileged", method: "POST", path: "/v1.47/containers/create",
			body:   mkCreate(t, "nginx", map[string]any{"Privileged": true}, nil),
			reason: "privileged",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := c.Check(tc.method, tc.path, tc.query, tc.body)
			if !d.Deny {
				t.Fatalf("expected deny, got allow (path %s)", tc.path)
			}
			if !strings.Contains(d.Reason, tc.reason) {
				t.Fatalf("reason %q does not mention %q", d.Reason, tc.reason)
			}
			if !strings.HasPrefix(d.Reason, "agent-sandbox: ") || !strings.Contains(d.Reason, " — ") {
				t.Fatalf("reason %q is not in \"agent-sandbox: <reason> — <fix>\" form", d.Reason)
			}
		})
	}
}

// TestCheckAllow runs one nearby-valid request per deny family above: the
// agent must keep a nearly complete Docker API.
func TestCheckAllow(t *testing.T) {
	c := DefaultConfig()

	cases := []struct {
		name   string
		method string
		path   string
		query  url.Values
		body   []byte
	}{
		{
			name: "create plain", method: "POST", path: "/containers/create",
			body: mkCreate(t, "nginx", map[string]any{
				"PortBindings": map[string]any{"80/tcp": []any{map[string]string{"HostPort": "29300"}}},
			}, nil),
		},
		{
			name: "create with sandbox bind", method: "POST", path: "/containers/create",
			body: mkCreate(t, "nginx", map[string]any{"Binds": []string{"/home/sandbox/app:/app"}}, nil),
		},
		{
			name: "create with caps dropped", method: "POST", path: "/containers/create",
			body: mkCreate(t, "nginx", map[string]any{"CapDrop": []string{"CHOWN"}}, nil),
		},
		{
			name: "create bridge network", method: "POST", path: "/containers/create",
			body: mkCreate(t, "nginx", map[string]any{"NetworkMode": "bridge"}, nil),
		},
		{
			name: "create port at range edges", method: "POST", path: "/containers/create",
			body: mkCreate(t, "nginx", map[string]any{"PortBindings": map[string]any{
				"80/tcp":  []any{map[string]string{"HostPort": "29300"}},
				"443/tcp": []any{map[string]string{"HostPort": "29399"}},
			}}, nil),
		},
		{
			name: "update restart policy", method: "POST", path: "/containers/web/update",
			body: body(t, map[string]any{"RestartPolicy": map[string]string{"Name": "on-failure"}}),
		},
		{
			name: "exec plain", method: "POST", path: "/containers/web/exec",
			body: body(t, map[string]any{"Cmd": []string{"sh"}}),
		},
		{
			name: "build default network", method: "POST", path: "/build",
			query: url.Values{"t": {"demo"}},
		},
		{
			name: "volume plain", method: "POST", path: "/volumes/create",
			body: body(t, map[string]any{"Name": "data"}),
		},
		{
			name: "system df", method: "POST", path: "/system/df",
		},
		{
			name: "system info", method: "POST", path: "/system/info",
		},
		{
			name: "system events", method: "POST", path: "/system/events",
		},
		{
			name: "ps", method: "GET", path: "/containers/json",
		},
		{
			name: "start", method: "POST", path: "/containers/web/start",
		},
		{
			name: "logs follow", method: "GET", path: "/containers/web/logs",
			query: url.Values{"follow": {"true"}},
		},
		{
			name: "container prune", method: "POST", path: "/containers/prune",
		},
		{
			name: "versioned plain create", method: "POST", path: "/v1.47/containers/create",
			body: mkCreate(t, "nginx", map[string]any{
				"PortBindings": map[string]any{"80/tcp": []any{map[string]string{"HostPort": "29301"}}},
			}, nil),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if d := c.Check(tc.method, tc.path, tc.query, tc.body); d.Deny {
				t.Fatalf("unexpected deny: %s", d.Reason)
			}
		})
	}
}

func TestNormalizePath(t *testing.T) {
	cases := []struct{ in, want string }{
		{"/containers/json", "/containers/json"},
		{"/v1.47/containers/json", "/containers/json"},
		{"/v1.44/build", "/build"},
		{"/version", "/version"},
		{"/vX1/json", "/vX1/json"}, // not a version segment
	}
	for _, tc := range cases {
		if got := NormalizePath(tc.in); got != tc.want {
			t.Errorf("NormalizePath(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// Regression from dogfood wave 2: a bind of / carries the sandbox's whole
// filesystem, including /var/lib/agent-sandbox with the CA private key — the
// single-entry version slipped past every per-path rule.
func TestRootBindRefused(t *testing.T) {
	cfg := DefaultConfig()
	// Every spelling of the sandbox root carries /var/lib/agent-sandbox with
	// the CA private key — the per-path rules alone missed the plain "/".
	for _, tc := range []struct {
		name, source string
	}{
		{"root bind", "/"},
		{"root dot", "/."},
		{"bind of /run still refused", "/run"},
		{"bind of agent-sandbox state still refused", "/var/lib/agent-sandbox"},
	} {
		body := []byte(`{"Image":"alpine:3","HostConfig":{"Binds":["` + tc.source + `:/host"]}}`)
		if d := cfg.Check("POST", "/containers/create", nil, body); !d.Deny {
			t.Errorf("%s: bind of %q was allowed", tc.name, tc.source)
		}
		body = []byte(`{"Image":"alpine:3","HostConfig":{"Mounts":[{"Type":"bind","Source":"` + tc.source + `","Target":"/host"}]}}`)
		if d := cfg.Check("POST", "/containers/create", nil, body); !d.Deny {
			t.Errorf("%s: mount of %q was allowed", tc.name, tc.source)
		}
	}
	// A genuine project path stays allowed.
	body := []byte(`{"Image":"alpine:3","HostConfig":{"Binds":["/home/proj:/work"]}}`)
	if d := cfg.Check("POST", "/containers/create", nil, body); d.Deny {
		t.Errorf("ordinary bind refused: %s", d.Reason)
	}
}

func TestSecurityOptNoNewPrivilegesAllowed(t *testing.T) {
	for _, opt := range []string{"no-new-privileges", "no-new-privileges:true", "no-new-privileges=true"} {
		if !safeSecurityOpt(opt) {
			t.Errorf("%q tightens isolation and must stay allowed", opt)
		}
	}
	for _, opt := range []string{"seccomp=unconfined", "apparmor=unconfined", "label=disable", "seccomp=/tmp/p.json", "no-new-privileges=false"} {
		if safeSecurityOpt(opt) {
			t.Errorf("%q must be refused", opt)
		}
	}
}

func TestKVMDevice(t *testing.T) {
	kvm := map[string]string{"PathOnHost": "/dev/kvm", "PathInContainer": "/dev/kvm", "CgroupPermissions": "rwm"}
	create := func(devs ...map[string]string) []byte {
		return mkCreate(t, "budtmo/docker-android", map[string]any{"Devices": devs}, nil)
	}

	off := DefaultConfig()
	if d := off.Check("POST", "/containers/create", nil, create(kvm)); !d.Deny || !strings.Contains(d.Reason, "--allow-kvm") {
		t.Errorf("kvm without --allow-kvm: want a deny naming the flag, got %+v", d)
	}

	on := DefaultConfig()
	on.AllowKVM = true
	allowed := []map[string]string{
		kvm,
		{"PathOnHost": "/dev/kvm"},
		{"PathOnHost": "/dev/../dev/kvm", "PathInContainer": "/dev/kvm", "CgroupPermissions": "rw"},
	}
	for _, dev := range allowed {
		if d := on.Check("POST", "/containers/create", nil, create(dev)); d.Deny {
			t.Errorf("kvm %v with --allow-kvm was denied: %s", dev, d.Reason)
		}
	}
	if d := on.Check("POST", "/containers/web/update", nil, body(t, map[string]any{"Devices": []any{kvm}})); d.Deny {
		t.Errorf("update with kvm was denied: %s", d.Reason)
	}

	denied := []map[string]string{
		{"PathOnHost": "/dev/sda"},
		{"PathOnHost": "/dev/kvm", "PathInContainer": "/dev/sda"},
		{"PathOnHost": "/dev/kvm", "CgroupPermissions": "rwmx"},
		{"PathOnHost": "/dev/mem", "PathInContainer": "/dev/kvm"},
	}
	for _, dev := range denied {
		if d := on.Check("POST", "/containers/create", nil, create(dev)); !d.Deny || !strings.Contains(d.Reason, "device") {
			t.Errorf("%v must stay denied even with --allow-kvm, got %+v", dev, d)
		}
	}
	if d := on.Check("POST", "/containers/create", nil, create(kvm, map[string]string{"PathOnHost": "/dev/sda"})); !d.Deny {
		t.Error("kvm must not smuggle a second device through")
	}
	if d := on.Check("POST", "/containers/create", nil, mkCreate(t, "x", map[string]any{"Privileged": true, "Devices": []any{kvm}}, nil)); !d.Deny {
		t.Error("--allow-kvm must not relax --privileged")
	}
}
