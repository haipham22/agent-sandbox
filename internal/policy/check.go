package policy

import (
	"encoding/json"
	"fmt"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
)

// deniedPrefixes are API areas an agent must never touch at all.
var deniedPrefixes = []string{
	"/plugins", "/swarm", "/nodes", "/services", "/secrets", "/configs",
}

// systemAllowed are the only POST endpoints under /system an agent may call.
var systemAllowed = map[string]bool{
	"/system/df":     true,
	"/system/info":   true,
	"/system/events": true,
}

// forbiddenSources are host paths an inner container must never bind-mount.
// /run and /var/run are blocked whole: inside the sandbox /var/run is a
// symlink to /run, and /run/inner holds the inner dockerd socket — mounting
// either parent would expose the socket and bypass the policy proxy entirely.
// The root itself is blocked too: a bind of / carries the sandbox's whole
// filesystem, including the certificate store with the CA private key.
var forbiddenSources = []string{
	"/",
	"/run",
	"/var/run",
	"/var/lib/docker",
	"/var/lib/agent-sandbox",
	"/proc",
	"/sys",
	"/dev",
}

// Check inspects one Docker API request. body may be nil for endpoints whose
// decision does not depend on it; the proxy only buffers JSON bodies
// (create/update/exec/volumes), never streamed payloads like build contexts.
func (c Config) Check(method, path string, query url.Values, body []byte) Decision {
	p := NormalizePath(path)
	p = strings.TrimSuffix(p, "/")
	if p == "" {
		p = "/"
	}

	for _, pre := range deniedPrefixes {
		if p == pre || strings.HasPrefix(p, pre+"/") {
			return deny("the "+strings.TrimPrefix(pre, "/")+" API manages the Docker daemon itself",
				"use plain images, containers and volumes instead")
		}
	}

	if method == "POST" && strings.HasPrefix(p, "/system/") {
		if systemAllowed[p] {
			return allow()
		}
		return deny("POST "+p+" can prune, reboot or reconfigure the daemon",
			"the agent may only GET system info, df and events; ask the sandbox owner for cleanup")
	}

	switch {
	case method == "POST" && p == "/containers/create":
		return c.checkContainerBody(body)
	case method == "POST" && isSubresource(p, "update"):
		return c.checkUpdateBody(body)
	case method == "POST" && isSubresource(p, "exec"):
		return c.checkExecBody(body)
	case method == "POST" && p == "/build":
		return c.checkBuild(query)
	case method == "POST" && p == "/volumes/create":
		return c.checkVolumeBody(body)
	}
	return allow()
}

// isSubresource reports whether p is POST /containers/{id}/<name>.
func isSubresource(p, name string) bool {
	if !strings.HasPrefix(p, "/containers/") {
		return false
	}
	rest := p[len("/containers/"):]
	i := strings.Index(rest, "/")
	return i >= 0 && rest[i+1:] == name
}

type createBody struct {
	Image      string      `json:"Image"`
	HostConfig *hostConfig `json:"HostConfig"`
}

type hostConfig struct {
	Privileged        bool                     `json:"Privileged"`
	CapAdd            []string                 `json:"CapAdd"`
	Devices           []deviceMapping          `json:"Devices"`
	DeviceRequests    []json.RawMessage        `json:"DeviceRequests"`
	DeviceCgroupRules []string                 `json:"DeviceCgroupRules"`
	PidMode           string                   `json:"PidMode"`
	IpcMode           string                   `json:"IpcMode"`
	UTSMode           string                   `json:"UTSMode"`
	UsernsMode        string                   `json:"UsernsMode"`
	CgroupnsMode      string                   `json:"CgroupnsMode"`
	NetworkMode       string                   `json:"NetworkMode"`
	SecurityOpt       []string                 `json:"SecurityOpt"`
	Sysctls           map[string]string        `json:"Sysctls"`
	CgroupParent      string                   `json:"CgroupParent"`
	Runtime           string                   `json:"Runtime"`
	Binds             []string                 `json:"Binds"`
	Mounts            []mount                  `json:"Mounts"`
	PortBindings      map[string][]portBinding `json:"PortBindings"`
}

// deviceMapping is one --device entry of a create/update request.
type deviceMapping struct {
	PathOnHost        string `json:"PathOnHost"`
	PathInContainer   string `json:"PathInContainer"`
	CgroupPermissions string `json:"CgroupPermissions"`
}

// kvmDevice is the only device an owner can opt into (--allow-kvm).
const kvmDevice = "/dev/kvm"

// isKVM reports whether d maps /dev/kvm to the same path, with at most rwm.
func (d deviceMapping) isKVM() bool {
	inside := d.PathInContainer
	if inside == "" {
		inside = d.PathOnHost
	}
	return filepath.Clean(d.PathOnHost) == kvmDevice && filepath.Clean(inside) == kvmDevice &&
		strings.Trim(d.CgroupPermissions, "rwm") == ""
}

type mount struct {
	Type   string `json:"Type"`
	Source string `json:"Source"`
}

type portBinding struct {
	HostIP   string `json:"HostIp"`
	HostPort string `json:"HostPort"`
}

func (c Config) checkContainerBody(body []byte) Decision {
	if len(body) > c.MaxBody {
		return deny("the create payload is larger than the inspected limit",
			fmt.Sprintf("keep the request body under %d bytes", c.MaxBody))
	}
	var b createBody
	if err := json.Unmarshal(body, &b); err != nil {
		return deny("the create payload is not valid JSON",
			"send a standard Docker Engine create-container request")
	}
	if b.HostConfig == nil {
		return allow()
	}
	return c.validateHostConfig(b.HostConfig)
}

// checkUpdateBody validates POST /containers/{id}/update, whose body carries
// the same fields flat (no HostConfig wrapper).
func (c Config) checkUpdateBody(body []byte) Decision {
	if len(body) > c.MaxBody {
		return deny("the update payload is larger than the inspected limit",
			fmt.Sprintf("keep the request body under %d bytes", c.MaxBody))
	}
	var h hostConfig
	if err := json.Unmarshal(body, &h); err != nil {
		return deny("the update payload is not valid JSON",
			"send a standard Docker Engine update-container request")
	}
	return c.validateHostConfig(&h)
}

func (c Config) validateHostConfig(h *hostConfig) Decision {
	if h.Privileged {
		return deny("--privileged gives the container full root over the sandbox kernel",
			"run without --privileged; ask for specific capabilities in your own container instead")
	}
	if len(h.CapAdd) > 0 {
		return deny("adding kernel capabilities (--cap-add) is not allowed",
			"run without --cap-add; the default capability set already covers most apps")
	}
	for _, d := range h.Devices {
		if d.isKVM() {
			if c.AllowKVM {
				continue
			}
			return deny("the KVM device (/dev/kvm) is off for this sandbox",
				"ask the sandbox owner to start it with --allow-kvm")
		}
		return deny("exposing host devices (--device) inside the sandbox is not allowed",
			"do not pass --device; use a regular file or a network service instead (only /dev/kvm can be enabled, by the owner)")
	}
	if len(h.DeviceRequests) > 0 {
		return deny("requesting host hardware (--gpus) inside the sandbox is not allowed",
			"do not pass --gpus; the sandbox has no GPU access")
	}
	if len(h.DeviceCgroupRules) > 0 {
		return deny("device cgroup rules (--device-cgroup-rule) allow creating device nodes",
			"do not pass --device-cgroup-rule")
	}
	for _, ns := range []struct{ label, val string }{
		{"--pid", h.PidMode},
		{"--ipc", h.IpcMode},
		{"--uts", h.UTSMode},
		{"--userns", h.UsernsMode},
		{"--cgroupns", h.CgroupnsMode},
	} {
		if ns.val == "host" {
			return deny(ns.label+"=host shares a host namespace with the sandbox daemon",
				"use the default namespace for "+ns.label)
		}
	}
	if h.NetworkMode == "host" {
		return deny("--network host connects the container to the sandbox's own network stack",
			"use a bridge network or publish a port inside the allowed range instead")
	}
	// Allowlist, not denylist: seccomp=, apparmor=, label= and systempaths=
	// all accept values that loosen isolation ("seccomp=unconfined", or a
	// custom permissive seccomp profile passed inline as JSON). Only
	// no-new-privileges is safe — it can tighten the container, never loosen it.
	for _, opt := range h.SecurityOpt {
		if !safeSecurityOpt(opt) {
			return deny("security-opt "+opt+" can weaken container isolation",
				"remove --security-opt "+opt+" (only no-new-privileges is allowed)")
		}
	}
	if len(h.Sysctls) > 0 {
		return deny("kernel sysctls (--sysctl) can weaken sandbox isolation",
			"run without --sysctl")
	}
	if h.CgroupParent != "" {
		return deny("cgroup-parent escapes the sandbox's cgroup confinement",
			"do not set --cgroup-parent")
	}
	if h.Runtime != "" && h.Runtime != "runc" {
		return deny("a custom runtime (--runtime "+h.Runtime+") bypasses the sandbox's runc confinement",
			"use the default runtime")
	}
	for _, src := range h.Binds {
		if d := checkSource(src); d.Deny {
			return d
		}
	}
	for _, m := range h.Mounts {
		if m.Type != "bind" && m.Type != "" {
			continue
		}
		if d := checkSource(m.Source); d.Deny {
			return d
		}
	}
	if d := c.checkPortBindings(h.PortBindings); d.Deny {
		return d
	}
	return allow()
}

// checkSource rejects a bind-mount source that reaches the sandbox's own guts.
func checkSource(spec string) Decision {
	src := spec
	if i := strings.IndexByte(src, ':'); i >= 0 {
		src = src[:i]
	}
	src = filepath.Clean(src)
	src = strings.TrimPrefix(src, "private=") // labelled volumes like "private=src:dst"
	for _, bad := range forbiddenSources {
		if src == bad || strings.HasPrefix(src, bad+"/") {
			return deny("bind-mounting "+src+" would expose the sandbox daemon itself",
				"mount only files that belong to the sandbox's own filesystem")
		}
	}
	if strings.HasSuffix(src, "docker.sock") {
		return deny("bind-mounting the Docker socket "+src+" gives full control of the daemon",
			"never mount a docker.sock inside the sandbox")
	}
	return Decision{}
}

func (c Config) checkPortBindings(pb map[string][]portBinding) Decision {
	rng := fmt.Sprintf("%d-%d", c.PortMin, c.PortMax)
	for container, bindings := range pb {
		for _, b := range bindings {
			if b.HostPort == "" {
				return deny("publishing "+container+" without a fixed host port lands outside the allowed range",
					"publish on a host port in the range "+rng)
			}
			lo, hi, err := parsePortSpec(b.HostPort)
			if err != nil {
				return deny("the host port "+b.HostPort+" is not a valid port or port range",
					"publish on a host port in the range "+rng)
			}
			if lo < c.PortMin || hi > c.PortMax {
				return deny("the host port "+b.HostPort+" is outside the allowed range "+rng,
					"publish on a host port in the range "+rng+" (e.g. -p "+fmt.Sprintf("%d:80", c.PortMin)+")")
			}
		}
	}
	return Decision{}
}

// parsePortSpec parses "29300" or "29300-29399" into an inclusive range.
func parsePortSpec(s string) (int, int, error) {
	loStr, hiStr, hasHi := strings.Cut(s, "-")
	lo, err := strconv.Atoi(strings.TrimSpace(loStr))
	if err != nil {
		return 0, 0, err
	}
	hi := lo
	if hasHi {
		hi, err = strconv.Atoi(strings.TrimSpace(hiStr))
		if err != nil {
			return 0, 0, err
		}
	}
	if lo < 1 || hi > 65535 || lo > hi {
		return 0, 0, fmt.Errorf("invalid port range %q", s)
	}
	return lo, hi, nil
}

type execBody struct {
	Privileged bool `json:"Privileged"`
}

func (c Config) checkExecBody(body []byte) Decision {
	if len(body) > c.MaxBody {
		return deny("the exec payload is larger than the inspected limit",
			fmt.Sprintf("keep the request body under %d bytes", c.MaxBody))
	}
	var b execBody
	if err := json.Unmarshal(body, &b); err != nil {
		return allow() // exec create with an empty body is the common case
	}
	if b.Privileged {
		return deny("docker exec --privileged raises the exec process to full root in the sandbox",
			"run docker exec without --privileged")
	}
	return allow()
}

func (c Config) checkBuild(query url.Values) Decision {
	if query.Get("networkmode") == "host" {
		return deny("docker build --network host reaches the sandbox's own network stack",
			"build with the default network mode; BuildKit entitlements are disabled here anyway")
	}
	return allow()
}

type volumeBody struct {
	DriverOpts map[string]string `json:"DriverOpts"`
}

func (c Config) checkVolumeBody(body []byte) Decision {
	if len(body) > c.MaxBody {
		return deny("the volume payload is larger than the inspected limit",
			fmt.Sprintf("keep the request body under %d bytes", c.MaxBody))
	}
	var b volumeBody
	if err := json.Unmarshal(body, &b); err != nil {
		return deny("the volume-create payload is not valid JSON",
			"send a standard Docker Engine create-volume request")
	}
	if dev := b.DriverOpts["device"]; dev != "" {
		return deny("volume driver-opt device="+dev+" bind-mounts a host path behind the daemon's back",
			"use a plain named volume, or a bind mount of a sandbox file instead")
	}
	if strings.Contains(b.DriverOpts["o"], "bind") {
		return deny("volume driver-opt o=bind turns a local volume into a host bind mount",
			"use a plain named volume, or a bind mount of a sandbox file instead")
	}
	return allow()
}

// safeSecurityOpt reports whether a --security-opt value can only tighten a
// container: no-new-privileges in any of the spellings Docker accepts.
func safeSecurityOpt(opt string) bool {
	switch strings.ToLower(strings.TrimSpace(opt)) {
	case "no-new-privileges", "no-new-privileges:true", "no-new-privileges=true":
		return true
	}
	return false
}
