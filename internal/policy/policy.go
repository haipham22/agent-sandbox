// Package policy decides which Docker API calls an agent may make against the
// sandbox's inner dockerd. It is a pure function on purpose: no I/O, no clock,
// no randomness — so the table test can cover every rule deterministically.
//
// Posture: deny the dangerous subset, allow the rest. The agent gets a nearly
// complete Docker API; what it must never obtain is a privilege escalation
// inside the sandbox or a mount of the sandbox's own guts.
package policy

import (
	"strings"
)

// Config carries the runtime knobs Check() needs.
type Config struct {
	PortMin int
	PortMax int
	MaxBody int
	// AllowKVM lets inner containers map exactly /dev/kvm (hardware
	// virtualization, e.g. Android emulators). Every other device stays denied.
	AllowKVM bool
}

// DefaultConfig matches deployment/.env.example defaults.
func DefaultConfig() Config {
	return Config{PortMin: 29300, PortMax: 29399, MaxBody: 1 << 20}
}

// Decision is the outcome of one Check call.
type Decision struct {
	Deny   bool
	Reason string
}

func allow() Decision { return Decision{} }

func deny(reason, fix string) Decision {
	return Decision{Deny: true,
		Reason: "agent-sandbox: " + reason + " — " + fix}
}

// NormalizePath strips an API version prefix (/v1.47/...) so Check can be
// called with the raw request path.
func NormalizePath(p string) string {
	if !strings.HasPrefix(p, "/v") {
		return p
	}
	rest := p[2:]
	i := strings.IndexByte(rest, '/')
	if i < 0 {
		return p
	}
	ver := rest[:i]
	for _, c := range ver {
		if (c < '0' || c > '9') && c != '.' {
			return p
		}
	}
	return rest[i:]
}
