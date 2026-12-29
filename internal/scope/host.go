package scope

import (
	"fmt"
	"net/netip"
	"strings"
)

// NormalizeHost returns a canonical bare host for scope comparisons.
// Ports, schemes, paths and wildcards are not accepted.
func NormalizeHost(host string) (string, error) {
	h := strings.TrimSpace(host)
	h = strings.TrimSuffix(h, ".")
	if h == "" {
		return "", fmt.Errorf("scope: empty host")
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		return addr.Unmap().String(), nil
	}
	if strings.ContainsAny(h, ":/?#@[]*") {
		return "", fmt.Errorf("scope: host %q must be a bare hostname or IP address", host)
	}
	for _, r := range h {
		if r <= ' ' || r == 0x7f {
			return "", fmt.Errorf("scope: host %q contains control or whitespace", host)
		}
	}
	return strings.ToLower(h), nil
}

// TargetHostAllowed enforces the web host ceiling: the host must be listed in
// allowed_hosts and must not be listed in excluded_hosts.
func (s *Scope) TargetHostAllowed(host string) error {
	h, err := NormalizeHost(host)
	if err != nil {
		return err
	}
	for _, raw := range s.ExcludedHosts {
		ex, err := NormalizeHost(raw)
		if err != nil {
			return err
		}
		if h == ex {
			return fmt.Errorf("scope: target host %q is excluded", host)
		}
	}
	for _, raw := range s.AllowedHosts {
		al, err := NormalizeHost(raw)
		if err != nil {
			return err
		}
		if h == al {
			return nil
		}
	}
	return fmt.Errorf("scope: target host %q is not in allowed_hosts", host)
}
