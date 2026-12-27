package netbound

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"syscall"
)

// Policy decides whether an address may be dialed. Enforcement happens in
// Dialer.ControlContext (sees the address about to be dialed), not in a
// pre-check (which is subject to DNS rebinding).
type Policy struct {
	allowedNets []netip.Prefix
}

func NewPolicy(cidrs []string) (*Policy, error) {
	p := &Policy{}
	for _, s := range cidrs {
		pref, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, fmt.Errorf("netbound: %q: %w", s, err)
		}
		p.allowedNets = append(p.allowedNets, pref)
	}
	return p, nil
}

// Allowed reports whether addr may be dialed. Reserved ranges require an
// explicit scope entry.
func (p *Policy) Allowed(addr netip.Addr) bool {
	addr = addr.Unmap()
	for _, pref := range p.allowedNets {
		if pref.Contains(addr) {
			return true
		}
	}
	return !isReserved(addr)
}

// ControlContext is installed on net.Dialer
func (p *Policy) ControlContext(_ context.Context, network, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("netbound: split %q: %w", address, err)
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("netbound: parse %q: %w", host, err)
	}
	if !p.Allowed(addr) {
		return fmt.Errorf("netbound: %s denied by scope", addr)
	}
	return nil
}

func (p *Policy) Dialer() *net.Dialer {
	return &net.Dialer{ControlContext: p.ControlContext}
}
