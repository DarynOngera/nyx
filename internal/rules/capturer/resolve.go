package capturer

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"sort"
	"strings"

	"nyx/internal/capture"
)

type Resolve struct{}

func (Resolve) Name() string                     { return "resolve" }
func (Resolve) Needs() []string                  { return nil }
func (Resolve) Determinism() capture.Determinism { return capture.Guaranteed }

func (Resolve) Capture(ctx context.Context, in capture.Input) (*capture.Record, error) {
	if in.Target.Origin == "" {
		return nil, fmt.Errorf("resolve: no origin")
	}
	u, err := url.Parse(in.Target.Origin)
	if err != nil {
		return nil, err
	}
	addrs, err := net.DefaultResolver.LookupHost(ctx, u.Hostname())
	if err != nil {
		return nil, fmt.Errorf("resolve: %w", err)
	}
	sort.Strings(addrs)

	// Pre-check for clearer errors. Enforcement stays in ControlContext.
	if in.Policy != nil {
		for _, a := range addrs {
			ip, perr := netip.ParseAddr(a)
			if perr != nil {
				continue
			}
			if !in.Policy.Allowed(ip) {
				return nil, fmt.Errorf("resolve: %s denied by scope", a)
			}
		}
	}

	sha, err := in.Store.Write([]byte(strings.Join(addrs, "\n") + "\n"))
	if err != nil {
		return nil, err
	}
	return &capture.Record{Stage: "resolve", Artifacts: []string{sha}}, nil
}
