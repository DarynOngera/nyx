package netbound

import (
	"context"
	"strings"
	"testing"
)

func TestControlContextRejectsReserved(t *testing.T) {
	p, err := NewPolicy(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, addr := range []string{
		"127.0.0.1:443", "10.0.0.5:443", "169.254.1.1:80",
		"[::1]:443", "[fc00::1]:443",
	} {
		err := p.ControlContext(context.Background(), "tcp", addr, nil)
		if err == nil {
			t.Errorf("%s: expected denial", addr)
		} else if !strings.Contains(err.Error(), "denied") {
			t.Errorf("%s: unexpected error %v", addr, err)
		}
	}
}

func TestControlContextAllowsPublic(t *testing.T) {
	p, err := NewPolicy(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.ControlContext(context.Background(), "tcp", "93.184.216.34:443", nil); err != nil {
		t.Fatalf("public IP refused: %v", err)
	}
}

func TestControlContextScopeCanAllowReserved(t *testing.T) {
	p, err := NewPolicy([]string{"127.0.0.0/8"})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.ControlContext(context.Background(), "tcp", "127.0.0.1:443", nil); err != nil {
		t.Fatalf("scope-allowed loopback refused: %v", err)
	}
	// 10.0.0.0/8 is still denied.
	if err := p.ControlContext(context.Background(), "tcp", "10.0.0.5:443", nil); err == nil {
		t.Fatal("10.0.0.5 should still be denied")
	}
}
