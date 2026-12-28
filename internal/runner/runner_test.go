package runner

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"nyx/internal/profile"
	"nyx/internal/scope"
	"nyx/internal/target"
)

func TestExcludedHostRefusedBeforeTraffic(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	accepted := make(chan struct{}, 1)
	go func() {
		conn, err := ln.Accept()
		if err == nil {
			accepted <- struct{}{}
			conn.Close()
		}
	}()

	dir := filepath.Join(t.TempDir(), "run")
	sc := &scope.Scope{
		AssessmentID:  "t",
		AuthReference: "t",
		ExcludedHosts: []string{"127.0.0.1"},
		DataPolicy:    scope.LocalOnly,
	}
	p := &profile.Profile{
		TargetKind: target.KindWeb,
		Analyze:    []string{"headers"},
		Limits:     profile.Limits{RatePerMinute: 60, Timeout: time.Second},
	}
	_, code, err := New(Config{
		Target: target.Target{
			Kind:   target.KindWeb,
			Name:   "test",
			Origin: "https://" + ln.Addr().String(),
		},
		Scope:      sc,
		Profile:    p,
		RunDir:     dir,
		NyxVersion: "test",
	}).Run(context.Background())
	if err == nil || code != 3 {
		t.Fatalf("Run() = code %d, err %v; want code 3 and error", code, err)
	}
	select {
	case <-accepted:
		t.Fatal("target received a connection")
	case <-time.After(100 * time.Millisecond):
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("run directory was created: stat err = %v", err)
	}
}
