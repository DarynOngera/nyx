package runner

import (
	"context"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"nyx/internal/manifest"
	"nyx/internal/profile"
	"nyx/internal/scope"
	"nyx/internal/target"
)

func TestServerDownMakesRunIncomplete(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()

	sc := &scope.Scope{
		AssessmentID:  "t",
		AuthReference: "t",
		AllowedHosts:  []string{"127.0.0.1"},
		AllowedNets:   []string{"127.0.0.0/8"},
		DataPolicy:    scope.LocalOnly,
	}
	p := &profile.Profile{
		TargetKind: target.KindWeb,
		Analyze:    []string{"headers"},
		Limits:     profile.Limits{RatePerMinute: 60, Timeout: time.Second},
	}
	m, code, err := New(Config{
		Target:     target.Target{Kind: target.KindWeb, Name: "test", Origin: "https://" + addr},
		Scope:      sc,
		Profile:    p,
		RunDir:     filepath.Join(t.TempDir(), "run"),
		NyxVersion: "test",
	}).Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if code != 2 || m.Status != manifest.Partial {
		t.Fatalf("code = %d, status = %q; want 2 and partial", code, m.Status)
	}
	for _, st := range m.Stages {
		if st.Stage == "http" && st.Status != manifest.Failed {
			t.Errorf("http stage = %q, want failed", st.Status)
		}
		if st.Stage == "headers" && st.Status != manifest.Skipped {
			t.Errorf("headers stage = %q, want skipped", st.Status)
		}
	}
}

func TestSkippedSelectedStageMakesRunIncomplete(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	defer srv.Close()

	t.Setenv("NYX_TEST_TOKEN", "wrong-token-value")
	sc := &scope.Scope{
		AssessmentID:  "t",
		AuthReference: "t",
		AllowedHosts:  []string{"127.0.0.1"},
		AllowedNets:   []string{"127.0.0.0/8"},
		DataPolicy:    scope.LocalOnly,
		Identities: []scope.Identity{{
			Name:   "user",
			Header: map[string]string{"Authorization": "env:NYX_TEST_TOKEN"},
			Check:  scope.SessionCheck{URL: "/api/me", ExpectStatus: http.StatusOK},
		}},
	}
	p := &profile.Profile{
		TargetKind: target.KindWeb,
		Analyze:    []string{"headers"},
		Limits:     profile.Limits{RatePerMinute: 600, Timeout: time.Second},
	}
	m, code, err := New(Config{
		Target:     target.Target{Kind: target.KindWeb, Name: "test", Origin: srv.URL},
		Scope:      sc,
		Profile:    p,
		RunDir:     filepath.Join(t.TempDir(), "run"),
		NyxVersion: "test",
	}).Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if code != 2 || m.Status != manifest.Partial {
		t.Fatalf("code = %d, status = %q; want 2 and partial", code, m.Status)
	}
	foundSkipped := false
	for _, st := range m.Stages {
		if st.Stage == "http" && st.Status == manifest.Skipped {
			foundSkipped = true
		}
	}
	if !foundSkipped {
		t.Fatalf("http stage not skipped: %+v", m.Stages)
	}
}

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
