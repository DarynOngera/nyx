package runner

import (
	"context"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"nyx/internal/profile"
	"nyx/internal/scope"
	"nyx/internal/target"
)

func TestCancelledRunWritesNoManifest(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cancel()
		<-r.Context().Done()
	}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	defer srv.Close()

	runDir := filepath.Join(t.TempDir(), "run")
	sc := &scope.Scope{
		AssessmentID: "t", AuthReference: "t", AllowedHosts: []string{"127.0.0.1"},
		AllowedNets: []string{"127.0.0.0/8"}, DataPolicy: scope.LocalOnly,
	}
	p := &profile.Profile{
		TargetKind: target.KindWeb,
		Analyze:    []string{"headers"},
		Limits:     profile.Limits{RatePerMinute: 6000, Concurrency: 1, Timeout: 2 * time.Second},
	}
	m, code, err := New(Config{
		Target:     target.Target{Kind: target.KindWeb, Name: "test", Origin: srv.URL},
		Scope:      sc,
		Profile:    p,
		RunDir:     runDir,
		NyxVersion: "test",
	}).Run(ctx)
	if code != 1 {
		t.Fatalf("code = %d, want 1 (err=%v, manifest=%+v)", code, err, m)
	}
	if err == nil {
		t.Fatal("cancelled run returned nil error")
	}
	if _, statErr := os.Stat(filepath.Join(runDir, "manifest.json")); !os.IsNotExist(statErr) {
		t.Fatalf("cancelled run wrote manifest: %v", statErr)
	}
}

func TestPreCancelledRunWritesNoManifest(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var hits int
	var mu sync.Mutex
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits++
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	defer srv.Close()

	runDir := filepath.Join(t.TempDir(), "run")
	sc := &scope.Scope{
		AssessmentID: "t", AuthReference: "t", AllowedHosts: []string{"127.0.0.1"},
		AllowedNets: []string{"127.0.0.0/8"}, DataPolicy: scope.LocalOnly,
	}
	p := &profile.Profile{
		TargetKind: target.KindWeb,
		Analyze:    []string{"headers"},
		Limits:     profile.Limits{RatePerMinute: 6000, Concurrency: 1, Timeout: 2 * time.Second},
	}
	_, code, err := New(Config{
		Target:     target.Target{Kind: target.KindWeb, Name: "test", Origin: srv.URL},
		Scope:      sc,
		Profile:    p,
		RunDir:     runDir,
		NyxVersion: "test",
	}).Run(ctx)
	if code != 1 || err == nil {
		t.Fatalf("code = %d, err = %v; want 1 and error", code, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if hits != 0 {
		t.Fatalf("pre-cancelled run made %d request(s)", hits)
	}
	if _, statErr := os.Stat(filepath.Join(runDir, "manifest.json")); !os.IsNotExist(statErr) {
		t.Fatalf("pre-cancelled run wrote manifest: %v", statErr)
	}
}
