package runner

import (
	"context"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"nyx/internal/manifest"
	"nyx/internal/profile"
	"nyx/internal/scope"
	"nyx/internal/target"
)

func TestAnalyzerFailsOnSameIDDifferingValues(t *testing.T) {
	var mu sync.Mutex
	loopHits := 0
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/loop" {
			mu.Lock()
			loopHits++
			n := loopHits
			mu.Unlock()
			if n == 1 {
				// Redirect back to the same path: the next response has the same
				// subject/identity/key but a different HSTS value.
				w.Header().Set("Location", "/loop")
				w.WriteHeader(http.StatusFound)
				return
			}
			w.Header().Set("Strict-Transport-Security", "max-age=60")
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	defer srv.Close()

	runDir := filepath.Join(t.TempDir(), "run")
	sc := &scope.Scope{
		AssessmentID: "t", AuthReference: "t",
		AllowedHosts: []string{"127.0.0.1"},
		AllowedNets:  []string{"127.0.0.0/8"},
		DataPolicy:   scope.LocalOnly,
		Paths:        []string{"/loop"},
	}
	p := &profile.Profile{
		TargetKind: target.KindWeb,
		Analyze:    []string{"headers"},
		Limits: profile.Limits{
			RatePerMinute: 6000, Concurrency: 1, Timeout: 2 * time.Second,
			DigestMaxBytes: 4000, DigestMaxParts: 1,
		},
	}
	m, code, err := New(Config{
		Target:     target.Target{Kind: target.KindWeb, Name: "test", Origin: srv.URL},
		Scope:      sc,
		Profile:    p,
		RunDir:     runDir,
		NyxVersion: "test",
	}).Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if code != 2 || m.Status != manifest.Partial {
		t.Fatalf("code = %d, status = %q; want 2 and partial", code, m.Status)
	}
	var headers *manifest.StageResult
	for i := range m.Stages {
		if m.Stages[i].Stage == "headers" {
			headers = &m.Stages[i]
		}
	}
	if headers == nil || headers.Status != manifest.Failed {
		t.Fatalf("headers stage = %+v, want failed", headers)
	}
	if !strings.Contains(headers.Reason, "conflicting observations") {
		t.Fatalf("headers failure reason = %q, want conflict explanation", headers.Reason)
	}
	obsPath := filepath.Join(runDir, "observations.jsonl")
	b, err := os.ReadFile(obsPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(strings.TrimSpace(string(b))) != 0 {
		t.Fatalf("failed analyzer output was not discarded: %s", b)
	}
}
