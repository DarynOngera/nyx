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
	"testing"
	"time"

	"nyx/internal/profile"
	"nyx/internal/scope"
	"nyx/internal/target"
)

// D-05 retained by decision: credentials are masked in observations and
// derived text, while raw artifacts keep the exact response bytes.
func TestRawArtifactsRetainSecretsUnderD05(t *testing.T) {
	const secret = "super-secret-token-12345"
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", r.Header.Get("Authorization"))
		w.WriteHeader(http.StatusOK)
	}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	defer srv.Close()

	t.Setenv("NYX_TEST_TOKEN", "Bearer "+secret)
	runDir := filepath.Join(t.TempDir(), "run")
	sc := &scope.Scope{
		AssessmentID:  "t",
		AuthReference: "t",
		AllowedHosts:  []string{"127.0.0.1"},
		AllowedNets:   []string{"127.0.0.0/8"},
		DataPolicy:    scope.LocalOnly,
		Identities: []scope.Identity{{
			Name:   "user",
			Header: map[string]string{"Authorization": "env:NYX_TEST_TOKEN"},
			Check:  scope.SessionCheck{URL: "/", ExpectStatus: http.StatusOK},
		}},
	}
	p := &profile.Profile{
		TargetKind: target.KindWeb,
		Analyze:    []string{"headers"},
		Limits:     profile.Limits{RatePerMinute: 60000, Timeout: 2 * time.Second},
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
	if code != 0 || m.Status != "complete" {
		t.Fatalf("code = %d, status = %q; want complete", code, m.Status)
	}

	observations, err := os.ReadFile(filepath.Join(runDir, "observations.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(observations), secret) {
		t.Fatalf("secret leaked into observations: %s", observations)
	}
	if !strings.Contains(string(observations), "<redacted>") {
		t.Fatalf("echoed secret was not masked in observations: %s", observations)
	}
	for _, name := range []string{"captures.jsonl", "manifest.json", "digest/001.json"} {
		b, err := os.ReadFile(filepath.Join(runDir, name))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), secret) {
			t.Errorf("secret leaked into %s", name)
		}
	}
	entries, err := os.ReadDir(filepath.Join(runDir, "artifacts"))
	if err != nil {
		t.Fatal(err)
	}
	foundRaw := false
	for _, e := range entries {
		b, err := os.ReadFile(filepath.Join(runDir, "artifacts", e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), secret) {
			foundRaw = true
		}
	}
	if !foundRaw {
		t.Error("raw artifact does not retain the exact wire bytes")
	}
}
