package runner

import (
	"context"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"nyx/internal/profile"
	"nyx/internal/scope"
	"nyx/internal/target"
)

func TestRunDirectoryPermissionsArePrivate(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=60")
		w.Header().Set("Set-Cookie", "sid=1; Secure; HttpOnly")
		w.WriteHeader(http.StatusOK)
	}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	defer srv.Close()

	runDir := filepath.Join(t.TempDir(), "run")
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(runDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"captures.jsonl", "observations.jsonl"} {
		if err := os.WriteFile(filepath.Join(runDir, name), []byte("old\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Join(runDir, name), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	sc := &scope.Scope{
		AssessmentID:  "t",
		AuthReference: "t",
		AllowedHosts:  []string{"127.0.0.1"},
		AllowedNets:   []string{"127.0.0.0/8"},
		DataPolicy:    scope.LocalOnly,
	}
	p := &profile.Profile{
		TargetKind: target.KindWeb,
		Analyze:    []string{"headers", "cookies"},
		Limits: profile.Limits{
			RatePerMinute: 6000, Concurrency: 1, Timeout: time.Second,
			DigestMaxBytes: 4000, DigestMaxParts: 2,
		},
	}
	_, code, err := New(Config{
		Target:     target.Target{Kind: target.KindWeb, Name: "test", Origin: srv.URL},
		Scope:      sc,
		Profile:    p,
		RunDir:     runDir,
		NyxVersion: "test",
	}).Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if code != 0 {
		t.Fatalf("code = %d, want 0", code)
	}
	info, err := os.Stat(runDir)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o700 {
		t.Errorf("run dir mode = %04o, want 0700", perm)
	}
	err = filepath.Walk(runDir, func(path string, fi os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if fi.IsDir() {
			if path != runDir {
				if perm := fi.Mode().Perm(); perm != 0o700 {
					t.Errorf("dir %s mode = %04o, want 0700", path, perm)
				}
			}
			return nil
		}
		if perm := fi.Mode().Perm(); perm != 0o600 {
			t.Errorf("file %s mode = %04o, want 0600", path, perm)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
