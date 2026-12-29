package main

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"nyx/internal/digest"
	"nyx/internal/manifest"
	"nyx/internal/obs"
	"nyx/internal/toolrun"
	"nyx/internal/worker"
)

func TestMain(m *testing.M) {
	if handled, code := toolrun.MaybeHelper(os.Args[1:]); handled {
		os.Exit(code)
	}
	if len(os.Args) >= 2 && os.Args[1] == "__worker" {
		os.Exit(worker.Main(os.Args[2:]))
	}
	os.Exit(m.Run())
}

func TestHandoffHelper(t *testing.T) {
	idx := -1
	for i, a := range os.Args {
		if a == "--" {
			idx = i
			break
		}
	}
	if idx == -1 || idx+1 >= len(os.Args) {
		return
	}
	if err := os.WriteFile(os.Args[idx+1], []byte("ran"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func writeHandoffFixture(t *testing.T, policy string) (runDir, marker string) {
	t.Helper()
	dir := t.TempDir()
	runDir = filepath.Join(dir, "run")
	if err := os.MkdirAll(filepath.Join(runDir, "digest"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(runDir, "digest", "001.json"), []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	manifestJSON := fmt.Sprintf(`{
  "schema": "2.0",
  "nyx_version": "test",
  "target": {"kind":"web","name":"t","identity":"https://127.0.0.1"},
  "scope_hash": "x",
  "config_hash": "x",
  "data_policy": %q,
  "status": "complete",
  "stages": [],
  "created_at": "2026-01-01T00:00:00Z"
}`, policy)
	if err := os.WriteFile(filepath.Join(runDir, "manifest.json"), []byte(manifestJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	marker = filepath.Join(dir, "marker")
	cfg := fmt.Sprintf(`handoffs:
  cloudtest:
    dir: %s
    argv: [%q, "-test.run=^TestHandoffHelper$", "--", %q]
    models: cloud
`, dir, os.Args[0], marker)
	cfgPath := filepath.Join(dir, "handoffs.yaml")
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NYX_HANDOFFS", cfgPath)
	return runDir, marker
}

func TestHandoffUsesManifestPolicyNotEnvOverride(t *testing.T) {
	runDir, marker := writeHandoffFixture(t, "local-only")
	t.Setenv("NYX_ALLOW_CLOUD", "1")
	if code := cmdHandoff([]string{"cloudtest", runDir}); code == 0 {
		t.Fatal("cloud handoff was allowed by NYX_ALLOW_CLOUD under local-only")
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("handoff command ran: stat err = %v", err)
	}
}

func TestHandoffAllowsCloudWhenManifestAllows(t *testing.T) {
	runDir, marker := writeHandoffFixture(t, "cloud-allowed")
	t.Setenv("NYX_ALLOW_CLOUD", "0")
	if code := cmdHandoff([]string{"cloudtest", runDir}); code != 0 {
		t.Fatalf("cloud handoff refused under cloud-allowed: code %d", code)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("handoff command did not run: %v", err)
	}
}

func TestHandoffRefusesManifestWithoutPolicy(t *testing.T) {
	runDir, marker := writeHandoffFixture(t, "")
	t.Setenv("NYX_ALLOW_CLOUD", "1")
	if code := cmdHandoff([]string{"cloudtest", runDir}); code == 0 {
		t.Fatal("handoff was allowed for manifest without data_policy")
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("handoff command ran: stat err = %v", err)
	}
}

func writeDigestRun(t *testing.T, schema string, oo []obs.Observation) string {
	t.Helper()
	dir := t.TempDir()
	m := manifest.Manifest{
		Schema: schema,
		Target: manifest.TargetRef{Kind: "web", Name: "t"},
		Status: manifest.Complete,
		Stages: []manifest.StageResult{
			{Stage: "http", Kind: manifest.KindCapture, Status: manifest.Complete},
			{Stage: "headers", Kind: manifest.KindAnalyzer, Status: manifest.Complete},
		},
	}
	mb, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), mb, 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(filepath.Join(dir, "observations.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	enc := json.NewEncoder(f)
	for _, o := range oo {
		if err := enc.Encode(o); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "captures.jsonl"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestDigestAcceptsFlagsAfterRunAndClearsStaleParts(t *testing.T) {
	cookieID := obs.ComputeID("web.cookie.flags", "/", "anonymous", map[string]any{"cookie": "sid"})
	hstsID := obs.ComputeID("web.header.hsts", "/", "anonymous", nil)
	baseObs := []obs.Observation{
		{ID: cookieID, Rule: "web.cookie.flags", Subject: "/", Identity: "anonymous", Value: map[string]any{"secure": false}},
		{ID: hstsID, Rule: "web.header.hsts", Subject: "/", Identity: "anonymous", Value: map[string]any{"present": false}},
	}
	newObs := []obs.Observation{
		{ID: cookieID, Rule: "web.cookie.flags", Subject: "/", Identity: "anonymous", Value: map[string]any{"secure": false}},
		{ID: hstsID, Rule: "web.header.hsts", Subject: "/", Identity: "anonymous", Value: map[string]any{"present": true}},
	}
	baseDir := writeDigestRun(t, "2.0", baseObs)
	runDir := writeDigestRun(t, "2.0", newObs)
	digestDir := filepath.Join(runDir, "digest")
	if err := os.MkdirAll(digestDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"001.json", "002.json"} {
		if err := os.WriteFile(filepath.Join(digestDir, name), []byte(`{"stale":true}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	code := cmdDigest([]string{runDir, "--baseline", baseDir, "--max-bytes", "4000", "--max-parts", "1"})
	if code != 0 {
		t.Fatalf("cmdDigest returned %d", code)
	}
	b, err := os.ReadFile(filepath.Join(digestDir, "001.json"))
	if err != nil {
		t.Fatal(err)
	}
	var d digest.Digest
	if err := json.Unmarshal(b, &d); err != nil {
		t.Fatal(err)
	}
	if len(d.Items) < 2 || d.Items[0].Rule != "web.header.hsts" {
		t.Fatalf("baseline flag after RUN was not applied; items = %+v", d.Items)
	}
	if _, err := os.Stat(filepath.Join(digestDir, "002.json")); !os.IsNotExist(err) {
		t.Fatalf("stale digest part 002.json remains: %v", err)
	}
}

func TestDigestRejectsBaselineSchemaMajorMismatch(t *testing.T) {
	id := obs.ComputeID("web.header.hsts", "/", "anonymous", nil)
	baseDir := writeDigestRun(t, "1.0", []obs.Observation{{
		ID: id, Rule: "web.header.hsts", Subject: "/", Identity: "anonymous", Value: map[string]any{"present": false},
	}})
	runDir := writeDigestRun(t, "2.0", []obs.Observation{{
		ID: id, Rule: "web.header.hsts", Subject: "/", Identity: "anonymous", Value: map[string]any{"present": true},
	}})
	if code := cmdDigest([]string{"--baseline", baseDir, runDir}); code == 0 {
		t.Fatal("digest accepted a baseline with a different schema major")
	}
}

func TestHandoffReadsDigestHelper(t *testing.T) {
	idx := -1
	for i, a := range os.Args {
		if a == "--" {
			idx = i
			break
		}
	}
	if idx == -1 || idx+2 >= len(os.Args) {
		return
	}
	marker, digestPath := os.Args[idx+1], os.Args[idx+2]
	b, err := os.ReadFile(digestPath)
	if err != nil {
		b = []byte("ERROR: " + err.Error())
	}
	if err := os.WriteFile(marker, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestRunRelativeOutWithAbsoluteHandoffDir(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=60")
		w.WriteHeader(http.StatusOK)
	}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	defer srv.Close()

	parent := t.TempDir()
	handoffDir := filepath.Join(parent, "handoff-work")
	if err := os.MkdirAll(handoffDir, 0o700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(parent, "marker")
	cfgPath := filepath.Join(parent, "handoffs.yaml")
	cfg := fmt.Sprintf(`handoffs:
  localtest:
    dir: %s
    argv: [%q, "-test.run=^TestHandoffReadsDigestHelper$", "--", %q, "{digest}"]
    models: local
`, handoffDir, os.Args[0], marker)
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NYX_HANDOFFS", cfgPath)

	scopePath := filepath.Join(parent, "scope.yaml")
	scopeYAML := fmt.Sprintf(`assessment_id: t
authorization_reference: t
allowed_hosts: [127.0.0.1]
allowed_networks: [127.0.0.0/8]
data_policy: local-only
`)
	if err := os.WriteFile(scopePath, []byte(scopeYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	profilePath := filepath.Join(parent, "profile.yaml")
	profileYAML := `target: web
analyze: [headers]
limits:
  rate_per_minute: 6000
  concurrency: 1
  timeout: 2s
`
	if err := os.WriteFile(profilePath, []byte(profileYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	oldwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(parent); err != nil {
		t.Fatal(err)
	}
	defer os.Chdir(oldwd)

	code := cmdRun([]string{
		"--profile", profilePath,
		"--scope", scopePath,
		"--target", srv.URL,
		"--out", "relative-run",
		"--handoff", "localtest",
	})
	if code != 0 {
		t.Fatalf("cmdRun returned %d", code)
	}
	b, err := os.ReadFile(marker)
	if err != nil {
		t.Fatalf("handoff did not run: %v", err)
	}
	if strings.HasPrefix(string(b), "ERROR:") {
		t.Fatalf("handoff could not read digest: %s", b)
	}
	var d digest.Digest
	if err := json.Unmarshal(b, &d); err != nil {
		t.Fatalf("handoff received invalid digest %q: %v", b, err)
	}
	if _, err := os.Stat(filepath.Join(parent, "relative-run", "digest", "001.json")); err != nil {
		t.Fatalf("relative run digest missing: %v", err)
	}
}

func TestEscapeControlForTerminalOutput(t *testing.T) {
	in := "/a\x1b[31m\nb\x7fc"
	got := escapeControl(in)
	if strings.ContainsAny(got, "\x1b\n\x7f") {
		t.Fatalf("escapeControl left a control character: %q", got)
	}
	if !strings.Contains(got, `\x1b`) || !strings.Contains(got, `\x0a`) || !strings.Contains(got, `\x7f`) {
		t.Fatalf("escapeControl output not descriptive: %q", got)
	}
}
