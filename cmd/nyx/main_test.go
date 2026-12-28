package main

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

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
