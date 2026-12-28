package diff

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"nyx/internal/manifest"
	"nyx/internal/obs"
)

func writeTestRun(t *testing.T, dir string, stages []manifest.StageResult, oo []obs.Observation, hops string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	m := manifest.Manifest{Schema: "2.0", Status: manifest.Complete, Stages: stages}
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
	captures := `{"stage":"http","meta":{"hops":` + hops + `}}` + "\n"
	if err := os.WriteFile(filepath.Join(dir, "captures.jsonl"), []byte(captures), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestRemovedRequiresNewerRequest(t *testing.T) {
	oldObs := obs.Observation{
		ID: "obs_x", Rule: "web.header.hsts", Subject: "/old", Identity: "anonymous", Value: true,
	}
	stages := []manifest.StageResult{
		{Stage: "http", Kind: manifest.KindCapture, Status: manifest.Complete},
		{Stage: "headers", Kind: manifest.KindAnalyzer, Status: manifest.Complete},
	}
	root := t.TempDir()
	oldDir, newDir := filepath.Join(root, "old"), filepath.Join(root, "new")
	writeTestRun(t, oldDir, stages, []obs.Observation{oldObs},
		`[{"url":"https://127.0.0.1/old","identity":"anonymous","artifact":"abc"}]`)
	writeTestRun(t, newDir, stages, nil,
		`[{"url":"https://127.0.0.1/other","identity":"anonymous","artifact":"def"}]`)

	oldRun, err := Load(oldDir)
	if err != nil {
		t.Fatal(err)
	}
	newRun, err := Load(newDir)
	if err != nil {
		t.Fatal(err)
	}
	res, err := Compare(oldRun, newRun)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Removed) != 0 {
		t.Fatalf("removed = %d, want 0", len(res.Removed))
	}
	if len(res.Unknown) != 1 || res.Unknown[0] != "obs_x" {
		t.Fatalf("unknown = %v, want [obs_x]", res.Unknown)
	}
}

func TestRemovedRequiresSameIdentity(t *testing.T) {
	oldObs := obs.Observation{
		ID: "obs_x", Rule: "web.header.hsts", Subject: "/old", Identity: "anonymous", Value: true,
	}
	stages := []manifest.StageResult{
		{Stage: "http", Kind: manifest.KindCapture, Status: manifest.Complete},
		{Stage: "headers", Kind: manifest.KindAnalyzer, Status: manifest.Complete},
	}
	root := t.TempDir()
	oldDir, newDir := filepath.Join(root, "old"), filepath.Join(root, "new")
	writeTestRun(t, oldDir, stages, []obs.Observation{oldObs},
		`[{"url":"https://127.0.0.1/old","identity":"anonymous","artifact":"abc"}]`)
	writeTestRun(t, newDir, stages, nil,
		`[{"url":"https://127.0.0.1/old","identity":"user","artifact":"def"}]`)

	oldRun, err := Load(oldDir)
	if err != nil {
		t.Fatal(err)
	}
	newRun, err := Load(newDir)
	if err != nil {
		t.Fatal(err)
	}
	res, err := Compare(oldRun, newRun)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Removed) != 0 || len(res.Unknown) != 1 {
		t.Fatalf("removed=%d unknown=%v, want removed 0 unknown [obs_x]", len(res.Removed), res.Unknown)
	}
}

func TestRemovedWhenNewerRequestedSameSubjectIdentity(t *testing.T) {
	oldObs := obs.Observation{
		ID: "obs_x", Rule: "web.header.hsts", Subject: "/old", Identity: "anonymous", Value: true,
	}
	stages := []manifest.StageResult{
		{Stage: "http", Kind: manifest.KindCapture, Status: manifest.Complete},
		{Stage: "headers", Kind: manifest.KindAnalyzer, Status: manifest.Complete},
	}
	root := t.TempDir()
	oldDir, newDir := filepath.Join(root, "old"), filepath.Join(root, "new")
	writeTestRun(t, oldDir, stages, []obs.Observation{oldObs},
		`[{"url":"https://127.0.0.1/old","identity":"anonymous","artifact":"abc"}]`)
	writeTestRun(t, newDir, stages, nil,
		`[{"url":"https://127.0.0.1/old","identity":"anonymous","artifact":"def"}]`)

	oldRun, err := Load(oldDir)
	if err != nil {
		t.Fatal(err)
	}
	newRun, err := Load(newDir)
	if err != nil {
		t.Fatal(err)
	}
	res, err := Compare(oldRun, newRun)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Removed) != 1 || res.Removed[0].ID != "obs_x" || len(res.Unknown) != 0 {
		t.Fatalf("removed=%v unknown=%v, want removed obs_x", res.Removed, res.Unknown)
	}
}

func TestLoadRejectsUnknownSchemaMajor(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "run")
	writeTestRun(t, dir, []manifest.StageResult{{Stage: "http", Kind: manifest.KindCapture, Status: manifest.Complete}}, nil, `[]`)
	path := filepath.Join(dir, "manifest.json")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	b = []byte(strings.Replace(string(b), `"schema":"2.0"`, `"schema":"1.0"`, 1))
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir); err == nil {
		t.Fatal("Load accepted an unsupported schema major")
	}
}
