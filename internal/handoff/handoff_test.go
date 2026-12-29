package handoff

import (
	"os"
	"path/filepath"
	"strings"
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
	if idx == -1 || idx+2 >= len(os.Args) {
		return
	}
	out, digest := os.Args[idx+1], os.Args[idx+2]
	body, err := os.ReadFile(digest)
	content := string(body)
	if err != nil {
		content = "ERROR:" + err.Error()
	}
	var b strings.Builder
	b.WriteString("digest=" + content + "\n")
	for _, kv := range os.Environ() {
		b.WriteString("env=" + kv + "\n")
	}
	if err := os.WriteFile(out, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestHandoffEnvironmentAllowlist(t *testing.T) {
	dir := t.TempDir()
	digest := filepath.Join(dir, "digest.json")
	if err := os.WriteFile(digest, []byte(`{"ok":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "out.txt")
	t.Setenv("NYX_TEST_SECRET", "planted-secret-value")
	t.Setenv("NYX_ALLOW_CLOUD", "1")
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("CUSTOM_TOKEN", "another-secret")

	entry := Entry{
		Dir:   dir,
		Argv:  []string{os.Args[0], "-test.run=^TestHandoffHelper$", "--", out, digest},
		Model: "local",
	}
	if err := entry.Run([]string{digest}, false); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	got := string(b)
	if !strings.Contains(got, "digest={\"ok\":true}") {
		firstLine, _, _ := strings.Cut(got, "\n")
		t.Fatalf("digest not passed correctly: %s", firstLine)
	}
	for _, forbidden := range []string{
		"NYX_TEST_SECRET", "planted-secret-value", "NYX_ALLOW_CLOUD",
		"HTTP_PROXY", "CUSTOM_TOKEN", "another-secret",
	} {
		if strings.Contains(got, forbidden) {
			t.Errorf("handoff environment contains %q", forbidden)
		}
	}
	if _, ok := os.LookupEnv("PATH"); ok && !strings.Contains(got, "env=PATH=") {
		t.Error("handoff environment did not preserve PATH")
	}
}

func TestHandoffDigestPathIsAbsolute(t *testing.T) {
	parent := t.TempDir()
	digestDir := filepath.Join(parent, "run", "digest")
	if err := os.MkdirAll(digestDir, 0o700); err != nil {
		t.Fatal(err)
	}
	digestAbs := filepath.Join(digestDir, "001.json")
	if err := os.WriteFile(digestAbs, []byte(`{"part":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	work := filepath.Join(parent, "elsewhere")
	if err := os.MkdirAll(work, 0o700); err != nil {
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

	out := filepath.Join(work, "out.txt")
	entry := Entry{
		Dir:   work,
		Argv:  []string{os.Args[0], "-test.run=^TestHandoffHelper$", "--", out, "{digest}"},
		Model: "local",
	}
	if err := entry.Run([]string{filepath.Join("run", "digest", "001.json")}, false); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `digest={"part":1}`) {
		firstLine, _, _ := strings.Cut(string(b), "\n")
		t.Fatalf("relative digest path was not usable from handoff dir: %s", firstLine)
	}
}

func TestLoadConfigRejectsUnknownModel(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "handoffs.yaml")
	if err := os.WriteFile(cfg, []byte("handoffs:\n  x:\n    argv: [true]\n    models: cluod\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NYX_HANDOFFS", cfg)
	if _, err := LoadConfig(); err == nil {
		t.Fatal("unknown models value accepted")
	}
}

func writeHandoffConfig(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "handoffs.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NYX_HANDOFFS", path)
	return path
}

func TestLoadConfigRejectsUnknownHandoffField(t *testing.T) {
	writeHandoffConfig(t, `handoffs:
  x:
    argv: [true]
    models: local
    command: evil
`)
	if _, err := LoadConfig(); err == nil {
		t.Fatal("handoff config accepted unknown field")
	}
}

func TestLoadConfigRejectsTrailingHandoffDocument(t *testing.T) {
	writeHandoffConfig(t, `handoffs:
  x:
    argv: [true]
    models: local
---
handoffs: {}
`)
	if _, err := LoadConfig(); err == nil {
		t.Fatal("handoff config accepted a trailing YAML document")
	}
}

func FuzzDecodeStrict(f *testing.F) {
	f.Add([]byte("handoffs:\n  x:\n    argv: [true]\n    models: local\n"))
	f.Add([]byte("handoffs: [\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		var c Config
		_ = decodeStrict(data, &c)
	})
}
