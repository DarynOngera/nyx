package profile

import (
	"os"
	"path/filepath"
	"testing"
)

func writeProfileFile(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "profile.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadRejectsUnknownProfileField(t *testing.T) {
	path := writeProfileFile(t, `target: web
analyze: [headers]
paths: [/secret]
`)
	if _, err := Load(path); err == nil {
		t.Fatal("profile accepted unknown field paths")
	}
}

func TestLoadRejectsTrailingProfileDocument(t *testing.T) {
	path := writeProfileFile(t, `target: web
analyze: [headers]
---
target: web
analyze: [cookies]
`)
	if _, err := Load(path); err == nil {
		t.Fatal("profile accepted a trailing YAML document")
	}
}

func FuzzDecodeStrict(f *testing.F) {
	f.Add([]byte("target: web\nanalyze: [headers]\nlimits:\n  rate_per_minute: 30\n"))
	f.Add([]byte("target: web\nanalyze: [\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		var p Profile
		_ = decodeStrict(data, &p)
	})
}
