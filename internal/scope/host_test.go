package scope

import (
	"os"
	"path/filepath"
	"testing"
)

func TestTargetHostAllowed(t *testing.T) {
	s := &Scope{
		AllowedHosts:  []string{"App.Example.Test", "127.0.0.1"},
		ExcludedHosts: []string{"app.example.test"},
	}
	if err := s.TargetHostAllowed("app.example.test"); err == nil {
		t.Fatal("excluded host was allowed")
	}
	if err := s.TargetHostAllowed("127.0.0.1"); err != nil {
		t.Fatalf("allowed IP refused: %v", err)
	}
	if err := s.TargetHostAllowed("other.example.test"); err == nil {
		t.Fatal("unlisted host was allowed")
	}
}

func TestNormalizeHostRejectsPortAndScheme(t *testing.T) {
	for _, h := range []string{"example.test:443", "https://example.test", "example.test/path", "*example.test"} {
		if _, err := NormalizeHost(h); err == nil {
			t.Errorf("%q: expected error", h)
		}
	}
}

func writeScopeFile(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "scope.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadRejectsUnknownScopeField(t *testing.T) {
	path := writeScopeFile(t, `assessment_id: t
authorization_reference: t
data_policy: local-only
exclud: ["*logout*"]
`)
	if _, err := Load(path); err == nil {
		t.Fatal("scope accepted unknown field exclud")
	}
}

func TestLoadRejectsTrailingScopeDocument(t *testing.T) {
	path := writeScopeFile(t, `assessment_id: t
authorization_reference: t
data_policy: local-only
---
assessment_id: other
authorization_reference: t
`)
	if _, err := Load(path); err == nil {
		t.Fatal("scope accepted a trailing YAML document")
	}
}

func FuzzDecodeStrict(f *testing.F) {
	f.Add([]byte("assessment_id: t\nauthorization_reference: t\ndata_policy: local-only\n"))
	f.Add([]byte("assessment_id: [\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		var s Scope
		_ = decodeStrict(data, &s)
	})
}
