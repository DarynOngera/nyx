package scope

import "testing"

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
