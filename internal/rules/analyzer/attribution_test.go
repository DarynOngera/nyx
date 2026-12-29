package analyzer_test

import (
	"context"
	"testing"

	"nyx/internal/artifact"
	"nyx/internal/capture"
	"nyx/internal/obs"
	"nyx/internal/rules/analyzer"
)

type testArtifacts struct {
	store   *artifact.Store
	records map[string]*capture.Record
}

func (a testArtifacts) List() ([]string, error) { return a.store.List() }
func (a testArtifacts) Read(sha string) ([]byte, error) {
	return a.store.Read(sha)
}
func (a testArtifacts) Records() map[string]*capture.Record { return a.records }

func TestIdenticalResponsesKeepEachRequestAttribution(t *testing.T) {
	dir := t.TempDir()
	store := artifact.New(dir)
	raw := []byte("HTTP/1.1 200 OK\r\nStrict-Transport-Security: max-age=60\r\nSet-Cookie: sid=abc\r\nContent-Length: 0\r\n\r\n")
	sha, err := store.Write(raw)
	if err != nil {
		t.Fatal(err)
	}
	rec := &capture.Record{
		Stage:     "http",
		Artifacts: []string{sha, sha, sha},
		Meta: map[string]any{"hops": []any{
			map[string]any{"url": "https://127.0.0.1/a", "identity": "anonymous", "status": float64(200), "artifact": sha},
			map[string]any{"url": "https://127.0.0.1/b", "identity": "anonymous", "status": float64(200), "artifact": sha},
			map[string]any{"url": "https://127.0.0.1/a", "identity": "user", "status": float64(200), "artifact": sha},
		}},
	}
	in := testArtifacts{store: store, records: map[string]*capture.Record{"http": rec}}

	var got []obs.Observation
	err = analyzer.Headers{}.Analyze(context.Background(), in, func(o obs.Observation) error {
		got = append(got, o)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 15 { // 5 security headers x 3 requests
		t.Fatalf("got %d observations, want 15", len(got))
	}
	type pair struct{ subject, identity string }
	seen := map[pair]bool{}
	for _, o := range got {
		if o.Rule == "web.header.hsts" {
			seen[pair{o.Subject, o.Identity}] = true
		}
	}
	for _, want := range []pair{{"/a", "anonymous"}, {"/b", "anonymous"}, {"/a", "user"}} {
		if !seen[want] {
			t.Errorf("missing hsts observation for %v; got %v", want, seen)
		}
	}

	got = nil
	err = analyzer.Cookies{}.Analyze(context.Background(), in, func(o obs.Observation) error {
		got = append(got, o)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("got %d cookie observations, want 3", len(got))
	}
	seen = map[pair]bool{}
	for _, o := range got {
		seen[pair{o.Subject, o.Identity}] = true
	}
	for _, want := range []pair{{"/a", "anonymous"}, {"/b", "anonymous"}, {"/a", "user"}} {
		if !seen[want] {
			t.Errorf("missing cookie observation for %v; got %v", want, seen)
		}
	}
}
