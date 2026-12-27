package analyzer_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"nyx/internal/artifact"
	"nyx/internal/capture"
	"nyx/internal/netbound"
	"nyx/internal/rules/capturer"
	"nyx/internal/scope"
	"nyx/internal/target"
)

// Gate 2: an out-of-scope redirect is recorded in the capture record as a
// fact and no request is made to the redirect target. We verify this by
// making the redirect target an address that would fail loudly if dialed
// (the policy denies 10.0.0.0/8 by default) and asserting the artifact
// contains only the first response.
func TestOutOfScopeRedirectNotFollowed(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "https://10.0.0.1/evil")
		w.WriteHeader(http.StatusFound)
	}))
	defer srv.Close()

	policy, err := netbound.NewPolicy([]string{"127.0.0.0/8"}) // allow loopback so test server is reachable
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	store := artifact.New(dir)
	sc := &scope.Scope{AssessmentID: "t", AuthReference: "t", DataPolicy: scope.LocalOnly}

	rec, err := capturer.HTTP{}.Capture(context.Background(), capture.Input{
		Target: target.Target{Kind: target.KindWeb, Name: "test", Origin: srv.URL},
		Scope:  sc,
		Policy: policy,
		Store:  store,
	})
	if err != nil {
		t.Fatal(err)
	}

	if len(rec.Artifacts) != 1 {
		t.Fatalf("expected 1 artifact (first hop only), got %d", len(rec.Artifacts))
	}
	hops, _ := rec.Meta["hops"].([]any)
	if len(hops) != 1 {
		t.Fatalf("expected 1 hop, got %d", len(hops))
	}
	m := hops[0].(map[string]any)
	if m["error"] != "redirect out of scope" {
		t.Fatalf("expected out-of-scope error, got %v", m["error"])
	}
	if !strings.Contains(m["location"].(string), "10.0.0.1") {
		t.Fatalf("expected location to record the target, got %v", m["location"])
	}
}
