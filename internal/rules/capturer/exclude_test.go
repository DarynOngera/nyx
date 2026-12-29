package capturer

import (
	"context"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"nyx/internal/artifact"
	"nyx/internal/capture"
	"nyx/internal/netbound"
	"nyx/internal/scope"
	"nyx/internal/target"
)

type pathLog struct {
	mu    sync.Mutex
	paths []string
}

func (l *pathLog) add(p string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.paths = append(l.paths, p)
}

func (l *pathLog) seen(p string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, got := range l.paths {
		if got == p {
			return true
		}
	}
	return false
}

func testTLSInput(t *testing.T, srv *httptest.Server, sc *scope.Scope, ids []capture.ResolvedIdentity) (capture.Input, *netbound.Policy) {
	t.Helper()
	policy, err := netbound.NewPolicy([]string{"127.0.0.0/8"})
	if err != nil {
		t.Fatal(err)
	}
	return capture.Input{
		Target:     target.Target{Kind: target.KindWeb, Name: "test", Origin: srv.URL},
		Scope:      sc,
		Policy:     policy,
		Store:      artifact.New(t.TempDir()),
		Identities: ids,
	}, policy
}

func TestExcludeWildcardAndAnonymousPathSet(t *testing.T) {
	var mu sync.Mutex
	seen := map[string]bool{}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen[r.URL.Path] = true
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	defer srv.Close()

	sc := &scope.Scope{
		AssessmentID: "t", AuthReference: "t", DataPolicy: scope.LocalOnly,
		Paths:   []string{"/ok", "/logout", "/api/logout/x"},
		Exclude: []string{"*logout*"},
	}
	in, _ := testTLSInput(t, srv, sc, nil)
	if _, err := (HTTP{Timeout: 2 * time.Second}).Capture(context.Background(), in); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if !seen["/"] {
		t.Error("anonymous run did not request /")
	}
	if !seen["/ok"] {
		t.Error("anonymous run did not request listed path /ok")
	}
	for _, p := range []string{"/logout", "/api/logout/x"} {
		if seen[p] {
			t.Errorf("excluded path %s was requested", p)
		}
	}
}

func TestAuthenticatedRequestsSamePathSet(t *testing.T) {
	var mu sync.Mutex
	counts := map[string]int{}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		counts[r.URL.Path]++
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	defer srv.Close()

	sc := &scope.Scope{
		AssessmentID: "t", AuthReference: "t", DataPolicy: scope.LocalOnly,
		Paths: []string{"/ok"},
	}
	ids := []capture.ResolvedIdentity{{
		Name:   "user",
		Header: map[string]string{"Authorization": "Bearer secret-token"},
		Check:  scope.SessionCheck{URL: "/check", ExpectStatus: http.StatusOK},
	}}
	in, _ := testTLSInput(t, srv, sc, ids)
	if _, err := (HTTP{Timeout: 2 * time.Second}).Capture(context.Background(), in); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if counts["/"] != 2 {
		t.Errorf("/ requested %d times, want 2 (anonymous and user)", counts["/"])
	}
	if counts["/ok"] != 2 {
		t.Errorf("/ok requested %d times, want 2 (anonymous and user)", counts["/ok"])
	}
}

func TestExcludedRedirectNotFollowed(t *testing.T) {
	var l pathLog
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		l.add(r.URL.Path)
		if r.URL.Path == "/" {
			http.Redirect(w, r, "/logout", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	defer srv.Close()

	sc := &scope.Scope{
		AssessmentID: "t", AuthReference: "t", DataPolicy: scope.LocalOnly,
		Exclude: []string{"*logout*"},
	}
	in, _ := testTLSInput(t, srv, sc, nil)
	if _, err := (HTTP{Timeout: 2 * time.Second}).Capture(context.Background(), in); err != nil {
		t.Fatal(err)
	}
	if l.seen("/logout") {
		t.Fatal("excluded redirect target /logout was requested")
	}
}

func TestExcludedSessionCheckNotRequested(t *testing.T) {
	var l pathLog
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		l.add(r.URL.Path)
		w.WriteHeader(http.StatusOK)
	}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	defer srv.Close()

	sc := &scope.Scope{
		AssessmentID: "t", AuthReference: "t", DataPolicy: scope.LocalOnly,
		Paths:   []string{"/ok"},
		Exclude: []string{"*logout*"},
	}
	ids := []capture.ResolvedIdentity{{
		Name:   "user",
		Header: map[string]string{"Authorization": "Bearer secret-token"},
		Check:  scope.SessionCheck{URL: "/logout", ExpectStatus: http.StatusOK},
	}}
	in, _ := testTLSInput(t, srv, sc, ids)
	rec, err := (HTTP{Timeout: 2 * time.Second}).Capture(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if l.seen("/logout") {
		t.Fatal("excluded session check path /logout was requested")
	}
	if rec.Status != "skipped" {
		t.Fatalf("status = %q, want skipped", rec.Status)
	}
}

func TestExcludeWildcardCrossesSlash(t *testing.T) {
	for _, p := range []string{"/logout", "/api/logout/x", "/a/b?next=logout", "/lo%67out"} {
		if !excludedPath(p, []string{"*logout*"}) {
			t.Errorf("excludedPath(%q) = false, want true", p)
		}
	}
	if excludedPath("/ok", []string{"*logout*"}) {
		t.Error("/ok matched *logout*")
	}
}
