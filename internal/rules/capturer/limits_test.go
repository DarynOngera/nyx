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

	"nyx/internal/capture"
	"nyx/internal/scope"
)

func TestHTTPTimeoutAppliesPerRequest(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(400 * time.Millisecond):
		case <-r.Context().Done():
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	defer srv.Close()

	sc := &scope.Scope{
		AssessmentID: "t", AuthReference: "t", DataPolicy: scope.LocalOnly,
	}
	in, _ := testTLSInput(t, srv, sc, nil)
	in.Timeout = 50 * time.Millisecond
	start := time.Now()
	rec, err := (HTTP{}).Capture(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	elapsed := time.Since(start)
	if rec.Status != "failed" {
		t.Fatalf("status = %q, want failed (elapsed %s)", rec.Status, elapsed)
	}
	if elapsed > 300*time.Millisecond {
		t.Fatalf("request took %s, want timeout near 50ms", elapsed)
	}
}

func TestHTTPTimeoutIsPerRequestNotPerChain(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(120 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	defer srv.Close()

	sc := &scope.Scope{
		AssessmentID: "t", AuthReference: "t", DataPolicy: scope.LocalOnly,
		Paths: []string{"/a", "/b"},
	}
	in, _ := testTLSInput(t, srv, sc, nil)
	// Three requests take ~360ms total; a per-chain 300ms timeout would abort
	// the third, while a per-request timeout lets every request finish.
	in.Timeout = 300 * time.Millisecond
	in.Concurrency = 1
	rec, err := (HTTP{}).Capture(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Status != "" && rec.Status != "complete" {
		t.Fatalf("status = %q, want complete; notes = %q", rec.Status, rec.Notes)
	}
}

func TestAnonymousCrawlIsRateLimited(t *testing.T) {
	var mu sync.Mutex
	var times []time.Time
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		times = append(times, time.Now())
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	defer srv.Close()

	sc := &scope.Scope{
		AssessmentID: "t", AuthReference: "t", DataPolicy: scope.LocalOnly,
		Paths: []string{"/x"},
	}
	in, _ := testTLSInput(t, srv, sc, nil)
	in.RatePerMinute = 600 // 100ms between requests
	if _, err := (HTTP{Timeout: 2 * time.Second}).Capture(context.Background(), in); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(times) != 2 {
		t.Fatalf("got %d requests, want 2", len(times))
	}
	gap := times[1].Sub(times[0])
	if gap < 80*time.Millisecond {
		t.Fatalf("anonymous requests were %s apart, want rate-limited near 100ms", gap)
	}
}

func TestHTTPConcurrencyRunsIndependentRequestsInParallel(t *testing.T) {
	entered := make(chan string, 2)
	release := make(chan struct{})
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		entered <- r.URL.Path
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	defer srv.Close()

	sc := &scope.Scope{
		AssessmentID: "t", AuthReference: "t", DataPolicy: scope.LocalOnly,
		Paths: []string{"/slow"},
	}
	in, _ := testTLSInput(t, srv, sc, nil)
	in.Concurrency = 2
	in.Timeout = 2 * time.Second

	done := make(chan struct {
		rec *capture.Record
		err error
	}, 1)
	go func() {
		rec, err := (HTTP{}).Capture(context.Background(), in)
		done <- struct {
			rec *capture.Record
			err error
		}{rec: rec, err: err}
	}()
	<-entered
	select {
	case <-entered:
		// Both requests are in flight together.
	case <-time.After(300 * time.Millisecond):
		close(release)
		t.Fatal("second request did not start while first was in flight")
	}
	close(release)
	select {
	case result := <-done:
		if result.err != nil {
			t.Fatal(result.err)
		}
		if result.rec.Status != "" && result.rec.Status != "complete" {
			t.Fatalf("status = %q, notes = %q", result.rec.Status, result.rec.Notes)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("capture did not finish")
	}
}
