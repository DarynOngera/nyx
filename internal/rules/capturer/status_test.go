package capturer

import (
	"context"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"nyx/internal/artifact"
	"nyx/internal/capture"
	"nyx/internal/netbound"
	"nyx/internal/scope"
	"nyx/internal/target"
)

func TestCaptureStatusAllRequestsFailed(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()

	policy, err := netbound.NewPolicy([]string{"127.0.0.0/8"})
	if err != nil {
		t.Fatal(err)
	}
	rec, err := HTTP{Timeout: 500 * time.Millisecond}.Capture(context.Background(), capture.Input{
		Target: target.Target{Kind: target.KindWeb, Name: "test", Origin: "https://" + addr},
		Scope:  &scope.Scope{AssessmentID: "t", AuthReference: "t", DataPolicy: scope.LocalOnly},
		Policy: policy,
		Store:  artifact.New(t.TempDir()),
	})
	if err != nil {
		t.Fatal(err)
	}
	if rec.Status != "failed" {
		t.Fatalf("status = %q, want failed", rec.Status)
	}
}

func TestCaptureStatusSomeRequestsFailed(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/bad" {
			hj, ok := w.(http.Hijacker)
			if !ok {
				t.Fatal("server does not support hijacking")
			}
			conn, _, err := hj.Hijack()
			if err != nil {
				t.Fatal(err)
			}
			conn.Close()
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	defer srv.Close()

	sc := &scope.Scope{
		AssessmentID: "t", AuthReference: "t", DataPolicy: scope.LocalOnly,
		Paths: []string{"/bad"},
	}
	in, _ := testTLSInput(t, srv, sc, nil)
	rec, err := (HTTP{Timeout: 2 * time.Second}).Capture(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Status != "partial" {
		t.Fatalf("status = %q, want partial", rec.Status)
	}
}
