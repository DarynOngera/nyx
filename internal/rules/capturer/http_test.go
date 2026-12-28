package capturer

import (
	"context"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"nyx/internal/artifact"
	"nyx/internal/capture"
	"nyx/internal/netbound"
	"nyx/internal/scope"
	"nyx/internal/target"
)

func TestLocalhostNameIsNotLoopbackForCredentials(t *testing.T) {
	var sawAuth atomic.Bool
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
			sawAuth.Store(true)
		}
		w.WriteHeader(http.StatusOK)
	}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	u.Host = "localhost:" + u.Port()

	policy, err := netbound.NewPolicy([]string{"127.0.0.0/8", "::1/128"})
	if err != nil {
		t.Fatal(err)
	}
	sc := &scope.Scope{
		AssessmentID: "t", AuthReference: "t", DataPolicy: scope.LocalOnly,
		Paths: []string{"/"},
	}
	rec, err := HTTP{Timeout: 2 * time.Second}.Capture(context.Background(), capture.Input{
		Target: target.Target{Kind: target.KindWeb, Name: "test", Origin: u.String()},
		Scope:  sc,
		Policy: policy,
		Store:  artifact.New(t.TempDir()),
		Identities: []capture.ResolvedIdentity{{
			Name:   "user",
			Header: map[string]string{"Authorization": "Bearer super-secret-token"},
			Check:  scope.SessionCheck{URL: "/", ExpectStatus: http.StatusOK},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if sawAuth.Load() {
		t.Fatalf("credentials were sent to an unverified localhost certificate; record status %q", rec.Status)
	}
}

func TestLiteralLoopbackDetection(t *testing.T) {
	cases := map[string]bool{
		"127.0.0.1":         true,
		"127.255.255.254":   true,
		"::1":               true,
		"::ffff:127.0.0.1":  true,
		"localhost":         false,
		"127.attacker.test": false,
		"127.0.0.1.nip.io":  false,
	}
	for host, want := range cases {
		if got := isLiteralLoopbackHost(host); got != want {
			t.Errorf("isLiteralLoopbackHost(%q) = %v, want %v", host, got, want)
		}
	}
}
