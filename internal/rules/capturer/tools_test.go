package capturer

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"nyx/internal/artifact"
	"nyx/internal/capture"
	"nyx/internal/netbound"
	"nyx/internal/scope"
	"nyx/internal/target"
)

func argsAfterDoubleDash() []string {
	for i, a := range os.Args {
		if a == "--" {
			return os.Args[i+1:]
		}
	}
	return nil
}

// TestFakeHTTPXTool is a self-executed fake httpx used by adapter tests. It is
// a no-op during normal test runs.
func TestFakeHTTPXTool(t *testing.T) {
	args := argsAfterDoubleDash()
	if len(args) == 0 {
		return
	}
	mode := args[0]
	var listPath string
	for i := 1; i < len(args)-1; i++ {
		if args[i] == "-l" {
			listPath = args[i+1]
			break
		}
	}
	if listPath == "" {
		fmt.Fprintln(os.Stderr, "missing -l")
		os.Exit(2)
	}
	data, err := os.ReadFile(listPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if mode == "malformed" {
		fmt.Fprintln(os.Stdout, "not-json")
		os.Exit(0)
	}
	type row struct {
		URL         string   `json:"url"`
		Path        string   `json:"path"`
		ContentType string   `json:"content_type,omitempty"`
		Title       string   `json:"title,omitempty"`
		Webserver   string   `json:"webserver,omitempty"`
		StatusCode  int      `json:"status_code"`
		Tech        []string `json:"tech,omitempty"`
		Failed      bool     `json:"failed"`
		Error       string   `json:"error,omitempty"`
	}
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if line == "" {
			continue
		}
		u, perr := url.Parse(line)
		if perr != nil || u.Host == "" {
			fmt.Fprintln(os.Stderr, "bad list line")
			os.Exit(2)
		}
		failed := mode == "fail"
		errText := ""
		if !failed && mode != "malformed" {
			conn, derr := net.DialTimeout("tcp", u.Host, 2*time.Second)
			if derr != nil {
				failed = true
				errText = derr.Error()
			} else {
				_ = conn.Close()
			}
		}
		if mode == "mixed" && u.Path == "/bad" {
			failed = true
			errText = "probe failed"
		}
		r := row{
			URL: line, Path: u.RequestURI(),
			StatusCode: 200, ContentType: "text/html",
			Title: "Fixture", Webserver: "test", Tech: []string{"Go"},
			Failed: failed, Error: errText,
		}
		if failed {
			r.StatusCode = 0
		}
		b, merr := json.Marshal(r)
		if merr != nil {
			os.Exit(2)
		}
		fmt.Fprintln(os.Stdout, string(b))
	}
	if mode == "exitfail" {
		os.Exit(3)
	}
	os.Exit(0)
}

// TestFakeTestSSLTool is a self-executed fake testssl.sh. It is a no-op during
// normal test runs.
func TestFakeTestSSLTool(t *testing.T) {
	args := argsAfterDoubleDash()
	if len(args) < 2 {
		return
	}
	mode := args[0]
	rest := args[1:]
	var outName, targetArg string
	for i := 0; i < len(rest); i++ {
		switch rest[i] {
		case "--jsonfile-pretty":
			if i+1 >= len(rest) {
				fmt.Fprintln(os.Stderr, "missing output file")
				os.Exit(2)
			}
			outName = rest[i+1]
			i++
		default:
			targetArg = rest[i]
		}
	}
	if outName == "" || targetArg == "" {
		fmt.Fprintln(os.Stderr, "missing required args")
		os.Exit(2)
	}
	have := strings.Join(rest, " ")
	for _, want := range []string{"--quiet", "--color 0", "--nodns none", "--disable-rating"} {
		if !strings.Contains(have, want) {
			fmt.Fprintf(os.Stderr, "missing argument %q\n", want)
			os.Exit(2)
		}
	}
	if mode == "fail" {
		fmt.Fprintln(os.Stderr, "simulated testssl failure")
		os.Exit(1)
	}
	if mode == "ok" || mode == "exit" {
		conn, err := net.DialTimeout("tcp", targetArg, 2*time.Second)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		_ = conn.Close()
	}
	if mode == "symlink" {
		if err := os.Symlink("/etc/hosts", outName); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	fixture := `{
  "Invocation": "testssl.sh fixture",
  "at": "host:fixture",
  "version": "fixture",
  "openssl": "fixture",
  "startTime": "2026-01-01 00:00:00",
  "scanResult": [
    {
      "targetHost": "127.0.0.1",
      "ip": "127.0.0.1",
      "port": "443",
      "rDNS": "",
      "service": "HTTP",
      "protocols": [
        {"id":"TLS1_2","severity":"OK","cve":"","cwe":"","hint":"","finding":"offered"},
        {"id":"SSLv2","severity":"CRITICAL","cve":"CVE-2015-0000","cwe":"CWE-000","hint":"hint","finding":"offered"},
        {"id":"TLS1_3","severity":"INFO","finding":"not offered"},
        {"id":"TLS1_1","severity":"HIGH","finding":"offered"}
      ],
      "ciphers": [
        {"id":"cipherlist_STRONG_FS","severity":"OK","finding":"offered"},
        {"id":"cipherlist_NULL","severity":"CRITICAL","finding":"not offered"}
      ],
      "serverDefaults": [
        {"id":"cert_keySize","severity":"INFO","finding":"EC 256 bits"},
        {"id":"cert_notAfter","severity":"OK","finding":"2030-01-01 00:00 UTC"},
        {"id":"cert_chain_of_trust","severity":"HIGH","finding":"VULNERABLE self-signed"}
      ],
      "vulnerabilities": [
        {"id":"heartbleed","severity":"CRITICAL","cve":"CVE-2014-0160","finding":"VULNERABLE"}
      ]
    }
  ]
}`
	if err := os.WriteFile(outName, []byte(fixture), 0o600); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if mode == "exit" {
		os.Exit(2)
	}
	os.Exit(0)
}

func fakeToolPrefix(testName, mode string) []string {
	return []string{"-test.run=^" + testName + "$", "--", mode}
}

func toolCaptureInput(t *testing.T, origin string, active bool) capture.Input {
	t.Helper()
	policy, err := netbound.NewPolicy([]string{"127.0.0.0/8"})
	if err != nil {
		t.Fatal(err)
	}
	return capture.Input{
		Target: target.Target{Kind: target.KindWeb, Name: "test", Origin: origin},
		Scope: &scope.Scope{
			AssessmentID: "t", AuthReference: "t",
			Active: active, DataPolicy: scope.LocalOnly,
			Paths: []string{"/ok"},
		},
		Policy:        policy,
		Store:         artifact.New(t.TempDir()),
		RatePerMinute: 120000,
		Concurrency:   1,
		Timeout:       2 * time.Second,
	}
}

func TestHTTPXCaptureUsesSafePathListAndRelay(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	hits := make(chan struct{}, 8)
	go func() {
		for {
			conn, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			select {
			case hits <- struct{}{}:
			default:
			}
			_ = conn.Close()
		}
	}()

	in := toolCaptureInput(t, "http://"+ln.Addr().String(), true)
	in.Scope.Paths = []string{"/ok", "/skip", "/bad\nHTTP/1.1", "relative"}
	in.Scope.Exclude = []string{"*skip*"}
	rec, err := (HTTPX{
		ToolPath:   os.Args[0],
		PrefixArgs: fakeToolPrefix("TestFakeHTTPXTool", "ok"),
		Timeout:    10 * time.Second,
	}).Capture(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Status != "" && rec.Status != "complete" {
		t.Fatalf("status = %q, notes = %q", rec.Status, rec.Notes)
	}
	if len(rec.Artifacts) != 1 {
		t.Fatalf("artifacts = %v", rec.Artifacts)
	}
	data, err := in.Store.Read(rec.Artifacts[0])
	if err != nil {
		t.Fatal(err)
	}
	out := string(data)
	if !strings.Contains(out, `"path":"/"`) || !strings.Contains(out, `"path":"/ok"`) {
		t.Fatalf("expected safe paths in output, got:\n%s", out)
	}
	for _, forbidden := range []string{"/skip", "HTTP/1.1", `"path":"relative"`} {
		if strings.Contains(out, forbidden) {
			t.Fatalf("forbidden path %q reached tool input/output:\n%s", forbidden, out)
		}
	}
	select {
	case <-hits:
	case <-time.After(time.Second):
		t.Fatal("fake tool did not connect to target through relay")
	}
}

func TestHTTPXCaptureStatusesAndErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	defer srv.Close()

	for _, tc := range []struct {
		mode       string
		wantStatus string
		wantNote   string
	}{
		{mode: "fail", wantStatus: "failed", wantNote: "all 2 endpoint probe(s) failed"},
		{mode: "mixed", wantStatus: "partial", wantNote: "1 of 2 endpoint probe(s) failed"},
		{mode: "exitfail", wantStatus: "partial", wantNote: "tool exited with code 3"},
		{mode: "malformed", wantStatus: "failed", wantNote: "invalid tool output"},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			in := toolCaptureInput(t, srv.URL, true)
			in.Scope.Paths = []string{"/bad"}
			rec, err := (HTTPX{
				ToolPath:   os.Args[0],
				PrefixArgs: fakeToolPrefix("TestFakeHTTPXTool", tc.mode),
				Timeout:    10 * time.Second,
			}).Capture(context.Background(), in)
			if err != nil {
				t.Fatal(err)
			}
			if rec.Status != tc.wantStatus {
				t.Fatalf("status = %q, want %q; notes=%q", rec.Status, tc.wantStatus, rec.Notes)
			}
			if !strings.Contains(rec.Notes, tc.wantNote) {
				t.Fatalf("notes = %q, want substring %q", rec.Notes, tc.wantNote)
			}
			if len(rec.Artifacts) != 1 {
				t.Fatalf("raw tool output was not stored as an artifact: %v", rec.Artifacts)
			}
		})
	}
}

func TestHTTPXCaptureGatingAndMissingTool(t *testing.T) {
	in := toolCaptureInput(t, "http://127.0.0.1:1", false)
	_, err := (HTTPX{ToolPath: os.Args[0], PrefixArgs: fakeToolPrefix("TestFakeHTTPXTool", "ok")}).Capture(context.Background(), in)
	if err == nil || !strings.Contains(err.Error(), "active") {
		t.Fatalf("inactive scope error = %v", err)
	}
	in = toolCaptureInput(t, "http://127.0.0.1:1", true)
	_, err = (HTTPX{ToolPath: "/nonexistent/nyx-httpx"}).Capture(context.Background(), in)
	if err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("missing tool error = %v", err)
	}
}

func TestTestSSLCaptureAndFailureModes(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	defer srv.Close()
	origin := strings.Replace(srv.URL, "http://", "https://", 1)

	in := toolCaptureInput(t, origin, true)
	rec, err := (TestSSL{
		ToolPath:   os.Args[0],
		PrefixArgs: fakeToolPrefix("TestFakeTestSSLTool", "ok"),
		Timeout:    10 * time.Second,
	}).Capture(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Status != "" && rec.Status != "complete" {
		t.Fatalf("status = %q notes = %q", rec.Status, rec.Notes)
	}
	if len(rec.Artifacts) != 1 {
		t.Fatalf("artifacts = %v", rec.Artifacts)
	}
	data, err := in.Store.Read(rec.Artifacts[0])
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"scanResult"`) {
		t.Fatalf("unexpected artifact: %s", data)
	}

	in = toolCaptureInput(t, origin, true)
	rec, err = (TestSSL{
		ToolPath:   os.Args[0],
		PrefixArgs: fakeToolPrefix("TestFakeTestSSLTool", "exit"),
		Timeout:    10 * time.Second,
	}).Capture(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Status != "partial" || !strings.Contains(rec.Notes, "exited with code 2") || len(rec.Artifacts) != 1 {
		t.Fatalf("nonzero exit record = %+v", rec)
	}

	in = toolCaptureInput(t, origin, true)
	rec, err = (TestSSL{
		ToolPath:   os.Args[0],
		PrefixArgs: fakeToolPrefix("TestFakeTestSSLTool", "fail"),
		Timeout:    10 * time.Second,
	}).Capture(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Status != "failed" || !strings.Contains(rec.Notes, "simulated testssl failure") || len(rec.Artifacts) != 0 {
		t.Fatalf("failed record = %+v", rec)
	}

	in = toolCaptureInput(t, origin, true)
	_, err = (TestSSL{
		ToolPath:   os.Args[0],
		PrefixArgs: fakeToolPrefix("TestFakeTestSSLTool", "symlink"),
		Timeout:    10 * time.Second,
	}).Capture(context.Background(), in)
	if err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("symlink output error = %v", err)
	}
}

func TestTestSSLCaptureGating(t *testing.T) {
	in := toolCaptureInput(t, "http://127.0.0.1:1", true)
	_, err := (TestSSL{ToolPath: os.Args[0]}).Capture(context.Background(), in)
	if err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("http origin error = %v", err)
	}
	in = toolCaptureInput(t, "https://127.0.0.1:1", false)
	_, err = (TestSSL{ToolPath: os.Args[0]}).Capture(context.Background(), in)
	if err == nil || !strings.Contains(err.Error(), "active") {
		t.Fatalf("inactive scope error = %v", err)
	}
	in = toolCaptureInput(t, "https://127.0.0.1:1", true)
	_, err = (TestSSL{ToolPath: "/nonexistent/nyx-testssl"}).Capture(context.Background(), in)
	if err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("missing tool error = %v", err)
	}
}

func TestSafeToolPath(t *testing.T) {
	for _, good := range []string{"/", "/a", "/a?b=c"} {
		if !safeToolPath(good) {
			t.Errorf("safeToolPath(%q) = false", good)
		}
	}
	for _, bad := range []string{"", "relative", "/a b", "/a\nb", "/a\rb", "/a\x00b", "/a\x7fb"} {
		if safeToolPath(bad) {
			t.Errorf("safeToolPath(%q) = true", bad)
		}
	}
}
