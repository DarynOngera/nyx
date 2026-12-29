package toolrun

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"nyx/internal/netbound"
)

func TestMain(m *testing.M) {
	if handled, code := MaybeHelper(os.Args[1:]); handled {
		os.Exit(code)
	}
	os.Exit(m.Run())
}

func argsAfterDoubleDash() []string {
	for i, a := range os.Args {
		if a == "--" {
			return os.Args[i+1:]
		}
	}
	return nil
}

// TestFakeTool is invoked as a child process by the containment tests. It is a
// no-op during a normal test run.
func TestFakeTool(t *testing.T) {
	args := argsAfterDoubleDash()
	if len(args) == 0 {
		return
	}
	switch args[0] {
	case "get":
		client := &http.Client{Timeout: 3 * time.Second}
		resp, err := client.Get(args[1])
		if err != nil {
			fmt.Fprint(os.Stdout, "ERR:"+err.Error())
			os.Exit(0)
		}
		defer resp.Body.Close()
		_, _ = io.Copy(os.Stdout, io.LimitReader(resp.Body, 1<<20))
		os.Exit(0)
	case "dial":
		conn, err := net.DialTimeout("tcp", args[1], 2*time.Second)
		if err != nil {
			fmt.Fprint(os.Stdout, "ERR:"+err.Error())
			os.Exit(0)
		}
		_ = conn.Close()
		fmt.Fprint(os.Stdout, "CONNECTED")
		os.Exit(0)
	case "sleep":
		time.Sleep(30 * time.Second)
		os.Exit(0)
	case "flood":
		chunk := strings.Repeat("x", 4096)
		for i := 0; i < 256; i++ {
			if _, err := os.Stdout.WriteString(chunk); err != nil {
				os.Exit(0)
			}
		}
		os.Exit(0)
	case "env":
		fmt.Fprintf(os.Stdout, "HOME=%s\nTMPDIR=%s\nSECRET=%s\n", os.Getenv("HOME"), os.Getenv("TMPDIR"), os.Getenv("SECRET"))
		os.Exit(0)
	}
	os.Exit(2)
}

func toolCommand(t *testing.T, mode string, extra ...string) (string, []string) {
	t.Helper()
	args := []string{"-test.run=^TestFakeTool$", "--", mode}
	args = append(args, extra...)
	return os.Args[0], args
}

func testPolicy(t *testing.T, cidrs ...string) *netbound.Policy {
	t.Helper()
	p, err := netbound.NewPolicy(cidrs)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func fastSpec(t *testing.T, host string, port int, tool string, args []string) Spec {
	t.Helper()
	dir := t.TempDir()
	return Spec{
		ToolPath:      tool,
		Args:          args,
		Env:           EnvFor(dir),
		WorkDir:       dir,
		TargetHost:    host,
		TargetPort:    port,
		Timeout:       10 * time.Second,
		RatePerMinute: 120000,
		Policy:        testPolicy(t, "127.0.0.0/8"),
	}
}

func TestContainmentAllowsOnlyTarget(t *testing.T) {
	allowed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("allowed-body"))
	}))
	defer allowed.Close()
	forbiddenHits := atomic.Int32{}
	forbidden := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		forbiddenHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer forbidden.Close()

	port := serverPort(t, allowed.URL)
	forbiddenPort := serverPort(t, forbidden.URL)
	tool, args := toolCommand(t, "get", allowed.URL+"/ok")
	spec := fastSpec(t, "127.0.0.1", port, tool, args)
	res, err := Run(context.Background(), spec)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(res.Stdout), "allowed-body") {
		t.Fatalf("allowed request did not reach target: %q (stderr %q, exit %d)", res.Stdout, res.Stderr, res.ExitCode)
	}

	// Attempt to reach a host-local listener on another port from inside the
	// namespace. No listener exists there inside the child network namespace.
	tool2, args2 := toolCommand(t, "get", fmt.Sprintf("http://127.0.0.1:%d/", forbiddenPort))
	spec2 := fastSpec(t, "127.0.0.1", port, tool2, args2)
	res2, err := Run(context.Background(), spec2)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(res2.Stdout), "allowed-body") || !strings.HasPrefix(string(res2.Stdout), "ERR:") {
		t.Fatalf("out-of-scope listener was reachable from namespace: %q", res2.Stdout)
	}
	if forbiddenHits.Load() != 0 {
		t.Fatalf("out-of-scope host server received %d hit(s)", forbiddenHits.Load())
	}
}

func TestContainmentHostnameMapping(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("hello-host"))
	}))
	defer srv.Close()
	port := serverPort(t, srv.URL)
	tool, args := toolCommand(t, "get", fmt.Sprintf("http://localhost:%d/path", port))
	spec := fastSpec(t, "localhost", port, tool, args)
	res, err := Run(context.Background(), spec)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(res.Stdout), "hello-host") {
		t.Fatalf("hostname-mapped request failed: %q (stderr %q, exit %d)", res.Stdout, res.Stderr, res.ExitCode)
	}
}

func TestContainmentPolicyDeniesReservedAddress(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	port := serverPort(t, srv.URL)
	tool, args := toolCommand(t, "get", srv.URL+"/")
	spec := fastSpec(t, "127.0.0.1", port, tool, args)
	spec.Policy = testPolicy(t) // loopback is reserved and not explicitly allowed
	res, err := Run(context.Background(), spec)
	if err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 0 {
		t.Fatalf("reserved address was dialed despite policy: hits=%d output=%q", hits.Load(), res.Stdout)
	}
	if strings.HasPrefix(string(res.Stdout), "allowed") || !strings.HasPrefix(string(res.Stdout), "ERR:") {
		t.Fatalf("expected tool error for denied dial, got %q", res.Stdout)
	}
}

func TestContainmentRateLimit(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	port := serverPort(t, srv.URL)
	tool, args := toolCommand(t, "get", srv.URL+"/")
	spec := fastSpec(t, "127.0.0.1", port, tool, args)
	spec.RatePerMinute = 120 // 500ms between connections
	start := time.Now()
	res, err := Run(context.Background(), spec)
	if err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 1 || !strings.Contains(string(res.Stdout), "ok") {
		t.Fatalf("request did not complete: hits=%d out=%q err=%q", hits.Load(), res.Stdout, res.Stderr)
	}
	if elapsed := time.Since(start); elapsed < 450*time.Millisecond {
		t.Fatalf("rate limit not applied: elapsed %v", elapsed)
	}
}

func TestContainmentTimeoutKillsProcessGroup(t *testing.T) {
	dir := t.TempDir()
	tool, args := toolCommand(t, "sleep")
	spec := Spec{
		ToolPath:      tool,
		Args:          args,
		Env:           EnvFor(dir),
		WorkDir:       dir,
		TargetHost:    "",
		Timeout:       200 * time.Millisecond,
		RatePerMinute: 120000,
		Policy:        testPolicy(t, "127.0.0.0/8"),
	}
	start := time.Now()
	res, err := Run(context.Background(), spec)
	if err != nil {
		t.Fatal(err)
	}
	if !res.TimedOut {
		t.Fatal("timed-out tool was not reported as timed out")
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("timeout took too long: %v", elapsed)
	}
}

func TestContainmentOutputLimit(t *testing.T) {
	dir := t.TempDir()
	tool, args := toolCommand(t, "flood")
	spec := Spec{
		ToolPath:    tool,
		Args:        args,
		Env:         EnvFor(dir),
		WorkDir:     dir,
		StdoutLimit: 1024,
		Timeout:     5 * time.Second,
		Policy:      testPolicy(t, "127.0.0.0/8"),
	}
	_, err := Run(context.Background(), spec)
	if err == nil || !strings.Contains(err.Error(), "stdout exceeded") {
		t.Fatalf("expected stdout limit error, got %v", err)
	}
}

func TestContainmentEnvironmentIsSanitized(t *testing.T) {
	dir := t.TempDir()
	tool, args := toolCommand(t, "env")
	spec := Spec{
		ToolPath: tool,
		Args:     args,
		Env:      EnvFor(dir),
		WorkDir:  dir,
		Timeout:  5 * time.Second,
		Policy:   testPolicy(t, "127.0.0.0/8"),
	}
	t.Setenv("SECRET", "must-not-leak")
	res, err := Run(context.Background(), spec)
	if err != nil {
		t.Fatal(err)
	}
	out := string(res.Stdout)
	if strings.Contains(out, "must-not-leak") {
		t.Fatalf("host secret leaked into tool env: %q", out)
	}
	if !strings.Contains(out, "HOME="+dir) || !strings.Contains(out, "TMPDIR="+dir) {
		t.Fatalf("expected isolated HOME/TMPDIR in workdir: %q", out)
	}
}

func TestContainmentNumericNonLoopbackTarget(t *testing.T) {
	dir := t.TempDir()
	tool, args := toolCommand(t, "dial", "192.0.2.1:80")
	spec := Spec{
		ToolPath:      tool,
		Args:          args,
		Env:           EnvFor(dir),
		WorkDir:       dir,
		TargetHost:    "192.0.2.1",
		TargetPort:    80,
		Timeout:       2 * time.Second,
		RatePerMinute: 120000,
		Policy:        testPolicy(t, "192.0.2.0/24"),
	}
	res, err := Run(context.Background(), spec)
	if err != nil {
		t.Fatal(err)
	}
	if string(res.Stdout) != "CONNECTED" {
		t.Fatalf("numeric non-loopback target was not reachable through the namespace relay: out=%q stderr=%q exit=%d timedout=%v",
			res.Stdout, res.Stderr, res.ExitCode, res.TimedOut)
	}
}

func serverPort(t *testing.T, rawURL string) int {
	t.Helper()
	resp, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	port := resp.URL.Port()
	if port == "" {
		t.Fatalf("no port in %q", rawURL)
	}
	n := 0
	if _, err := fmt.Sscanf(port, "%d", &n); err != nil || n == 0 {
		t.Fatalf("invalid port %q", port)
	}
	return n
}
