package capturer

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"nyx/internal/artifact"
	"nyx/internal/capture"
	"nyx/internal/scope"
	"nyx/internal/target"
)

func writeArgFile(tool string, rest []string) string {
	find := func(flags ...string) string {
		for i := 0; i < len(rest)-1; i++ {
			for _, f := range flags {
				if rest[i] == f {
					return rest[i+1]
				}
				if strings.HasPrefix(rest[i], f+"=") {
					return strings.TrimPrefix(rest[i], f+"=")
				}
			}
		}
		return ""
	}
	switch tool {
	case "whatweb":
		return find("--log-json")
	case "sslyze":
		return find("--json_out")
	case "ffuf":
		return find("-o")
	case "schemathesis":
		return find("--report-junit-path")
	case "zap":
		return find("-J")
	case "wapiti":
		return find("--output")
	case "gitleaks":
		return find("--report-path")
	case "syft":
		if v := find("-o"); strings.HasPrefix(v, "syft-json=") {
			return strings.TrimPrefix(v, "syft-json=")
		}
		return ""
	case "grype":
		return find("--file")
	case "osv-scanner":
		return find("--output-file")
	case "strace":
		return find("-o")
	case "frida":
		return find("-o")
	}
	return ""
}

func TestFakeExtraTool(t *testing.T) {
	args := argsAfterDoubleDash()
	if len(args) == 0 {
		return
	}
	tool := args[0]
	rest := args[1:]
	hasArg := func(flag string) bool {
		for _, a := range rest {
			if a == flag || strings.HasPrefix(a, flag+"=") {
				return true
			}
		}
		return false
	}
	hasPair := func(flag, val string) bool {
		for i := 0; i+1 < len(rest); i++ {
			if rest[i] == flag && rest[i+1] == val {
				return true
			}
		}
		return false
	}
	hasFilePrefix := func() bool {
		for _, a := range rest {
			if strings.HasPrefix(a, "file:") {
				return true
			}
		}
		return false
	}
	fail := func(msg string) {
		fmt.Fprintln(os.Stderr, msg)
		os.Exit(2)
	}
	var out string
	switch tool {
	case "katana":
		if !hasPair("-u", "targets.txt") || !hasArg("-ob") || !hasArg("-or") || !hasArg("-duc") {
			fail("katana arguments did not match the fixed invocation")
		}
		out = `{"url":"https://127.0.0.1/ok","request":{"method":"GET"},"response":{"status_code":200,"content_type":"text/html"}}` + "\n"
	case "nuclei":
		tpl, err := os.ReadFile("nyx-baseline.yaml")
		if err != nil || !strings.Contains(string(tpl), "{{BaseURL}}/") {
			fail("nuclei template does not use BaseURL paths")
		}
		out = `{"template-id":"nyx-http-baseline","matcher-name":"regex","type":"http","matched-at":"https://127.0.0.1/ok","extracted-results":["fixture"]}` + "\n"
	case "nmap":
		out = `<nmaprun><host><ports><port protocol="tcp" portid="443"><state state="open"/><service name="https" product="fixture" version="1"/></port></ports></host></nmaprun>`
	case "capa":
		out = `{"rules":{"fixture capability":{"meta":{"namespace":"test/ns","attack":["T0001"],"mbc":["B0001"]}}}}`
	case "yara-x":
		out = `[{"rule_id":"nyx_elf_binary","namespace":"default","tags":["elf"]}]`
	case "floss":
		out = `{"strings":{"static":[{"string":"fixture"}],"decoded":[{"string":"hidden"}]}}`
	default:
		switch tool {
		case "schemathesis":
			if !hasPair("--report", "junit") || !hasArg("--report-junit-path") {
				fail("schemathesis report arguments did not match")
			}
		case "wapiti":
			if !hasPair("-m", "sql,file,exec,xss,ssrf") || !hasArg("--tasks") || !hasArg("--no-bugreport") {
				fail("wapiti module/task arguments did not match")
			}
		case "osv-scanner":
			if len(rest) < 2 || rest[0] != "scan" || rest[1] != "source" {
				fail("osv-scanner source subcommand missing")
			}
		case "syft", "grype":
			if !hasFilePrefix() {
				fail(tool + " source is not file:-prefixed")
			}
		}
		f := writeArgFile(tool, rest)
		if f == "" {
			fmt.Fprintln(os.Stderr, "missing output argument for", tool)
			os.Exit(2)
		}
		var body string
		switch tool {
		case "whatweb":
			body = `[{"target":"https://127.0.0.1/ok","http_status":200,"plugins":{"Go":{}}}]`
		case "sslyze":
			body = `{"server_scan_results":[{"connectivity_status":"COMPLETED","scan_result":{"commands_results":{"tls_1_2_cipher_suites":{"result":{"accepted_cipher_suites":[{"cipher_suite":{"name":"TLS_AES"}}]}},"certificate_info":{"result":{"certificate_deployments":[{"received_certificate_chain":[{"subject":{"rfc4514_string":"CN=localhost"}}]}]}}}}}]}`
		case "ffuf":
			body = `{"results":[{"input":{"FUZZ":"admin"},"status":403,"length":12,"words":2,"lines":1,"url":"https://127.0.0.1/admin"}]}`
		case "schemathesis":
			body = `<testsuites><testsuite><testcase classname="API" name="GET /ok"/></testsuite></testsuites>`
		case "zap":
			body = `{"site":[{"alerts":[{"pluginid":"1","alertRef":"1-1","name":"fixture","instances":[{"uri":"https://127.0.0.1/q","method":"GET","param":"id"}]}]}]}`
		case "wapiti":
			body = `{"vulnerabilities":{"fixture":[{"path":"https://127.0.0.1/q","method":"GET","parameter":"id"}]}}`
		case "gitleaks":
			body = `[{"RuleID":"fixture-rule","File":"a.txt","StartLine":1,"EndLine":1,"Secret":"SHOULD-NOT-EMIT"}]`
		case "syft":
			body = `{"artifacts":[{"name":"pkg","version":"1.0","type":"go-module","purl":"pkg:golang/pkg@1.0","licenses":[{"spdxExpression":"MIT"}]}]}`
		case "grype":
			body = `{"matches":[{"vulnerability":{"id":"CVE-2026-0001","namespace":"fixture","fix":{"versions":["1.1"]}},"artifact":{"name":"pkg","version":"1.0","type":"go-module","purl":"pkg:golang/pkg@1.0"}}]}`
		case "osv-scanner":
			body = `{"results":[{"source":{"path":"a"},"packages":[{"package":{"name":"pkg","version":"1.0","ecosystem":"Go"},"vulnerabilities":[{"id":"GHSA-1","aliases":["CVE-2026-1"]}]}]}]}`
		case "strace":
			body = "% time     seconds  usecs/call     calls    errors syscall\n------ ----------- ----------- --------- --------- ----------------\n 100.00 0.0001 10 5 0 read\n------ ----------- ----------- --------- --------- ----------------\n100.00 0.0001 5 0 total\n"
		case "frida":
			body = "open()\nconnect()\nopen()\n"
		}
		if err := os.WriteFile(f, []byte(body), 0o600); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		os.Exit(0)
	}
	fmt.Fprintln(os.Stdout, out)
	os.Exit(0)
}

func extraPrefix(tool string) []string {
	return []string{"-test.run=^TestFakeExtraTool$", "--", tool}
}

func TestExtraWebAdaptersCaptureAndContain(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	httpsOrigin := strings.Replace(srv.URL, "http://", "https://", 1)
	webIn := func(t *testing.T) capture.Input { return toolCaptureInput(t, srv.URL, true) }
	tlsIn := func(t *testing.T) capture.Input { return toolCaptureInput(t, httpsOrigin, true) }

	cases := []struct {
		name      string
		makeInput func(*testing.T) capture.Input
		run       func(context.Context, capture.Input, []string) (*capture.Record, error)
		wantInArt string
	}{
		{"whatweb", webIn, func(ctx context.Context, in capture.Input, p []string) (*capture.Record, error) {
			return (WhatWeb{ToolPath: os.Args[0], PrefixArgs: p, Timeout: 10 * time.Second}).Capture(ctx, in)
		}, `"target":"https://127.0.0.1/ok"`},
		{"sslyze", tlsIn, func(ctx context.Context, in capture.Input, p []string) (*capture.Record, error) {
			return (SSLyze{ToolPath: os.Args[0], PrefixArgs: p, Timeout: 10 * time.Second}).Capture(ctx, in)
		}, `"connectivity_status"`},
		{"katana", webIn, func(ctx context.Context, in capture.Input, p []string) (*capture.Record, error) {
			return (Katana{ToolPath: os.Args[0], PrefixArgs: p, Timeout: 10 * time.Second}).Capture(ctx, in)
		}, `"url":"https://127.0.0.1/ok"`},
		{"ffuf", webIn, func(ctx context.Context, in capture.Input, p []string) (*capture.Record, error) {
			return (FFUF{ToolPath: os.Args[0], PrefixArgs: p, Timeout: 10 * time.Second}).Capture(ctx, in)
		}, `"results"`},
		{"schemathesis", webIn, func(ctx context.Context, in capture.Input, p []string) (*capture.Record, error) {
			return (Schemathesis{ToolPath: os.Args[0], PrefixArgs: p, Timeout: 10 * time.Second}).Capture(ctx, in)
		}, `testcase`},
		{"nuclei", webIn, func(ctx context.Context, in capture.Input, p []string) (*capture.Record, error) {
			return (Nuclei{ToolPath: os.Args[0], PrefixArgs: p, Timeout: 10 * time.Second}).Capture(ctx, in)
		}, `"nyx-http-baseline"`},
		{"zap", webIn, func(ctx context.Context, in capture.Input, p []string) (*capture.Record, error) {
			return (ZAP{ToolPath: os.Args[0], PrefixArgs: p, Timeout: 10 * time.Second}).Capture(ctx, in)
		}, `"pluginid"`},
		{"wapiti", webIn, func(ctx context.Context, in capture.Input, p []string) (*capture.Record, error) {
			return (Wapiti{ToolPath: os.Args[0], PrefixArgs: p, Timeout: 10 * time.Second}).Capture(ctx, in)
		}, `"vulnerabilities"`},
		{"nmap", webIn, func(ctx context.Context, in capture.Input, p []string) (*capture.Record, error) {
			return (Nmap{ToolPath: os.Args[0], PrefixArgs: p, Timeout: 10 * time.Second}).Capture(ctx, in)
		}, `<nmaprun>`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := tc.makeInput(t)
			rec, err := tc.run(context.Background(), in, extraPrefix(tc.name))
			if err != nil {
				t.Fatal(err)
			}
			if rec.Status != "" && rec.Status != "complete" {
				t.Fatalf("status=%q notes=%q", rec.Status, rec.Notes)
			}
			if len(rec.Artifacts) != 1 {
				t.Fatalf("artifacts=%v", rec.Artifacts)
			}
			data, err := in.Store.Read(rec.Artifacts[0])
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(data), tc.wantInArt) {
				t.Fatalf("artifact missing %q: %s", tc.wantInArt, data)
			}
		})
	}
}

func TestExtraLocalAndDynamicAdaptersCapture(t *testing.T) {
	targetPath := filepath.Join(t.TempDir(), "sample.bin")
	if err := os.WriteFile(targetPath, []byte("MZfixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	localIn := func(t *testing.T, execute bool) capture.Input {
		return capture.Input{
			Target: target.Target{Kind: target.KindPE, Name: "sample", Path: targetPath},
			Scope: &scope.Scope{
				AssessmentID: "t", AuthReference: "t",
				Execute: execute, DataPolicy: scope.LocalOnly,
			},
			Store:   artifact.New(t.TempDir()),
			Timeout: 2 * time.Second,
		}
	}
	cases := []struct {
		name      string
		execute   bool
		run       func(context.Context, capture.Input, []string) (*capture.Record, error)
		wantInArt string
	}{
		{"capa", false, func(ctx context.Context, in capture.Input, p []string) (*capture.Record, error) {
			return (Capa{ToolPath: os.Args[0], PrefixArgs: p, Timeout: 10 * time.Second}).Capture(ctx, in)
		}, `"fixture capability"`},
		{"yara-x", false, func(ctx context.Context, in capture.Input, p []string) (*capture.Record, error) {
			return (YaraX{ToolPath: os.Args[0], PrefixArgs: p, Timeout: 10 * time.Second}).Capture(ctx, in)
		}, `nyx_elf_binary`},
		{"floss", false, func(ctx context.Context, in capture.Input, p []string) (*capture.Record, error) {
			return (FLOSS{ToolPath: os.Args[0], PrefixArgs: p, Timeout: 10 * time.Second}).Capture(ctx, in)
		}, `"strings"`},
		{"gitleaks", false, func(ctx context.Context, in capture.Input, p []string) (*capture.Record, error) {
			return (Gitleaks{ToolPath: os.Args[0], PrefixArgs: p, Timeout: 10 * time.Second}).Capture(ctx, in)
		}, `fixture-rule`},
		{"syft", false, func(ctx context.Context, in capture.Input, p []string) (*capture.Record, error) {
			return (Syft{ToolPath: os.Args[0], PrefixArgs: p, Timeout: 10 * time.Second}).Capture(ctx, in)
		}, `"pkg"`},
		{"grype", false, func(ctx context.Context, in capture.Input, p []string) (*capture.Record, error) {
			return (Grype{ToolPath: os.Args[0], PrefixArgs: p, Timeout: 10 * time.Second}).Capture(ctx, in)
		}, `CVE-2026-0001`},
		{"osv-scanner", false, func(ctx context.Context, in capture.Input, p []string) (*capture.Record, error) {
			return (OSVScanner{ToolPath: os.Args[0], PrefixArgs: p, Timeout: 10 * time.Second}).Capture(ctx, in)
		}, `GHSA-1`},
		{"strace", true, func(ctx context.Context, in capture.Input, p []string) (*capture.Record, error) {
			return (Strace{ToolPath: os.Args[0], PrefixArgs: p, Timeout: 10 * time.Second}).Capture(ctx, in)
		}, `read`},
		{"frida", true, func(ctx context.Context, in capture.Input, p []string) (*capture.Record, error) {
			return (Frida{ToolPath: os.Args[0], PrefixArgs: p, Timeout: 10 * time.Second}).Capture(ctx, in)
		}, `open()`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := localIn(t, tc.execute)
			rec, err := tc.run(context.Background(), in, extraPrefix(tc.name))
			if err != nil {
				t.Fatal(err)
			}
			if rec.Status != "" && rec.Status != "complete" {
				t.Fatalf("status=%q notes=%q", rec.Status, rec.Notes)
			}
			if len(rec.Artifacts) != 1 {
				t.Fatalf("artifacts=%v", rec.Artifacts)
			}
			data, err := in.Store.Read(rec.Artifacts[0])
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(data), tc.wantInArt) {
				t.Fatalf("artifact missing %q: %s", tc.wantInArt, data)
			}
		})
	}
}

func TestExtraToolGating(t *testing.T) {
	inactive := toolCaptureInput(t, "http://127.0.0.1:1", false)
	webAdapters := []struct {
		name string
		run  func(context.Context, capture.Input) (*capture.Record, error)
	}{
		{"whatweb", func(ctx context.Context, in capture.Input) (*capture.Record, error) {
			return (WhatWeb{ToolPath: "/nonexistent"}).Capture(ctx, in)
		}},
		{"sslyze", func(ctx context.Context, in capture.Input) (*capture.Record, error) {
			return (SSLyze{ToolPath: "/nonexistent"}).Capture(ctx, in)
		}},
		{"katana", func(ctx context.Context, in capture.Input) (*capture.Record, error) {
			return (Katana{ToolPath: "/nonexistent"}).Capture(ctx, in)
		}},
		{"ffuf", func(ctx context.Context, in capture.Input) (*capture.Record, error) {
			return (FFUF{ToolPath: "/nonexistent"}).Capture(ctx, in)
		}},
		{"schemathesis", func(ctx context.Context, in capture.Input) (*capture.Record, error) {
			return (Schemathesis{ToolPath: "/nonexistent"}).Capture(ctx, in)
		}},
		{"nuclei", func(ctx context.Context, in capture.Input) (*capture.Record, error) {
			return (Nuclei{ToolPath: "/nonexistent"}).Capture(ctx, in)
		}},
		{"zap", func(ctx context.Context, in capture.Input) (*capture.Record, error) {
			return (ZAP{ToolPath: "/nonexistent"}).Capture(ctx, in)
		}},
		{"wapiti", func(ctx context.Context, in capture.Input) (*capture.Record, error) {
			return (Wapiti{ToolPath: "/nonexistent"}).Capture(ctx, in)
		}},
		{"nmap", func(ctx context.Context, in capture.Input) (*capture.Record, error) {
			return (Nmap{ToolPath: "/nonexistent"}).Capture(ctx, in)
		}},
	}
	for _, tc := range webAdapters {
		if _, err := tc.run(context.Background(), inactive); err == nil || !strings.Contains(err.Error(), "active") {
			t.Fatalf("%s inactive web tool error = %v", tc.name, err)
		}
	}
	in := toolCaptureInput(t, "http://127.0.0.1:1", true)
	if _, err := (SSLyze{ToolPath: "/nonexistent"}).Capture(context.Background(), in); err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("http sslyze error = %v", err)
	}
	targetPath := filepath.Join(t.TempDir(), "x")
	if err := os.WriteFile(targetPath, []byte("MZ"), 0o600); err != nil {
		t.Fatal(err)
	}
	local := capture.Input{
		Target: target.Target{Kind: target.KindPE, Name: "x", Path: targetPath},
		Scope:  &scope.Scope{AssessmentID: "t", AuthReference: "t", DataPolicy: scope.LocalOnly},
		Store:  artifact.New(t.TempDir()),
	}
	if _, err := (Strace{ToolPath: "/nonexistent"}).Capture(context.Background(), local); err == nil || !strings.Contains(err.Error(), "execute") {
		t.Fatalf("strace execute gate error = %v", err)
	}
	if _, err := (Frida{ToolPath: "/nonexistent"}).Capture(context.Background(), local); err == nil || !strings.Contains(err.Error(), "execute") {
		t.Fatalf("frida execute gate error = %v", err)
	}
	local.Scope.Execute = true
	if _, err := (Capa{ToolPath: "/nonexistent"}).Capture(context.Background(), local); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("missing local tool error = %v", err)
	}
}

func TestExtraToolBinariesRejectUnsafeFallbacks(t *testing.T) {
	binDir := t.TempDir()
	for _, name := range []string{"zap.sh", "frida"} {
		p := filepath.Join(binDir, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", binDir)

	webIn := toolCaptureInput(t, "https://127.0.0.1:443", true)
	if _, err := (ZAP{}).Capture(context.Background(), webIn); err == nil ||
		!strings.Contains(err.Error(), "zap-baseline.py") || strings.Contains(err.Error(), "zap.sh") {
		t.Fatalf("zap fallback error = %v", err)
	}

	targetPath := filepath.Join(t.TempDir(), "x")
	if err := os.WriteFile(targetPath, []byte("MZ"), 0o600); err != nil {
		t.Fatal(err)
	}
	localIn := capture.Input{
		Target: target.Target{Kind: target.KindPE, Name: "x", Path: targetPath},
		Scope: &scope.Scope{
			AssessmentID: "t", AuthReference: "t",
			Execute: true, DataPolicy: scope.LocalOnly,
		},
		Store: artifact.New(t.TempDir()),
	}
	if _, err := (Frida{}).Capture(context.Background(), localIn); err == nil ||
		!strings.Contains(err.Error(), "frida-trace") || strings.Contains(err.Error(), "frida-trace, frida") {
		t.Fatalf("frida fallback error = %v", err)
	}
}
