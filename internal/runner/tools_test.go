package runner

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"nyx/internal/manifest"
	"nyx/internal/profile"
	"nyx/internal/rules"
	"nyx/internal/scope"
	"nyx/internal/target"
)

func TestToolsRequireActiveBeforeRunDirAndTraffic(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan struct{}, 1)
	go func() {
		conn, aerr := ln.Accept()
		if aerr == nil {
			accepted <- struct{}{}
			_ = conn.Close()
		}
	}()

	runDir := filepath.Join(t.TempDir(), "run")
	sc := &scope.Scope{
		AssessmentID: "t", AuthReference: "t",
		AllowedHosts: []string{"127.0.0.1"},
		AllowedNets:  []string{"127.0.0.0/8"},
		DataPolicy:   scope.LocalOnly,
	}
	p := &profile.Profile{
		TargetKind: target.KindWeb,
		Analyze:    []string{"headers"},
		Tools:      []string{"httpx"},
		Limits:     profile.Limits{RatePerMinute: 60, Timeout: time.Second},
	}
	_, code, err := New(Config{
		Target:     target.Target{Kind: target.KindWeb, Name: "test", Origin: "http://" + ln.Addr().String()},
		Scope:      sc,
		Profile:    p,
		RunDir:     runDir,
		NyxVersion: "test",
	}).Run(context.Background())
	if err == nil || code != 3 || !strings.Contains(err.Error(), "active") {
		t.Fatalf("code=%d err=%v; want code 3 active refusal", code, err)
	}
	if _, statErr := os.Stat(runDir); !os.IsNotExist(statErr) {
		t.Fatalf("run directory was created on refused tool run: %v", statErr)
	}
	select {
	case <-accepted:
		t.Fatal("target received a connection from a refused tool run")
	case <-time.After(100 * time.Millisecond):
	}
}

func TestToolAnalyzerRequiresToolSelection(t *testing.T) {
	runDir := filepath.Join(t.TempDir(), "run")
	sc := &scope.Scope{
		AssessmentID: "t", AuthReference: "t",
		AllowedHosts: []string{"127.0.0.1"},
		AllowedNets:  []string{"127.0.0.0/8"},
		Active:       true,
		DataPolicy:   scope.LocalOnly,
	}
	p := &profile.Profile{
		TargetKind: target.KindWeb,
		Analyze:    []string{"httpx_facts"},
		Limits:     profile.Limits{RatePerMinute: 60, Timeout: time.Second},
	}
	_, code, err := New(Config{
		Target:     target.Target{Kind: target.KindWeb, Name: "test", Origin: "https://127.0.0.1:443"},
		Scope:      sc,
		Profile:    p,
		RunDir:     runDir,
		NyxVersion: "test",
	}).Run(context.Background())
	if err == nil || code != 3 || !strings.Contains(err.Error(), "requires tool") {
		t.Fatalf("code=%d err=%v; want requires-tool refusal", code, err)
	}
	if _, statErr := os.Stat(runDir); !os.IsNotExist(statErr) {
		t.Fatalf("run directory was created: %v", statErr)
	}
}

func TestToolTargetKindMismatchAndUnknownTool(t *testing.T) {
	for _, tc := range []struct {
		name   string
		kind   target.Kind
		origin string
		an     []string
		tools  []string
		want   string
	}{
		{name: "kind", kind: target.KindELF, an: []string{"identify"}, tools: []string{"httpx"}, want: "requires target"},
		{name: "unknown", kind: target.KindWeb, an: []string{"headers"}, tools: []string{"nope"}, want: "unknown tool"},
		{name: "https", kind: target.KindWeb, origin: "http://127.0.0.1:8080", an: []string{"headers"}, tools: []string{"testssl"}, want: "https"},
		{name: "sslyze-https", kind: target.KindWeb, origin: "http://127.0.0.1:8080", an: []string{"headers"}, tools: []string{"sslyze"}, want: "https"},
		{name: "duplicate-alias", kind: target.KindWeb, origin: "https://127.0.0.1:443", an: []string{"headers"}, tools: []string{"testssl", "testssl.sh"}, want: "duplicate tool"},
		{name: "duplicate-yara-alias", kind: target.KindELF, an: []string{"identify"}, tools: []string{"yara-x", "yara_x"}, want: "duplicate tool"},
		{name: "execute-strace", kind: target.KindELF, an: []string{"identify"}, tools: []string{"strace"}, want: "execute"},
		{name: "execute-frida", kind: target.KindELF, an: []string{"identify"}, tools: []string{"frida"}, want: "execute"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runDir := filepath.Join(t.TempDir(), "run")
			sc := &scope.Scope{
				AssessmentID: "t", AuthReference: "t",
				AllowedHosts: []string{"127.0.0.1"},
				AllowedNets:  []string{"127.0.0.0/8"},
				Active:       true,
				DataPolicy:   scope.LocalOnly,
			}
			origin := tc.origin
			path := ""
			if tc.kind != target.KindWeb {
				origin = ""
				path = "/tmp/input"
			} else if origin == "" {
				origin = "https://127.0.0.1:443"
			}
			p := &profile.Profile{
				TargetKind: tc.kind,
				Analyze:    tc.an,
				Tools:      tc.tools,
				Limits:     profile.Limits{RatePerMinute: 60, Timeout: time.Second},
			}
			_, code, err := New(Config{
				Target:     target.Target{Kind: tc.kind, Name: "test", Origin: origin, Path: path},
				Scope:      sc,
				Profile:    p,
				RunDir:     runDir,
				NyxVersion: "test",
			}).Run(context.Background())
			if err == nil || code != 3 || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("code=%d err=%v; want code 3 containing %q", code, err, tc.want)
			}
			if _, statErr := os.Stat(runDir); !os.IsNotExist(statErr) {
				t.Fatalf("run directory was created: %v", statErr)
			}
		})
	}
}

func TestResolveClosureAddsToolStages(t *testing.T) {
	sc := &scope.Scope{
		AssessmentID: "t", AuthReference: "t",
		AllowedHosts: []string{"127.0.0.1"},
		AllowedNets:  []string{"127.0.0.0/8"},
		Active:       true,
		DataPolicy:   scope.LocalOnly,
	}
	p := &profile.Profile{
		TargetKind: target.KindWeb,
		Analyze:    []string{"headers"},
		Tools:      []string{"httpx", "testssl.sh"},
	}
	r := New(Config{
		Target:  target.Target{Kind: target.KindWeb, Name: "test", Origin: "https://127.0.0.1:443"},
		Scope:   sc,
		Profile: p,
	})
	cl, err := r.resolveClosure()
	if err != nil {
		t.Fatal(err)
	}
	hasCapturer := map[string]bool{}
	for _, c := range cl.capturers {
		hasCapturer[c.Name()] = true
	}
	hasAnalyzer := map[string]bool{}
	for _, a := range cl.analyzers {
		hasAnalyzer[a.Name()] = true
	}
	for _, name := range []string{"resolve", "http", "httpx", "testssl"} {
		if !hasCapturer[name] {
			t.Errorf("closure missing capturer %q: %v", name, hasCapturer)
		}
	}
	for _, name := range []string{"headers", "httpx_facts", "testssl_facts"} {
		if !hasAnalyzer[name] {
			t.Errorf("closure missing analyzer %q: %v", name, hasAnalyzer)
		}
	}
	for _, name := range []string{"httpx", "testssl", "httpx_facts", "testssl_facts"} {
		if !cl.autoAdded[name] {
			t.Errorf("autoAdded[%q] = false", name)
		}
	}
	if cl.autoAdded["headers"] {
		t.Error("explicit analyzer headers marked auto-added")
	}
}

func TestAllWebToolsRequireActiveGate(t *testing.T) {
	for _, name := range []string{
		"httpx", "whatweb", "testssl", "sslyze", "katana", "ffuf",
		"schemathesis", "nuclei", "zap", "wapiti", "nmap",
	} {
		t.Run(name, func(t *testing.T) {
			sc := &scope.Scope{
				AssessmentID: "t", AuthReference: "t",
				AllowedHosts: []string{"127.0.0.1"},
				AllowedNets:  []string{"127.0.0.0/8"},
				DataPolicy:   scope.LocalOnly,
			}
			p := &profile.Profile{
				TargetKind: target.KindWeb,
				Analyze:    []string{"headers"},
				Tools:      []string{name},
			}
			_, err := New(Config{
				Target:  target.Target{Kind: target.KindWeb, Name: "test", Origin: "https://127.0.0.1:443"},
				Scope:   sc,
				Profile: p,
			}).resolveClosure()
			if err == nil || !strings.Contains(err.Error(), "active") {
				t.Fatalf("%s error = %v; want active gate refusal", name, err)
			}
		})
	}
}

func TestLocalToolsAcceptELFAndPEAndRejectWeb(t *testing.T) {
	names := []string{
		"capa", "yara-x", "floss", "gitleaks", "syft", "grype",
		"osv-scanner", "strace", "frida",
	}
	for _, name := range names {
		tool, ok := rules.ToolByName(name)
		if !ok {
			t.Fatalf("tool %q not registered", name)
		}
		for _, kind := range []target.Kind{target.KindELF, target.KindPE} {
			t.Run(name+"/"+string(kind), func(t *testing.T) {
				sc := &scope.Scope{
					AssessmentID: "t", AuthReference: "t",
					Execute:    true,
					DataPolicy: scope.LocalOnly,
				}
				p := &profile.Profile{
					TargetKind: kind,
					Analyze:    []string{"identify"},
					Tools:      []string{name},
				}
				cl, err := New(Config{
					Target:  target.Target{Kind: kind, Name: "sample", Path: "/tmp/sample"},
					Scope:   sc,
					Profile: p,
				}).resolveClosure()
				if err != nil {
					t.Fatal(err)
				}
				captures := map[string]bool{}
				for _, c := range cl.capturers {
					captures[c.Name()] = true
				}
				analyzers := map[string]bool{}
				for _, a := range cl.analyzers {
					analyzers[a.Name()] = true
				}
				for _, want := range []string{"ingest", tool.Capture} {
					if !captures[want] {
						t.Errorf("closure missing capture %q: %v", want, captures)
					}
				}
				if !analyzers[tool.Analyzer] {
					t.Errorf("closure missing analyzer %q: %v", tool.Analyzer, analyzers)
				}
				for _, want := range []string{tool.Capture, tool.Analyzer} {
					if !cl.autoAdded[want] {
						t.Errorf("autoAdded[%q] = false", want)
					}
				}
			})
		}
		t.Run(name+"/web", func(t *testing.T) {
			sc := &scope.Scope{
				AssessmentID: "t", AuthReference: "t",
				Active: true, Execute: true,
				DataPolicy: scope.LocalOnly,
			}
			p := &profile.Profile{
				TargetKind: target.KindWeb,
				Analyze:    []string{"headers"},
				Tools:      []string{name},
			}
			_, err := New(Config{
				Target:  target.Target{Kind: target.KindWeb, Name: "test", Origin: "https://127.0.0.1:443"},
				Scope:   sc,
				Profile: p,
			}).resolveClosure()
			if err == nil || !strings.Contains(err.Error(), "requires target") {
				t.Fatalf("%s on web target error = %v", name, err)
			}
		})
	}
}

func TestFailedIngestSkipsDependentCapturesAndAnalyzers(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "huge.bin")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(512<<20 + 1); err != nil {
		f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	sc := &scope.Scope{
		AssessmentID: "t", AuthReference: "t",
		DataPolicy: scope.LocalOnly,
	}
	p := &profile.Profile{
		TargetKind: target.KindELF,
		Analyze:    []string{"identify"},
		Tools:      []string{"capa"},
		Limits:     profile.Limits{RatePerMinute: 60, Timeout: time.Second},
	}
	m, code, err := New(Config{
		Target:     target.Target{Kind: target.KindELF, Name: "huge", Path: path},
		Scope:      sc,
		Profile:    p,
		RunDir:     filepath.Join(dir, "run"),
		NyxVersion: "test",
	}).Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if code != 2 || m.Status != manifest.Partial {
		t.Fatalf("code=%d status=%q; want 2 and partial", code, m.Status)
	}
	stages := map[string]manifest.StageResult{}
	for _, st := range m.Stages {
		stages[st.Stage] = st
	}
	if stages["ingest"].Status != manifest.Failed {
		t.Errorf("ingest = %+v, want failed", stages["ingest"])
	}
	for _, name := range []string{"capa", "capa_facts", "identify"} {
		st := stages[name]
		if st.Status != manifest.Skipped || !strings.Contains(st.Reason, "dependency") {
			t.Errorf("%s = %+v, want skipped with dependency reason", name, st)
		}
	}
}
