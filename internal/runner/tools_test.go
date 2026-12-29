package runner

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"nyx/internal/profile"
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
		{name: "duplicate-alias", kind: target.KindWeb, origin: "https://127.0.0.1:443", an: []string{"headers"}, tools: []string{"testssl", "testssl.sh"}, want: "duplicate tool"},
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
