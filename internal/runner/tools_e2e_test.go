package runner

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
	"path/filepath"
	"strings"
	"testing"
	"time"

	"nyx/internal/manifest"
	"nyx/internal/profile"
	"nyx/internal/scope"
	"nyx/internal/target"
)

// These fake tool entry points are reached through symlinks to the test
// binary placed on PATH by TestToolPipelineEndToEnd. They exercise the real
// containment helper, runner, capture, worker, manifest and digest paths.
func fakeHTTPXMain(args []string) int {
	var listPath string
	for i := 0; i < len(args)-1; i++ {
		if args[i] == "-l" {
			listPath = args[i+1]
			break
		}
	}
	if listPath == "" {
		fmt.Fprintln(os.Stderr, "fake httpx: missing -l")
		return 2
	}
	data, err := os.ReadFile(listPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if line == "" {
			continue
		}
		u, err := url.Parse(line)
		if err != nil || u.Host == "" {
			return 2
		}
		conn, derr := net.DialTimeout("tcp", u.Host, 2*time.Second)
		if derr != nil {
			fmt.Fprintln(os.Stderr, derr)
			return 1
		}
		_ = conn.Close()
		row := map[string]any{
			"url": line, "path": u.RequestURI(), "status_code": 200,
			"content_type": "text/html", "title": "Fixture",
			"webserver": "fake", "tech": []string{"Go"}, "failed": false,
		}
		b, _ := json.Marshal(row)
		fmt.Fprintln(os.Stdout, string(b))
	}
	return 0
}

func fakeTestSSLMain(args []string) int {
	var outName string
	for i := 0; i < len(args)-1; i++ {
		if args[i] == "--jsonfile-pretty" {
			outName = args[i+1]
			break
		}
	}
	if outName == "" {
		fmt.Fprintln(os.Stderr, "fake testssl: missing output file")
		return 2
	}
	fixture := `{"Invocation":"testssl.sh fake","scanResult":[{"targetHost":"127.0.0.1","ip":"127.0.0.1","port":"443","service":"HTTP","protocols":[{"id":"TLS1_2","severity":"OK","finding":"offered"},{"id":"TLS1_1","severity":"HIGH","finding":"offered"},{"id":"SSLv3","severity":"CRITICAL","finding":"not offered"}],"ciphers":[{"id":"cipherlist_STRONG_FS","severity":"OK","finding":"offered"}],"serverDefaults":[{"id":"cert_keySize","severity":"INFO","finding":"EC 256 bits"},{"id":"cert_chain_of_trust","severity":"HIGH","finding":"VULNERABLE"}],"vulnerabilities":[{"id":"heartbleed","severity":"CRITICAL","finding":"VULNERABLE"}]}]}`
	if err := os.WriteFile(outName, []byte(fixture), 0o600); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}

func TestToolPipelineEndToEnd(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	defer srv.Close()

	binDir := t.TempDir()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"httpx", "testssl.sh"} {
		if err := os.Symlink(self, filepath.Join(binDir, name)); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	sc := &scope.Scope{
		AssessmentID: "t", AuthReference: "t",
		AllowedHosts: []string{"127.0.0.1"},
		AllowedNets:  []string{"127.0.0.0/8"},
		Active:       true,
		DataPolicy:   scope.LocalOnly,
		Paths:        []string{"/ok"},
	}
	p := &profile.Profile{
		TargetKind: target.KindWeb,
		Analyze:    []string{},
		Tools:      []string{"httpx", "testssl"},
		Limits: profile.Limits{
			RatePerMinute: 60000, Concurrency: 1, Timeout: 2 * time.Second,
			DigestMaxBytes: 8000, DigestMaxParts: 4,
		},
	}
	runDir := filepath.Join(t.TempDir(), "run")
	m, code, err := New(Config{
		Target:     target.Target{Kind: target.KindWeb, Name: "test", Origin: srv.URL},
		Scope:      sc,
		Profile:    p,
		RunDir:     runDir,
		NyxVersion: "test",
	}).Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if code != 0 || m.Status != manifest.Complete {
		t.Fatalf("code=%d status=%q stages=%+v", code, m.Status, m.Stages)
	}
	stages := map[string]manifest.StageResult{}
	for _, st := range m.Stages {
		stages[st.Stage] = st
		if st.Status != manifest.Complete {
			t.Errorf("stage %s = %s (%s)", st.Stage, st.Status, st.Reason)
		}
	}
	for _, name := range []string{"httpx", "testssl", "httpx_facts", "testssl_facts"} {
		if _, ok := stages[name]; !ok {
			t.Errorf("missing stage %q", name)
		}
	}
	if stages["httpx"].Determinism != manifest.BestEffort {
		t.Errorf("httpx determinism = %q", stages["httpx"].Determinism)
	}
	obsData, err := os.ReadFile(filepath.Join(runDir, "observations.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	obsText := string(obsData)
	for _, want := range []string{
		`"rule":"web.httpx.endpoint"`,
		`"subject":"/ok"`,
		`"rule":"web.testssl.tls"`,
		`"protocols_offered":["TLS1_1","TLS1_2"]`,
	} {
		if !strings.Contains(obsText, want) {
			t.Errorf("observations missing %s:\n%s", want, obsText)
		}
	}
	for _, forbidden := range []string{"VULNERABLE", "CRITICAL", "heartbleed", "severity"} {
		if strings.Contains(obsText, forbidden) {
			t.Errorf("observation leaked verdict language %q:\n%s", forbidden, obsText)
		}
	}
}
