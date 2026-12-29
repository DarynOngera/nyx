package analyzer_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"nyx/internal/analyze"
	"nyx/internal/artifact"
	"nyx/internal/capture"
	"nyx/internal/obs"
	"nyx/internal/rules/analyzer"
)

func runToolAnalyzer(t *testing.T, a analyze.Analyzer, stage string, raw []byte) ([]obs.Observation, string) {
	t.Helper()
	store := artifact.New(t.TempDir())
	sha, err := store.Write(raw)
	if err != nil {
		t.Fatal(err)
	}
	in := testArtifacts{store: store, records: map[string]*capture.Record{
		stage: {Stage: stage, Artifacts: []string{sha}},
	}}
	var got []obs.Observation
	if err := a.Analyze(context.Background(), in, func(o obs.Observation) error {
		got = append(got, o)
		return nil
	}); err != nil {
		t.Fatalf("%s: %v", stage, err)
	}
	b, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	return got, string(b)
}

func TestWebExtraAnalyzersFactOnly(t *testing.T) {
	cases := []struct {
		name   string
		a      analyze.Analyzer
		stage  string
		raw    string
		rule   string
		forbid []string
	}{
		{
			name: "whatweb", a: analyzer.WhatWeb{}, stage: "whatweb", rule: "web.whatweb.fingerprint",
			raw:    `[{"target":"https://127.0.0.1/a","http_status":200,"plugins":{"Go":{},"nginx":{}}}]`,
			forbid: []string{"secret-token"},
		},
		{
			name: "sslyze", a: analyzer.SSLyze{}, stage: "sslyze", rule: "web.sslyze.tls",
			raw:    `{"server_scan_results":[{"connectivity_status":"COMPLETED","scan_result":{"commands_results":{"tls_1_2_cipher_suites":{"result":{"accepted_cipher_suites":[{"cipher_suite":{"name":"TLS_AES"}}]}},"certificate_info":{"result":{"certificate_deployments":[{"received_certificate_chain":[{"subject":{"rfc4514_string":"CN=localhost"},"is_certificate_chain_trusted":false,"verification_error":"VERDICT"}]}]}}}}}]}`,
			forbid: []string{"is_certificate_chain_trusted", "verification_error", "VERDICT"},
		},
		{
			name: "katana", a: analyzer.Katana{}, stage: "katana", rule: "web.katana.endpoint",
			raw: `{"url":"https://127.0.0.1/a?x=1","request":{"method":"GET"},"response":{"status_code":200,"content_type":"text/html"}}` + "\n",
		},
		{
			name: "ffuf", a: analyzer.FFUF{}, stage: "ffuf", rule: "web.ffuf.match",
			raw: `{"results":[{"input":{"FUZZ":"admin"},"status":403,"length":12,"words":2,"lines":1,"url":"https://127.0.0.1/admin"}]}`,
		},
		{
			name: "schemathesis", a: analyzer.Schemathesis{}, stage: "schemathesis", rule: "api.schemathesis.case",
			raw:    `<testsuites><testsuite><testcase classname="API" name="GET /ok"/><testcase classname="API" name="POST /bad"><failure message="SECRET-VERDICT">details</failure></testcase></testsuite></testsuites>`,
			forbid: []string{"SECRET-VERDICT", "details"},
		},
		{
			name: "nuclei", a: analyzer.Nuclei{}, stage: "nuclei", rule: "web.nuclei.match",
			raw:    `{"template-id":"nyx-http-baseline","matcher-name":"regex","type":"http","matched-at":"https://127.0.0.1/ok","severity":"critical","extracted-results":["b","a"]}` + "\n",
			forbid: []string{"severity", "critical"},
		},
		{
			name: "zap", a: analyzer.ZAP{}, stage: "zap", rule: "web.zap.alert",
			raw:    `{"site":[{"alerts":[{"pluginid":"40018","alertRef":"40018-1","name":"SQL Injection","riskcode":"3","confidence":"2","instances":[{"uri":"https://127.0.0.1/q?id=1","method":"GET","param":"id","evidence":"SECRET-EVIDENCE","attack":"x"}]}]}]}`,
			forbid: []string{"riskcode", "confidence", "SECRET-EVIDENCE", "attack"},
		},
		{
			name: "wapiti", a: analyzer.Wapiti{}, stage: "wapiti", rule: "web.wapiti.result",
			raw:    `{"vulnerabilities":{"SQL Injection":[{"path":"https://127.0.0.1/q","method":"GET","parameter":"id","info":"VERDICT-INFO","level":3,"curl_command":"SECRET-CURL"}]}}`,
			forbid: []string{"VERDICT-INFO", "SECRET-CURL", "level", "curl_command"},
		},
		{
			name: "nmap", a: analyzer.Nmap{}, stage: "nmap", rule: "net.nmap.port",
			raw: `<nmaprun><host><ports><port protocol="tcp" portid="443"><state state="open"/><service name="https" product="nginx" version="1.2"/></port></ports></host></nmaprun>`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, text := runToolAnalyzer(t, tc.a, tc.stage, []byte(tc.raw))
			if len(got) == 0 {
				t.Fatal("no observations")
			}
			found := false
			for _, o := range got {
				if o.Rule == tc.rule {
					found = true
				}
				if len(o.Evidence) == 0 || o.Identity != "anonymous" || o.Trust != "target-derived" {
					t.Errorf("bad observation metadata: %+v", o)
				}
			}
			if !found {
				t.Errorf("rule %q not emitted; got %s", tc.rule, text)
			}
			for _, bad := range tc.forbid {
				if strings.Contains(text, bad) {
					t.Errorf("forbidden data %q leaked: %s", bad, text)
				}
			}
		})
	}
}

func TestIdentifyReadsOnlyIngestArtifact(t *testing.T) {
	store := artifact.New(t.TempDir())
	ingestSha, err := store.Write([]byte("\x7fELF\x02rest"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Write([]byte("unrelated tool artifact")); err != nil {
		t.Fatal(err)
	}
	in := testArtifacts{store: store, records: map[string]*capture.Record{
		"ingest": {Stage: "ingest", Artifacts: []string{ingestSha}},
		"capa":   {Stage: "capa", Artifacts: []string{strings.Repeat("a", 64)}},
	}}
	var got []obs.Observation
	if err := (analyzer.Identify{}).Analyze(context.Background(), in, func(o obs.Observation) error {
		got = append(got, o)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Value != "elf 64-bit" {
		t.Fatalf("identify = %+v", got)
	}
	if len(got[0].Evidence) != 1 || got[0].Evidence[0].Artifact != "sha256:"+ingestSha {
		t.Fatalf("identify evidence = %+v", got[0].Evidence)
	}
}

func TestLocalAndDynamicAnalyzersFactOnly(t *testing.T) {
	cases := []struct {
		name   string
		a      analyze.Analyzer
		stage  string
		raw    string
		rule   string
		forbid []string
	}{
		{
			name: "capa", a: analyzer.Capa{}, stage: "capa", rule: "binary.capa.capability",
			raw: `{"rules":{"create process":{"meta":{"namespace":"host-interaction/process","attack":["T1059"],"mbc":["B0001"]}}}}`,
		},
		{
			name: "yara-x", a: analyzer.YaraX{}, stage: "yara-x", rule: "binary.yara.match",
			raw: `[{"rule_id":"nyx_pe_binary","namespace":"default","tags":["pe"]}]`,
		},
		{
			name: "floss", a: analyzer.FLOSS{}, stage: "floss", rule: "binary.floss.strings",
			raw: `{"strings":{"static":[{"string":"hello"},{"string":"world"}]}}`,
		},
		{
			name: "gitleaks", a: analyzer.Gitleaks{}, stage: "gitleaks", rule: "source.gitleaks.finding",
			raw:    `[{"RuleID":"generic-api-key","File":"src/a.go","StartLine":3,"EndLine":3,"Secret":"SuperSecretValue","Match":"SuperSecretValue","Description":"VERDICT"}]`,
			forbid: []string{"SuperSecretValue", "VERDICT", "Description"},
		},
		{
			name: "syft", a: analyzer.Syft{}, stage: "syft", rule: "dep.syft.package",
			raw: `{"artifacts":[{"name":"openssl","version":"3.0","type":"deb","purl":"pkg:deb/debian/openssl@3.0","licenses":[{"spdxExpression":"Apache-2.0"}]}]}`,
		},
		{
			name: "grype", a: analyzer.Grype{}, stage: "grype", rule: "dep.grype.vulnerability",
			raw:    `{"matches":[{"vulnerability":{"id":"CVE-2026-0001","namespace":"debian:12","severity":"High","description":"VERDICT","fix":{"versions":["1.2"]}},"artifact":{"name":"openssl","version":"3.0","type":"deb","purl":"pkg:deb/debian/openssl@3.0"}}]}`,
			forbid: []string{"severity", "VERDICT", "description"},
		},
		{
			name: "osv", a: analyzer.OSVScanner{}, stage: "osv-scanner", rule: "dep.osv.vulnerability",
			raw:    `{"results":[{"source":{"path":"/tmp/x"},"packages":[{"package":{"name":"pkg","version":"1.0","ecosystem":"Go"},"vulnerabilities":[{"id":"GHSA-1","aliases":["CVE-2026-1"],"summary":"VERDICT","severity":[{"score":"9.8"}]}]}]}]}`,
			forbid: []string{"VERDICT", "severity", "9.8", "summary"},
		},
		{
			name: "strace", a: analyzer.Strace{}, stage: "strace", rule: "dynamic.strace.syscalls",
			raw: "% time     seconds  usecs/call     calls    errors syscall\n------ ----------- ----------- --------- --------- ----------------\n 50.00 0.0001 10 12 2 read\n------ ----------- ----------- --------- --------- ----------------\n100.00 0.0002 15 2 total\n",
		},
		{
			name: "frida", a: analyzer.Frida{}, stage: "frida", rule: "dynamic.frida.events",
			raw: "open()\nread()\nopen()\n",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, text := runToolAnalyzer(t, tc.a, tc.stage, []byte(tc.raw))
			if len(got) == 0 {
				t.Fatal("no observations")
			}
			found := false
			for _, o := range got {
				if o.Rule == tc.rule {
					found = true
				}
				if len(o.Evidence) == 0 || o.Identity != "anonymous" || o.Trust != "target-derived" {
					t.Errorf("bad observation metadata: %+v", o)
				}
			}
			if !found {
				t.Errorf("rule %q not emitted; got %s", tc.rule, text)
			}
			for _, bad := range tc.forbid {
				if strings.Contains(text, bad) {
					t.Errorf("forbidden data %q leaked: %s", bad, text)
				}
			}
		})
	}
}
