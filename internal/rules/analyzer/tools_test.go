package analyzer_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"nyx/internal/artifact"
	"nyx/internal/capture"
	"nyx/internal/obs"
	"nyx/internal/rules/analyzer"
)

func TestHTTPXAnalyzerEmitsFactOnlyObservations(t *testing.T) {
	dir := t.TempDir()
	store := artifact.New(dir)
	raw := []byte(
		`{"url":"https://127.0.0.1/a?x=1","path":"/a?x=1","status_code":200,"content_type":"text/html","title":"Home","webserver":"nginx","tech":["Go","HTTP"],"failed":false}` + "\n\n" +
			`{"url":"https://127.0.0.1/b","path":"/b","status_code":0,"failed":true,"error":"timeout"}` + "\n")
	sha, err := store.Write(raw)
	if err != nil {
		t.Fatal(err)
	}
	in := testArtifacts{store: store, records: map[string]*capture.Record{
		"httpx": {Stage: "httpx", Artifacts: []string{sha}},
	}}
	var got []obs.Observation
	if err := (analyzer.HTTPX{}).Analyze(context.Background(), in, func(o obs.Observation) error {
		got = append(got, o)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d observations, want 2", len(got))
	}
	if got[0].Rule != "web.httpx.endpoint" || got[0].Subject != "/a?x=1" || got[0].Identity != "anonymous" {
		t.Fatalf("unexpected first observation: %+v", got[0])
	}
	if got[0].Evidence[0].Artifact != "sha256:"+sha || got[0].Evidence[0].Locator != "jsonl:1" {
		t.Fatalf("unexpected evidence: %+v", got[0].Evidence)
	}
	v0 := got[0].Value.(map[string]any)
	if v0["status_code"] != 200 || v0["title"] != "Home" || v0["webserver"] != "nginx" {
		t.Fatalf("unexpected first value: %#v", v0)
	}
	if got[1].Subject != "/b" || got[1].Evidence[0].Locator != "jsonl:3" {
		t.Fatalf("unexpected second observation: %+v", got[1])
	}
	v1 := got[1].Value.(map[string]any)
	if v1["failed"] != true || v1["error"] != "timeout" {
		t.Fatalf("unexpected second value: %#v", v1)
	}
}

func TestTestSSLAnalyzerDropsVerdictLanguage(t *testing.T) {
	dir := t.TempDir()
	store := artifact.New(dir)
	raw := []byte(`{
  "Invocation": "testssl.sh fixture",
  "scanResult": [{
    "targetHost": "127.0.0.1",
    "ip": "127.0.0.1",
    "port": "443",
    "service": "HTTP",
    "protocols": [
      {"id":"TLS1_2","severity":"OK","cve":"","cwe":"","hint":"","finding":"offered"},
      {"id":"SSLv2","severity":"CRITICAL","cve":"CVE-2015-0000","cwe":"CWE-000","hint":"hint","finding":"offered"},
      {"id":"TLS1_3","severity":"INFO","finding":"not offered"},
      {"id":"TLS1_1","severity":"HIGH","finding":"offered"},
      {"id":"unknown","severity":"INFO","finding":"offered"}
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
  }]
}`)
	sha, err := store.Write(raw)
	if err != nil {
		t.Fatal(err)
	}
	in := testArtifacts{store: store, records: map[string]*capture.Record{
		"testssl": {Stage: "testssl", Artifacts: []string{sha}},
	}}
	var got []obs.Observation
	if err := (analyzer.TestSSL{}).Analyze(context.Background(), in, func(o obs.Observation) error {
		got = append(got, o)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("got %d observations, want 1", len(got))
	}
	o := got[0]
	if o.Rule != "web.testssl.tls" || o.Subject != "/" || o.Identity != "anonymous" {
		t.Fatalf("unexpected observation: %+v", o)
	}
	if o.Evidence[0].Artifact != "sha256:"+sha || o.Evidence[0].Locator != "json:scanResult[0]" {
		t.Fatalf("unexpected evidence: %+v", o.Evidence)
	}
	v := o.Value.(map[string]any)
	if v["service"] != "HTTP" {
		t.Fatalf("service = %#v", v["service"])
	}
	protos := v["protocols_offered"].([]string)
	if strings.Join(protos, ",") != "SSLv2,TLS1_1,TLS1_2" {
		t.Fatalf("protocols_offered = %v", protos)
	}
	ciphers := v["ciphers_offered"].([]string)
	if strings.Join(ciphers, ",") != "cipherlist_STRONG_FS" {
		t.Fatalf("ciphers_offered = %v", ciphers)
	}
	cert := v["certificate"].(map[string]any)
	if cert["cert_keySize"] != "EC 256 bits" || cert["cert_notAfter"] != "2030-01-01 00:00 UTC" || len(cert) != 2 {
		t.Fatalf("certificate facts = %#v", cert)
	}
	b, err := json.Marshal(o.Value)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"severity", "finding", "VULNERABLE", "CRITICAL", "CVE-", "heartbleed", "self-signed"} {
		if strings.Contains(string(b), forbidden) {
			t.Errorf("verdict language %q leaked into observation value: %s", forbidden, b)
		}
	}
}

func TestToolAnalyzersRejectMalformedInput(t *testing.T) {
	dir := t.TempDir()
	store := artifact.New(dir)
	sha, err := store.Write([]byte("not-json\n"))
	if err != nil {
		t.Fatal(err)
	}
	in := testArtifacts{store: store, records: map[string]*capture.Record{
		"httpx":   {Stage: "httpx", Artifacts: []string{sha}},
		"testssl": {Stage: "testssl", Artifacts: []string{sha}},
	}}
	if err := (analyzer.HTTPX{}).Analyze(context.Background(), in, func(obs.Observation) error { return nil }); err == nil {
		t.Error("httpx analyzer accepted malformed JSONL")
	}
	if err := (analyzer.TestSSL{}).Analyze(context.Background(), in, func(obs.Observation) error { return nil }); err == nil {
		t.Error("testssl analyzer accepted malformed JSON")
	}
}
