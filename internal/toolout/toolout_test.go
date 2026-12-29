package toolout

import (
	"strings"
	"testing"
)

func TestParseWebToolOutputs(t *testing.T) {
	rows, err := ParseWhatWeb([]byte(`[{"target":"https://127.0.0.1/a","http_status":200,"plugins":{"nginx":{},"Go":{}}}]`))
	if err != nil || len(rows) != 1 || rows[0].Status != 200 || strings.Join(rows[0].Plugins, ",") != "Go,nginx" {
		t.Fatalf("whatweb = %+v, %v", rows, err)
	}

	tls, err := ParseSSLyze([]byte(`{
	  "server_scan_results":[{
	    "connectivity_status":"COMPLETED",
	    "scan_result":{"commands_results":{
	      "tls_1_2_cipher_suites":{"result":{"accepted_cipher_suites":[
	        {"cipher_suite":{"name":"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"}},
	        {"cipher_suite":{"name":"TLS_AES_128_GCM_SHA256"}}
	      ]}},
	      "certificate_info":{"result":{"certificate_deployments":[{
	        "received_certificate_chain":[{"subject":{"rfc4514_string":"CN=localhost"},"serial_number":"01"}]
	      }]}}
	    }}
	  }]
	}`))
	if err != nil || tls.Connectivity != "COMPLETED" || len(tls.Protocols) != 1 || tls.Protocols[0] != "TLSv1.2" || len(tls.Ciphers) != 2 || tls.Certificate["subject"] != "CN=localhost" {
		t.Fatalf("sslyze = %+v, %v", tls, err)
	}

	kat, err := ParseKatana([]byte(`{"url":"https://127.0.0.1/a?x=1","request":{"method":"GET"},"response":{"status_code":200,"content_type":"text/html"}}` + "\n"))
	if err != nil || len(kat) != 1 || kat[0].Path != "/a?x=1" || kat[0].Method != "GET" {
		t.Fatalf("katana = %+v, %v", kat, err)
	}
	kat, err = ParseKatana([]byte(`{"request":{"endpoint":"https://127.0.0.1/next","method":"POST"},"status_code":204,"content_type":"application/json"}` + "\n"))
	if err != nil || len(kat) != 1 || kat[0].Path != "/next" || kat[0].Method != "POST" || kat[0].StatusCode != 204 || kat[0].ContentType != "application/json" {
		t.Fatalf("katana flat = %+v, %v", kat, err)
	}

	ff, err := ParseFFUF([]byte(`{"results":[{"input":{"FUZZ":"admin"},"status":403,"length":12,"words":2,"lines":1,"url":"https://127.0.0.1/admin"}]}`))
	if err != nil || len(ff) != 1 || ff[0].Path != "/admin" || ff[0].StatusCode != 403 {
		t.Fatalf("ffuf = %+v, %v", ff, err)
	}

	cases, err := ParseSchemathesis([]byte(`<testsuites><testsuite name="s"><testcase classname="API" name="GET /ok"/><testcase classname="API" name="POST /bad"><failure message="boom">secret</failure></testcase></testsuite></testsuites>`))
	if err != nil || len(cases) != 2 || cases[0].Outcome != "passed" || cases[1].Outcome != "failed" {
		t.Fatalf("schemathesis = %+v, %v", cases, err)
	}

	nuc, err := ParseNuclei([]byte(`{"template-id":"nyx-http-baseline","matcher-name":"regex","type":"http","matched-at":"https://127.0.0.1/ok","extracted-results":["b","a"]}` + "\n"))
	if err != nil || len(nuc) != 1 || nuc[0].Path != "/ok" || strings.Join(nuc[0].Extracted, ",") != "a,b" {
		t.Fatalf("nuclei = %+v, %v", nuc, err)
	}

	zap, err := ParseZAP([]byte(`{"site":[{"alerts":[{"pluginid":"40018","alertRef":"40018-1","name":"SQL Injection","riskcode":"3","instances":[{"uri":"https://127.0.0.1/q?id=1","method":"GET","param":"id","evidence":"secret"}]}]}]}`))
	if err != nil || len(zap) != 1 || zap[0].Path != "/q?id=1" || zap[0].PluginID != "40018" {
		t.Fatalf("zap = %+v, %v", zap, err)
	}

	wap, err := ParseWapiti([]byte(`{"vulnerabilities":{"SQL Injection":[{"path":"https://127.0.0.1/q","method":"GET","parameter":"id","info":"secret","level":3}]}}`))
	if err != nil || len(wap) != 1 || wap[0].Category != "SQL Injection" || wap[0].Path != "/q" {
		t.Fatalf("wapiti = %+v, %v", wap, err)
	}

	nmap, err := ParseNmap([]byte(`<nmaprun><host><ports><port protocol="tcp" portid="443"><state state="open"/><service name="https" product="nginx" version="1.2"/></port></ports></host></nmaprun>`))
	if err != nil || len(nmap) != 1 || nmap[0].PortID != 443 || nmap[0].Service != "https" {
		t.Fatalf("nmap = %+v, %v", nmap, err)
	}
}

func TestParseLocalToolOutputs(t *testing.T) {
	capa, err := ParseCapa([]byte(`{"rules":{"create process":{"meta":{"namespace":"host-interaction/process/create","attack":["T1059"],"mbc":["B0001"]}}}}`))
	if err != nil || len(capa) != 1 || capa[0].Name != "create process" || capa[0].Attack[0] != "T1059" {
		t.Fatalf("capa = %+v, %v", capa, err)
	}
	capa, err = ParseCapa([]byte(`{"rules":{"fixture":{"meta":{"namespace":"ns","att&ck":[{"id":"T1059","tactic":"execution"}],"mbc":[{"id":"B0001"}]}}}}`))
	if err != nil || len(capa) != 1 || capa[0].Name != "fixture" || strings.Join(capa[0].Attack, ",") != "T1059" || strings.Join(capa[0].MBC, ",") != "B0001" {
		t.Fatalf("capa att&ck = %+v, %v", capa, err)
	}

	yr, err := ParseYaraX([]byte(`[{"rule_id":"nyx_pe_binary","namespace":"default","tags":["a"]},{"rule_id":"nyx_pe_binary","namespace":"default","tags":["b"]}]`))
	if err != nil || len(yr) != 1 || strings.Join(yr[0].Tags, ",") != "a,b" {
		t.Fatalf("yara = %+v, %v", yr, err)
	}
	yr, err = ParseYaraX([]byte(`{"version":"0.9","matches":[{"rule":"nyx_elf_binary","meta":{"author":"nyx"},"file":"x","raw_path":"/tmp/x","tags":["elf","pe"],"strings":[]},{"rule":"nyx_elf_binary","file":"y","tags":["elf"]}]}`))
	if err != nil || len(yr) != 1 || yr[0].RuleID != "nyx_elf_binary" || strings.Join(yr[0].Tags, ",") != "elf,pe" {
		t.Fatalf("yara wrapper = %+v, %v", yr, err)
	}

	fl, err := ParseFLOSS([]byte(`{"strings":{"static":[{"string":"b"},{"string":"a"},{"string":"a"}],"decoded":[]}}`))
	if err != nil || len(fl) != 2 || fl[0].Name != "decoded" || fl[1].Count != 2 || strings.Join(fl[1].Strings, ",") != "a,b" {
		t.Fatalf("floss = %+v, %v", fl, err)
	}
	fl, err = ParseFLOSS([]byte(`{"strings":{"static_strings":[{"string":"hello"}],"stack_strings":[{"string":"stack"}],"tight_strings":[{"string":"tight"}],"decoded_strings":[{"string":"decoded"}],"language_strings":[{"string":"lang"}],"language_strings_missed":[{"string":"missed"}]}}`))
	if err != nil || len(fl) != 6 || fl[0].Name != "decoded" || fl[1].Name != "language" || fl[2].Name != "language_missed" || fl[3].Name != "stack" || fl[4].Name != "static" || fl[5].Name != "tight" {
		t.Fatalf("floss real = %+v, %v", fl, err)
	}

	gl, err := ParseGitleaks([]byte(`[{"RuleID":"generic-api-key","File":"src/a.go","StartLine":3,"EndLine":3,"Secret":"do-not-emit","Match":"do-not-emit","Tags":["key"]}]`))
	if err != nil || len(gl) != 1 || gl[0].RuleID != "generic-api-key" || gl[0].Index != 1 {
		t.Fatalf("gitleaks = %+v, %v", gl, err)
	}

	sy, err := ParseSyft([]byte(`{"artifacts":[{"name":"openssl","version":"3.0","type":"deb","purl":"pkg:deb/debian/openssl@3.0","licenses":[{"spdxExpression":"Apache-2.0"}]}]}`))
	if err != nil || len(sy) != 1 || sy[0].PURL == "" || sy[0].Licenses[0] != "Apache-2.0" {
		t.Fatalf("syft = %+v, %v", sy, err)
	}

	gr, err := ParseGrype([]byte(`{"matches":[{"vulnerability":{"id":"CVE-2026-0001","namespace":"debian:12","severity":"High","fix":{"versions":["1.2"]}},"artifact":{"name":"openssl","version":"3.0","type":"deb","purl":"pkg:deb/debian/openssl@3.0"}}]}`))
	if err != nil || len(gr) != 1 || gr[0].VulnerabilityID != "CVE-2026-0001" || gr[0].FixVersions[0] != "1.2" {
		t.Fatalf("grype = %+v, %v", gr, err)
	}

	osv, err := ParseOSV([]byte(`{"results":[{"source":{"path":"/tmp/x"},"packages":[{"package":{"name":"pkg","version":"1.0","ecosystem":"Go"},"vulnerabilities":[{"id":"GHSA-1","aliases":["CVE-2026-1"],"severity":[{"score":"9.8"}]}]}]}]}`))
	if err != nil || len(osv) != 1 || osv[0].ID != "GHSA-1" || osv[0].Aliases[0] != "CVE-2026-1" {
		t.Fatalf("osv = %+v, %v", osv, err)
	}
}

func TestParseDynamicToolOutputs(t *testing.T) {
	st, err := ParseStrace([]byte(`% time     seconds  usecs/call     calls    errors syscall
------ ----------- ----------- --------- --------- ----------------
 50.00    0.000100          10        12         2 read
 50.00    0.000100          20         3           write
------ ----------- ----------- --------- --------- ----------------
100.00    0.000200                    15         2 total
`))
	if err != nil || len(st) != 2 || st[0].Name != "read" || st[0].Calls != 12 || st[0].Errors != 2 || st[1].Name != "write" || st[1].Errors != 0 {
		t.Fatalf("strace = %+v, %v", st, err)
	}

	fr, err := ParseFrida([]byte("open()\nread()\nopen()\n"))
	if err != nil || len(fr) != 2 || fr[0].Name != "open" || fr[0].Count != 2 || fr[1].Name != "read" {
		t.Fatalf("frida = %+v, %v", fr, err)
	}
}
