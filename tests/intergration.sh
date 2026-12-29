#!/usr/bin/env bash
# Integration test for M2 (web), M3 (auth), M4 (digest, diff).
set -euo pipefail

NYX=./nyx
DIR=$(mktemp -d)
SERVER_PID=""
cleanup() {
    [ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null || true
    rm -rf "$DIR"
}
trap cleanup EXIT

echo "=== build ==="
go build -o nyx ./cmd/nyx

echo
echo "=== generate cert ==="
openssl req -x509 -newkey rsa:2048 -keyout "$DIR/key.pem" -out "$DIR/cert.pem" \
    -days 1 -nodes -subj "/CN=127.0.0.1" 2>/dev/null

echo
echo "=== start test server ==="
python3 tests/testsrv.py --port 8443 --cert "$DIR/cert.pem" --key "$DIR/key.pem" &
SERVER_PID=$!
sleep 1

echo
echo "=== write configs ==="
cat > "$DIR/scope-web.yaml" <<EOF
assessment_id: "test-web"
authorization_reference: "test"
allowed_hosts: ["127.0.0.1"]
allowed_networks: ["127.0.0.0/8"]
active: false
execute: false
data_policy: local-only
paths: [/api/me, /api/orders]
EOF

cat > "$DIR/scope-auth.yaml" <<EOF
assessment_id: "test-auth"
authorization_reference: "test"
allowed_hosts: ["127.0.0.1"]
allowed_networks: ["127.0.0.0/8"]
active: false
execute: false
data_policy: local-only
identities:
  - name: user
    header: {Authorization: "env:NYX_TEST_TOKEN"}
    check: {url: /api/me, expect_status: 200, expect_body_contains: "user-1"}
paths: [/api/me, /api/orders]
exclude: ["*logout*"]
EOF

cat > "$DIR/profile-web.yaml" <<EOF
target: web
analyze: [headers, cookies, redirects]
limits:
  rate_per_minute: 60
  concurrency: 1
  timeout: 10s
  digest_max_bytes: 1200
  digest_max_parts: 2
EOF

echo
echo "=== M2: anonymous crawl ==="
$NYX run --profile "$DIR/profile-web.yaml" --scope "$DIR/scope-web.yaml" \
    --target https://127.0.0.1:8443 --out "$DIR/run-m2"

echo "--- manifest stages ---"
python3 -c "
import json
m = json.load(open('$DIR/run-m2/manifest.json'))
print('status:', m['status'])
for s in m['stages']:
    print(f\"  {s['kind']:8s} {s['stage']:12s} {s['status']:10s} {s.get('reason','')}\")
"

echo "--- observations count ---"
wc -l "$DIR/run-m2/observations.jsonl"

echo
echo "=== M3: authenticated ==="
export NYX_TEST_TOKEN="Bearer super-secret-token-12345"
$NYX run --profile "$DIR/profile-web.yaml" --scope "$DIR/scope-auth.yaml" \
    --target https://127.0.0.1:8443 --out "$DIR/run-m3"

echo "--- observations (identities) ---"
python3 -c "
import json
for line in open('$DIR/run-m3/observations.jsonl'):
    o = json.loads(line)
    print(f\"  {o['id'][:20]:20s} {o['rule']:24s} {o['identity']:10s} {o['subject']}\")
"

echo
echo "=== secret-leak check ==="
if grep -rq "super-secret-token-12345" "$DIR/run-m3/observations.jsonl" \
        "$DIR/run-m3/digest" "$DIR/run-m3/manifest.json" \
        "$DIR/run-m3/captures.jsonl" 2>/dev/null; then
    echo "FAIL: secret appeared in observations/digest/manifest/captures"
    exit 1
fi
echo "PASS: secret not in observations, digest, manifest, captures"
echo "(note: secret MAY be in artifacts/ — raw bytes, design D-05)"

echo
echo "=== M4: digest ==="
ls "$DIR/run-m3/digest/"
python3 -m json.tool "$DIR/run-m3/digest/001.json"

echo
echo "=== M4: diff m2 -> m3 ==="
$NYX diff "$DIR/run-m2" "$DIR/run-m3"

echo
echo "=== M4: digest with baseline ==="
$NYX digest "$DIR/run-m3" --baseline "$DIR/run-m2"
python3 -m json.tool "$DIR/run-m3/digest/001.json" | head -30

echo
echo "=== M4: local handoff path placeholders ==="
cat > "$DIR/handoffs-local.yaml" <<EOF
handoffs:
  localpaths:
    dir: $DIR
    argv: [sh, -c, 'test -f "\$1" && test -f "\$2" && test -f "\$3" && test -f "\$4"', sh, "{run}/manifest.json", "{observations}", "{manifest}", "{digest}"]
    models: local
EOF
NYX_HANDOFFS="$DIR/handoffs-local.yaml" $NYX handoff localpaths "$DIR/run-m3"
echo "PASS: handoff placeholders resolve to absolute run files"

echo
echo "=== M4.2: external tools with contained fake binaries ==="
mkdir -p "$DIR/bin"
cat > "$DIR/bin/httpx" <<'FAKEHTTPX'
#!/bin/sh
list=""
while [ $# -gt 0 ]; do
    case "$1" in
        -l) list="$2"; shift 2 ;;
        *) shift ;;
    esac
done
python3 - "$list" <<'PY'
import json, sys, urllib.parse
for line in open(sys.argv[1]):
    line = line.strip()
    if not line:
        continue
    u = urllib.parse.urlparse(line)
    path = u.path or "/"
    if u.query:
        path += "?" + u.query
    print(json.dumps({
        "url": line, "path": path, "status_code": 200,
        "content_type": "text/html", "title": "fixture",
        "webserver": "fake", "tech": ["Go"], "failed": False,
    }))
PY
FAKEHTTPX
cat > "$DIR/bin/testssl.sh" <<'FAKETESTSSL'
#!/bin/sh
out=""
while [ $# -gt 0 ]; do
    case "$1" in
        --jsonfile-pretty) out="$2"; shift 2 ;;
        *) shift ;;
    esac
done
[ -n "$out" ] || exit 2
cat > "$out" <<'JSON'
{
  "Invocation": "testssl.sh fake",
  "scanResult": [{
    "targetHost": "127.0.0.1", "ip": "127.0.0.1", "port": "8443", "service": "HTTP",
    "protocols": [
      {"id":"TLS1_2","severity":"OK","finding":"offered"},
      {"id":"TLS1_1","severity":"HIGH","finding":"offered"},
      {"id":"SSLv3","severity":"CRITICAL","finding":"not offered"}
    ],
    "ciphers": [{"id":"cipherlist_STRONG_FS","severity":"OK","finding":"offered"}],
    "serverDefaults": [
      {"id":"cert_keySize","severity":"INFO","finding":"EC 256 bits"},
      {"id":"cert_chain_of_trust","severity":"HIGH","finding":"VULNERABLE"}
    ],
    "vulnerabilities": [{"id":"heartbleed","severity":"CRITICAL","finding":"VULNERABLE"}]
  }]
}
JSON
FAKETESTSSL
chmod +x "$DIR/bin/httpx" "$DIR/bin/testssl.sh"

cat > "$DIR/scope-tools.yaml" <<EOF
assessment_id: "test-tools"
authorization_reference: "test"
allowed_hosts: ["127.0.0.1"]
allowed_networks: ["127.0.0.0/8"]
active: true
execute: false
data_policy: local-only
paths: [/api/me, /api/orders]
EOF
cat > "$DIR/profile-tools.yaml" <<EOF
target: web
analyze: [headers]
tools: [httpx, testssl]
limits:
  rate_per_minute: 6000
  concurrency: 1
  timeout: 5s
  digest_max_bytes: 4000
  digest_max_parts: 3
EOF
PATH="$DIR/bin:$PATH" $NYX run --profile "$DIR/profile-tools.yaml" --scope "$DIR/scope-tools.yaml" \
    --target https://127.0.0.1:8443 --out "$DIR/run-tools"

python3 - "$DIR/run-tools" <<'PY'
import json, sys, pathlib
run = pathlib.Path(sys.argv[1])
m = json.load(open(run / "manifest.json"))
assert m["status"] == "complete", m["status"]
stages = {s["stage"]: s for s in m["stages"]}
for name in ("httpx", "testssl", "httpx_facts", "testssl_facts"):
    assert name in stages, f"missing stage {name}"
    assert stages[name]["status"] == "complete", (name, stages[name])
    assert stages[name].get("auto_added") is True, (name, stages[name])
obs = (run / "observations.jsonl").read_text()
assert '"rule":"web.httpx.endpoint"' in obs
assert '"rule":"web.testssl.tls"' in obs
assert '"protocols_offered":["TLS1_1","TLS1_2"]' in obs
for forbidden in ("VULNERABLE", "CRITICAL", "heartbleed", "severity"):
    assert forbidden not in obs, f"verdict leaked: {forbidden}"
print("PASS: tools produced fact-only observations with auto-added stages")
PY

echo
echo "=== M4.2: additional web and binary fake adapters ==="
cat > "$DIR/bin/fake-nyx-tool.py" <<'FAKETOOLS'
#!/usr/bin/env python3
import json
import os
import sys

tool = os.path.basename(sys.argv[0])
args = sys.argv[1:]

def val(*flags):
    for i, a in enumerate(args):
        for f in flags:
            if a == f and i + 1 < len(args):
                return args[i + 1]
            if a.startswith(f + "="):
                return a.split("=", 1)[1]
    return ""

def write_out(path, body):
    if not path:
        sys.stderr.write(f"{tool}: missing output argument\n")
        sys.exit(2)
    with open(path, "w", encoding="utf-8") as f:
        f.write(body)

def emit(body):
    sys.stdout.write(body)

if tool == "whatweb":
    write_out(val("--log-json"), json.dumps([
        {"target": "https://127.0.0.1:8443/", "http_status": 200,
         "plugins": {"Go": {}, "nginx": {}}},
    ]))
elif tool == "sslyze":
    write_out(val("--json_out"), json.dumps({
        "server_scan_results": [{
            "connectivity_status": "COMPLETED",
            "scan_result": {"commands_results": {
                "tls_1_2_cipher_suites": {"result": {"accepted_cipher_suites": [
                    {"cipher_suite": {"name": "TLS_AES_128_GCM_SHA256"}}
                ]}},
                "certificate_info": {"result": {"certificate_deployments": [{
                    "received_certificate_chain": [
                        {"subject": {"rfc4514_string": "CN=127.0.0.1"}}
                    ]
                }]}},
            }},
        }],
    }))
elif tool == "katana":
    emit(json.dumps({
        "request": {"method": "GET", "endpoint": "https://127.0.0.1:8443/api/me"},
        "response": {"status_code": 200, "content_type": "application/json"},
    }) + "\n")
elif tool == "ffuf":
    write_out(val("-o"), json.dumps({"results": [{
        "input": {"FUZZ": "admin"}, "status": 403, "length": 12,
        "words": 2, "lines": 1, "url": "https://127.0.0.1:8443/admin",
    }]}))
elif tool == "schemathesis":
    write_out(val("--report-junit-path"),
        '<testsuites><testsuite name="s"><testcase classname="API" name="GET /api/me"/></testsuite></testsuites>')
elif tool == "nuclei":
    emit(json.dumps({
        "template-id": "nyx-http-baseline", "matcher-name": "regex",
        "type": "http", "matched-at": "https://127.0.0.1:8443/api/me",
        "severity": "critical", "extracted-results": ["fixture"],
    }) + "\n")
elif tool in ("zap-baseline.py", "zap-baseline"):
    write_out(val("-J"), json.dumps({"site": [{"alerts": [{
        "pluginid": "40018", "alertRef": "40018-1", "name": "SQL Injection",
        "riskcode": "3", "instances": [{
            "uri": "https://127.0.0.1:8443/api/me?id=1", "method": "GET",
            "param": "id", "evidence": "SECRET-EVIDENCE",
        }],
    }]}]}))
elif tool == "wapiti":
    write_out(val("--output"), json.dumps({"vulnerabilities": {
        "SQL Injection": [{"path": "https://127.0.0.1:8443/api/me",
            "method": "GET", "parameter": "id", "info": "VERDICT-INFO", "level": 3}],
    }}))
elif tool == "nmap":
    emit('<nmaprun><host><ports><port protocol="tcp" portid="8443">'
         '<state state="open"/><service name="https" product="fixture" version="1"/>'
         '</port></ports></host></nmaprun>')
elif tool == "capa":
    emit(json.dumps({"rules": {"fixture capability": {"meta": {
        "namespace": "test/ns", "att&ck": [{"id": "T0001"}], "mbc": [{"id": "B0001"}],
    }}}}))
elif tool in ("yr", "yara-x", "yara_x"):
    emit(json.dumps({"version": "0.9", "matches": [{
        "rule": "nyx_elf_binary", "meta": {"author": "nyx"},
        "file": "fixture", "raw_path": "fixture", "tags": ["elf"], "strings": [],
    }]}))
elif tool == "floss":
    emit(json.dumps({"strings": {
        "static_strings": [{"string": "fixture"}],
        "decoded_strings": [{"string": "hidden"}],
        "language_strings": [{"string": "lang"}],
    }}))
elif tool == "gitleaks":
    write_out(val("--report-path"), json.dumps([{
        "RuleID": "fixture-rule", "File": "a.txt", "StartLine": 1, "EndLine": 1,
        "Secret": "SHOULD-NOT-EMIT", "Match": "SHOULD-NOT-EMIT",
    }]))
elif tool == "syft":
    out = val("-o")
    write_out(out.split("=", 1)[1] if "=" in out else "", json.dumps({"artifacts": [{
        "name": "pkg", "version": "1.0", "type": "go-module",
        "purl": "pkg:golang/pkg@1.0", "licenses": [{"spdxExpression": "MIT"}],
    }]}))
elif tool == "grype":
    write_out(val("--file"), json.dumps({"matches": [{
        "vulnerability": {"id": "CVE-2026-0001", "namespace": "fixture",
            "severity": "High", "fix": {"versions": ["1.1"]}},
        "artifact": {"name": "pkg", "version": "1.0", "type": "go-module",
            "purl": "pkg:golang/pkg@1.0"},
    }]}))
elif tool == "osv-scanner":
    write_out(val("--output-file"), json.dumps({"results": [{
        "source": {"path": "fixture"},
        "packages": [{"package": {"name": "pkg", "version": "1.0", "ecosystem": "Go"},
            "vulnerabilities": [{"id": "GHSA-1", "aliases": ["CVE-2026-1"]}]}],
    }]}))
elif tool == "strace":
    write_out(val("-o"), "% time     seconds  usecs/call     calls    errors syscall\n"
        "------ ----------- ----------- --------- --------- ----------------\n"
        " 50.00    0.0001          10        12         2 read\n"
        "------ ----------- ----------- --------- --------- ----------------\n"
        "100.00    0.0002                    12         2 total\n")
elif tool == "frida-trace":
    write_out(val("-o"), "open()\nconnect()\nopen()\n")
else:
    sys.stderr.write(f"unexpected fake tool: {tool}\n")
    sys.exit(2)
FAKETOOLS
chmod +x "$DIR/bin/fake-nyx-tool.py"
for name in whatweb sslyze katana ffuf schemathesis nuclei zap-baseline.py \
        wapiti nmap capa yr floss gitleaks syft grype osv-scanner strace frida-trace; do
    ln -sf fake-nyx-tool.py "$DIR/bin/$name"
done

cat > "$DIR/profile-tools-web.yaml" <<EOF
target: web
analyze: [headers]
tools: [whatweb, sslyze, katana, ffuf, schemathesis, nuclei, zap, wapiti, nmap]
limits:
  rate_per_minute: 6000
  concurrency: 1
  timeout: 5s
  digest_max_bytes: 8000
  digest_max_parts: 4
EOF
PATH="$DIR/bin:$PATH" $NYX run --profile "$DIR/profile-tools-web.yaml" --scope "$DIR/scope-tools.yaml" \
    --target https://127.0.0.1:8443 --out "$DIR/run-tools-web"

python3 - "$DIR/run-tools-web" <<'PY'
import json, sys, pathlib
run = pathlib.Path(sys.argv[1])
m = json.load(open(run / "manifest.json"))
assert m["status"] == "complete", m["status"]
stages = {s["stage"]: s for s in m["stages"]}
for name in ("whatweb", "sslyze", "katana", "ffuf", "schemathesis", "nuclei", "zap", "wapiti", "nmap"):
    for stage in (name, name.replace("-", "_") + "_facts"):
        assert stage in stages, f"missing stage {stage}"
        assert stages[stage]["status"] == "complete", (stage, stages[stage])
    assert stages[name].get("auto_added") is True, (name, stages[name])
obs = (run / "observations.jsonl").read_text()
for rule in ("web.whatweb.fingerprint", "web.sslyze.tls", "web.katana.endpoint",
             "web.ffuf.match", "api.schemathesis.case", "web.nuclei.match",
             "web.zap.alert", "web.wapiti.result", "net.nmap.port"):
    assert f'"rule":"{rule}"' in obs, f"missing observation rule {rule}"
for forbidden in ("SECRET-EVIDENCE", "VERDICT-INFO", "riskcode", "severity", "critical"):
    assert forbidden not in obs, f"verdict/secret leaked: {forbidden}"
print("PASS: additional web tool adapters produced fact-only observations")
PY

cat > "$DIR/scope-local.yaml" <<EOF
assessment_id: "test-local"
authorization_reference: "test"
active: false
execute: false
data_policy: local-only
EOF
cat > "$DIR/profile-local.yaml" <<EOF
target: elf
analyze: [identify]
tools: [capa, yara-x, floss, gitleaks, syft, grype, osv-scanner]
limits:
  rate_per_minute: 60
  concurrency: 1
  timeout: 5s
  digest_max_bytes: 8000
  digest_max_parts: 4
EOF
PATH="$DIR/bin:$PATH" $NYX run --profile "$DIR/profile-local.yaml" --scope "$DIR/scope-local.yaml" \
    --target ./nyx --out "$DIR/run-local"

python3 - "$DIR/run-local" <<'PY'
import json, sys, pathlib
run = pathlib.Path(sys.argv[1])
m = json.load(open(run / "manifest.json"))
assert m["status"] == "complete", m["status"]
assert m["target"]["kind"] == "elf"
stages = {s["stage"]: s for s in m["stages"]}
for name, fact in (("capa", "capa_facts"), ("yara-x", "yara_x_facts"),
                   ("floss", "floss_facts"), ("gitleaks", "gitleaks_facts"),
                   ("syft", "syft_facts"), ("grype", "grype_facts"),
                   ("osv-scanner", "osv_scanner_facts")):
    for stage in (name, fact):
        assert stage in stages, f"missing stage {stage}"
        assert stages[stage]["status"] == "complete", (stage, stages[stage])
assert stages["ingest"]["status"] == "complete"
obs = (run / "observations.jsonl").read_text()
for rule in ("binary.capa.capability", "binary.yara.match", "binary.floss.strings",
             "source.gitleaks.finding", "dep.syft.package",
             "dep.grype.vulnerability", "dep.osv.vulnerability"):
    assert f'"rule":"{rule}"' in obs, f"missing observation rule {rule}"
for forbidden in ("SHOULD-NOT-EMIT", "severity", "High"):
    assert forbidden not in obs, f"secret/verdict leaked: {forbidden}"
print("PASS: local binary/source/dependency adapters produced fact-only observations")
PY

cat > "$DIR/scope-dynamic.yaml" <<EOF
assessment_id: "test-dynamic"
authorization_reference: "test"
active: false
execute: true
data_policy: local-only
EOF
cat > "$DIR/profile-dynamic.yaml" <<EOF
target: elf
analyze: [identify]
tools: [strace, frida]
limits:
  rate_per_minute: 60
  concurrency: 1
  timeout: 5s
  digest_max_bytes: 8000
  digest_max_parts: 4
EOF
PATH="$DIR/bin:$PATH" $NYX run --profile "$DIR/profile-dynamic.yaml" --scope "$DIR/scope-dynamic.yaml" \
    --target ./nyx --out "$DIR/run-dynamic"

python3 - "$DIR/run-dynamic" <<'PY'
import json, sys, pathlib
run = pathlib.Path(sys.argv[1])
m = json.load(open(run / "manifest.json"))
assert m["status"] == "complete", m["status"]
stages = {s["stage"]: s for s in m["stages"]}
for name in ("strace", "strace_facts", "frida", "frida_facts"):
    assert name in stages, f"missing stage {name}"
    assert stages[name]["status"] == "complete", (name, stages[name])
obs = (run / "observations.jsonl").read_text()
for rule in ("dynamic.strace.syscalls", "dynamic.frida.events"):
    assert f'"rule":"{rule}"' in obs, f"missing observation rule {rule}"
print("PASS: dynamic adapters honored execute: true and produced fact-only observations")
PY

echo
echo "=== M4: handoff refusal under local-only ==="
cat > "$DIR/handoffs.yaml" <<EOF
handoffs:
  cloudtest:
    dir: $DIR
    argv: [echo, "{digest}"]
    models: cloud
EOF
NYX_HANDOFFS="$DIR/handoffs.yaml" $NYX handoff cloudtest "$DIR/run-m3" 2>&1 && {
    echo "FAIL: cloud handoff should have been refused"
    exit 1
} || echo "PASS: cloud handoff refused under local-only"

echo
echo "=== all checks done ==="
echo "--- dedupe check ---"
if [ "$(awk -F'"' '{print $4}' "$DIR/run-m3/observations.jsonl" | sort | uniq -d)" != "" ]; then
    echo "FAIL: duplicate observation IDs"
    exit 1
fi
echo "PASS: no duplicate IDs in observations.jsonl"
