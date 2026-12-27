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
