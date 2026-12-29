# External tool adapters

External tools are opt-in pentest adapters that produce machine-readable facts.
They are not part of the core analyzer path and are never invoked unless a
profile lists them under `tools`. Milestone 4.2 implements the requested web,
binary, source/dependency and dynamic adapters described below.

> Raw tool output is stored as hashed artifacts and can contain credentials and
> target data. D-05 (no redaction) applies to every run directory.

## Enabling adapters

Add tool names to a profile and satisfy the gates required by those tools.
Web scanners need `target: web` and `active: true`:

```yaml
# profile.yaml
target: web
analyze: [headers, cookies]
tools: [httpx, testssl, whatweb, sslyze]
limits:
  rate_per_minute: 30
  concurrency: 2
  timeout: 10s
```

```yaml
# scope.yaml
active: true
```

Binary, source and dependency adapters need an `elf` or `pe` target. Dynamic
adapters additionally need `execute: true` and a disposable VM:

```yaml
target: elf
analyze: [identify]
tools: [capa, yara-x, floss, gitleaks, syft, grype, osv-scanner]
```

```yaml
assessment_id: "binary-001"
authorization_reference: "ticket-1234"
execute: false
data_policy: local-only
```

Rules enforced before a run directory is created or any traffic is sent:

- tool names must be known, non-empty and unique (aliases that resolve to the
  same canonical tool are also duplicates);
- web tool adapters require `target: web`;
- `testssl` and `sslyze` require an `https` origin;
- each web tool requires `active: true`;
- `strace` and `frida` require `execute: true`;
- local adapters require `target: elf` or `target: pe`;
- selecting a tool auto-adds its capture stage and fact analyzer (and local
  capture dependencies such as `ingest`), and marks auto-added stages in the
  manifest;
- tool fact analyzers (for example `httpx_facts`, `capa_facts`,
  `osv_scanner_facts`) are rejected if their owning tool is not selected;
- selecting a tool never adds credentials or arbitrary command arguments from a
  handoff or target.

Canonical names and aliases:

| Canonical | Accepted aliases |
| --- | --- |
| `testssl` | `testssl.sh` |
| `zap` | `zap-baseline`, `zap_baseline`, `zaproxy` |
| `yara-x` | `yara_x`, `yara` |
| `osv-scanner` | `osv_scanner`, `osvscanner` |

Tool executables are resolved from the invoking process `PATH` before
containment. Missing executables are reported on the capture stage; dependent
analyzers are skipped and the run is incomplete.

## How an adapter runs and is contained

Every external tool runs through `internal/toolrun`:

1. **Namespaces.** The parent re-executes the Nyx binary as a hidden
   `__tool-runner` helper inside fresh user, network and mount namespaces. The
   helper runs the selected tool, not a shell string.
2. **Network containment.** The private `/etc/hosts` contains only `localhost`
   and the resolved scope target host; private `/etc/resolv.conf` points at an
   unreachable loopback resolver. A literal non-loopback target IP is assigned
   to the namespace loopback interface and a listener is bound only for the
   target host and port. Local binary/source adapters have no target listener,
   so their contained network is limited to loopback.
3. **Policy and rate-limit relay.** Connections from web tools go through a
   Unix-socket relay to the parent. The parent applies the scope's
   `netbound.Policy`, enforces the exact target host/port, and applies the
   profile `rate_per_minute` per connection. Traffic to any other host, port or
   address is refused. HTTPS TLS verification remains the tool's policy.
4. **Environment.** Tools receive an allowlisted environment: isolated
   `HOME`, `TMPDIR`, `XDG_CONFIG_HOME`, `XDG_CACHE_HOME` inside the private
   work directory, `LANG=C`, `LC_ALL=C`, `TZ=UTC`, `TERM=dumb`, and `PATH` for
   locating helpers. Host secrets, proxy variables and unrelated variables are
   not passed.
5. **Work directory.** Each invocation uses a fresh mode `0700` temporary
   directory with fixed file names. Target-derived file names are never used.
   The directory is removed on success and error paths.
6. **Resource bounds.** The helper sets CPU, core (`0`), file size, open-file
   and process limits. Every adapter caps stdout/stderr and any output file it
   reads (defaults: 16 MiB output, 256 KiB stderr; `testssl` caps stdout at
   1 MiB; the helper's own defaults are 64 MiB and 1 MiB). A timeout kills the
   whole process group. Read loops, file reads, row counts, list lengths and
   string lengths are bounded. Configured tool timeouts are capped at 10
   minutes.
7. **Facts, not verdicts.** Raw machine output is written to the artifact store
   by SHA-256 digest. Analyzers read only that hashed artifact, emit
   facts-only observations with artifact evidence and locators, and never turn
   tool severity labels, CVEs or vulnerability verdicts into observations.
   The analyzer worker cannot import network or filesystem packages.

Filesystem access is not chrooted: the tool executes as the unprivileged Nyx
user and can read host files that user can read. Only install trusted,
non-interactive tool binaries. Containment must be verified locally before a
new active adapter is enabled. Dynamic tools that execute a target binary
(`strace`, `frida`) require a disposable VM in addition to `execute: true`.

## Capture status and exit codes

All adapters use the same capture status model:

- `complete`: the tool exited zero and produced non-empty, valid machine output
  that passed the adapter's parser validation.
- `partial`: the tool timed out or exited non-zero after producing valid
  machine output (for example `gitleaks` exits `1` when findings exist, and
  `testssl`/ZAP/Wapiti may use non-zero exits for findings or warnings). The
  artifact is stored, the dependent fact analyzer still runs, and observations
  may be emitted, but the capture and analyzer stages are marked `partial` and
  the run exits `2` (incomplete).
- `failed`: the executable was missing, containment failed, the output file
  was missing/empty/oversized/non-regular, or the machine output was malformed
  or failed validation. Dependent analyzers are skipped.

A failed local `ingest` capture also skips dependent local adapters and their
analyzers.

## Implemented adapters

### Web and network adapters

All web adapters require `target: web` and `active: true`. They receive the
safe request paths from the scope: `/` plus configured `paths` that are
absolute, contain no whitespace/control characters, are not templated and do
not match `exclude`. No identity credentials are sent by tool adapters.

#### `httpx` (web fingerprint / endpoint facts)

- Binary: `httpx` from `PATH`.
- Input: fixed URL list of safe request paths in `targets.txt`.
- Invocation: `httpx -json -silent -nc -duc -sc -ct -title -server -td
  -timeout N -threads C -retries 0 -random-agent=false -probe -nfs [-rlm R]
  -l targets.txt`.
- Output: bounded httpx JSON Lines stdout.
- Rule `web.httpx.endpoint`: subject = request path, facts `status_code`,
  `failed`, plus bounded `content_type`, `title`, `webserver`, `tech` and
  failure `error`; timings/timestamps omitted.
- `partial` if some probes failed, timed out or the tool exited non-zero after
  valid rows; `failed` if all probes failed, no rows, malformed JSONL or output
  limit exceeded.

#### WhatWeb (web fingerprint)

- Binary: `whatweb` from `PATH`.
- Input: `targets.txt`.
- Invocation: `whatweb --no-errors --color=never --log-json=whatweb.json
  --input-file=targets.txt`.
- Output: regular `whatweb.json` (array or JSONL), bounded and stored as one
  artifact.
- Rule `web.whatweb.fingerprint`: subject = path from target URL, facts
  `status_code` and sorted unique plugin names. Plugin versions, descriptions
  and raw evidence are not emitted.

#### `testssl.sh` (TLS facts)

- Profile entry: `tools: [testssl]` (`testssl.sh` is an alias).
- Gate: web target with an `https` origin, `active: true`.
- Binary: `testssl.sh`, falling back to `testssl`, from `PATH`.
- Invocation: `testssl.sh --jsonfile-pretty testssl.json --quiet --color 0
  --nodns none --disable-rating <host:port>`. No `--phone-out` or external
  lookup options are used.
- Output: regular, non-symlink `testssl.json` read with a 16 MiB bound and
  stored as one artifact.
- Rule `web.testssl.tls`: subject `/`, facts `service`, sorted unique
  `protocols_offered`, sorted unique `ciphers_offered`, and an allowlisted
  `certificate` map (`cert_keySize`, `cert_signatureAlgorithm`,
  `cert_notBefore`, `cert_notAfter`, `cert_caIssuers`, `cert_serialNumber`,
  `cert_keyUsage`, `cert_extKeyUsage`). Severity, CVE/CWE, hints, vulnerability
  findings, trust/expiration verdicts and `rating` are ignored.
- `partial` with artifact when testssl exits non-zero or times out after
  writing JSON; `failed` if no output, empty output, or invalid capture.
  Extra certificates (`cert_* <hostCert#N>`) are not extracted.

#### SSLyze (TLS facts)

- Gate: web target with an `https` origin, `active: true`.
- Binary: `sslyze` from `PATH`.
- Invocation: `sslyze --json_out=sslyze.json --quiet <host:port>`.
- Output: `sslyze.json` stored as artifact.
- Rule `web.sslyze.tls`: subject `/`, facts connectivity status, sorted
  offered TLS protocol names (`SSLv2` through `TLSv1.3`), sorted unique
  accepted cipher suite names, and allowlisted certificate facts (`subject`,
  `issuer`, `serial_number`, `not_valid_before`, `not_valid_after`,
  `signature_hash_algorithm`). Trust booleans and verification/verdict fields
  are ignored.

#### katana (bounded endpoint discovery)

- Binary: `katana` from `PATH`.
- Input: `targets.txt`.
- Invocation: `katana -u targets.txt -jsonl -silent -nc -duc -d 1 -timeout N
  -retry 0 -c C -ob -or [-rl R]`. Crawl depth is fixed at `1`; update checks,
  raw requests/responses and bodies are disabled.
- Output: JSONL stdout (supports `.request.endpoint`/nested response fields
  and flat top-level status/content-type fields).
- Rule `web.katana.endpoint`: subject = path, key = method, facts
  `status_code`, `method`, `content_type`. Request/response bodies and raw
  headers are not emitted.

#### `ffuf` (active path discovery)

- Binary: `ffuf` from `PATH`.
- Input: fixed built-in wordlist (admin, `.git/HEAD`, `.env`, API and common
  config/health/debug paths, 25 entries) filtered for safe paths and scope
  exclusions, written to `wordlist.txt`.
- Invocation: `ffuf -u <origin>/FUZZ -w wordlist.txt -of json -o ffuf.json -s
  -noninteractive -t C -timeout N -mc all [-rate R]`.
- Output: `ffuf.json` stored as artifact.
- Rule `web.ffuf.match`: subject = path, facts `status_code`, `length`,
  `words`, `lines`, bounded `content_type` and redirect location. No response
  bodies are stored by the adapter.

#### Schemathesis (active API checks)

- Binary: `schemathesis`, falling back to `st`.
- Schema path: first safe scope path ending `.json`, `.yaml` or `.yml`; else
  `/openapi.json` unless excluded; else `/`.
- Invocation: `schemathesis run <origin><schema> --base-url <origin> --checks
  all --workers C --request-timeout N --report junit --report-junit-path
  schemathesis.xml [--include-path-regex ...] [--exclude-path-regex ...]`.
  Include regex is derived from safe scope paths; exclude regex is derived
  from scope `exclude` globs.
- Output: JUnit XML `schemathesis.xml`.
- Rule `api.schemathesis.case`: subject = testcase name, key = classname,
  facts `outcome` (`passed`/`failed`/`error`/`skipped`) and bounded `class`.
  Failure messages, tracebacks and response details are ignored.

#### `nuclei` (active template checks)

- Binary: `nuclei` from `PATH`.
- Input: generated fixed template `nyx-baseline.yaml` with one GET request per
  safe scope path using `{{BaseURL}}` paths and a body regex matcher, plus
  `targets.txt` containing only the origin. No external template directory,
  user template, interactsh or update check is used.
- Invocation: `nuclei -jsonl -silent -nc -no-interactsh
  -disable-update-check -t nyx-baseline.yaml -l targets.txt -timeout N
  -retries 0 -concurrency C -bulk-size C [-rate-limit R]`.
- Output: JSONL stdout.
- Rule `web.nuclei.match`: subject = path, key = template/matcher/type, facts
  `template_id`, `matcher`, `type` and bounded extracted results. Severity,
  classification, metadata and response bodies are ignored.

#### ZAP baseline

- Binary: `zap-baseline.py`, falling back to `zap-baseline`. `zap.sh` is not
  used as a fallback.
- Invocation: `zap-baseline.py -t <origin> -J zap.json -I -m M -T M`, where
  `M` is capped between 1 and 10 minutes from the adapter timeout/limit.
- Output: `zap.json` stored as artifact.
- Rule `web.zap.alert`: subject = path, facts `plugin_id`, `alert_ref`,
  bounded `name`, `method`, `param`. Risk/confidence codes, evidence, attack,
  solution and descriptions are ignored.

#### Wapiti

- Binary: `wapiti` from `PATH`.
- Invocation: `wapiti -u <origin> --format json --output wapiti.json
  --flush-session --no-bugreport --max-scan-time S --scope url -m
  sql,file,exec,xss,ssrf --tasks C --level 1`. `-m` selects the fixed module
  allowlist; `--tasks` is the bounded crawler concurrency; `--max-scan-time`
  is bounded to half the adapter timeout.
- Output: `wapiti.json` (requires `vulnerabilities` key) stored as artifact.
- Rule `web.wapiti.result`: subject = path, key = category/method/parameter,
  facts `category`, `method`, `parameter`. Verdict/info/level/curl/command
  fields are ignored.

#### nmap (target-scoped port facts)

- Binary: `nmap` from `PATH`.
- Invocation: `nmap -Pn -n -sT -sV --version-light -p <origin-port>
  --max-rate R --max-retries 0 --host-timeout Ns -oX - <origin-host>`.
  Only the origin host and origin port are scanned; there are no broad CIDR
  or multi-port options.
- Output: XML stdout (`<nmaprun>`), bounded to 1,000 ports.
- Rule `net.nmap.port`: subject `port:<port>/<proto>`, facts `port`,
  `protocol`, `state`, `service`, `product`, `version`, `extra_info`.
  Service/version facts are retained; script output and vulnerability verdicts
  are not parsed.

### Binary, source and dependency adapters

These adapters require a local `elf` or `pe` target file and depend on the
`ingest` capture stage. The target path is resolved to an absolute path; the
ingest stage bounds input size at 512 MiB and hashes the file. Tool adapters
scan that single target file rather than arbitrary directories.

#### `capa` (binary capability facts)

- Binary: `capa` from `PATH`.
- Invocation: `capa -j <target-path>`.
- Output: JSON stdout with a `rules` object.
- Rule `binary.capa.capability`: subject = rule name, kernel = namespace,
  facts `namespace`, bounded ATT&CK IDs (`attack` or `att&ck` metadata) and
  MBC IDs. Description, scope, references and rule match details are ignored.

#### YARA-X (binary magic facts)

- Binaries: `yr`, falling back to `yara-x`, then `yara_x`.
- Input: fixed `nyx_rules.yar` with two built-in rules for ELF (`7F 45 4C 46`
  at offset 0) and PE (`4D 5A` at offset 0). No user or external rule files
  are accepted.
- Invocation: `yr scan --output-format json nyx_rules.yar <target-path>`.
- Output: JSON stdout, accepting a JSON array, JSONL or the wrapper object
  `{"version": "...", "matches": [...]}`.
- Rule `binary.yara.match`: subject = rule id, key = namespace, facts
  `namespace` and sorted bounded tags. Metadata, string matches and offsets are
  ignored.

#### FLOSS (string facts)

- Binary: `floss` from `PATH`.
- Invocation: `floss -j <target-path>`.
- Output: JSON stdout; accepts both the nested `strings` object and legacy
  top-level category keys, normalizing `static`, `stack`, `tight`, `decoded`,
  `language` and `language_missed` categories.
- Rule `binary.floss.strings`: one observation per non-empty category with
  subject = category, facts `count` and at most 256 sorted unique bounded
  strings. Categories and input values are bounded (16 categories, 5,000 values
  read per category).

#### `gitleaks` (local secret findings)

- Binary: `gitleaks` from `PATH`.
- Invocation: `gitleaks detect --no-git --source <target-path>
  --report-format json --report-path gitleaks.json --no-banner`.
- Output: `gitleaks.json` stored as artifact.
- Rule `source.gitleaks.finding`: subject = file, key = rule/line range,
  facts `rule_id`, `start_line`, `end_line`, bounded `tags`. `Secret`, `Match`,
  `Description` and surrounding lines are deliberately not emitted.
- Gitleaks exits `1` when findings exist; valid report output is retained and
  the capture/analyzer stages are marked `partial`, not `failed`.

#### Syft + Grype and OSV-Scanner (dependency facts)

- **Syft**:
  - Binary: `syft` from `PATH`.
  - Invocation: `syft file:<target-path> -o syft-json=syft.json -q`.
  - Output: `syft.json`.
  - Rule `dep.syft.package`: subject = package name, key =
    version/type/purl, facts `version`, `type`, `purl` and bounded license
    identifiers (`spdxExpression`/`value`).
- **Grype**:
  - Binary: `grype` from `PATH`.
  - Invocation: `grype -o json --file grype.json --db-auto-update=false
    file:<target-path>`. Automatic database updates are disabled so the tool
    cannot reach the network for updates.
  - Output: `grype.json`.
  - Rule `dep.grype.vulnerability`: subject = package, key =
    vulnerability/version/type/namespace, facts `vulnerability_id`, `version`,
    `package_type`, `purl`, `namespace` and bounded `fix_versions`. Severity,
    description, CVSS and match details are ignored.
  - The contained environment has an isolated `XDG_CACHE_HOME`; operators must
    provision a vulnerability database in that contained environment if they
    require Grype vulnerability results. Without one, Grype reports a capture
    failure rather than reaching the network.
- **OSV-Scanner**:
  - Binaries: `osv-scanner`, falling back to `osvscanner`.
  - Invocation: `osv-scanner scan source --format json --output-file osv.json
    <target-path>`.
  - Output: `osv.json` (requires `results`) stored as artifact.
  - Rule `dep.osv.vulnerability`: subject = package, key =
    vulnerability/version/ecosystem, facts `vulnerability_id`, `version`,
    `ecosystem` and bounded `aliases`. Summary, severity and advisory details
    are ignored.
  - Semantic limitation: OSV-Scanner v2 `scan source` expects source
    directories or lockfiles, whereas the local target is a single ELF/PE file;
    the fixed invocation may therefore fail on raw binaries. It also requires
    vulnerability lookup data; the contained environment does not grant
    outbound access to osv.dev.

### Dynamic adapters

Dynamic adapters execute/instrument the target binary. In addition to
`execute: true`, operators must run them only inside a disposable VM; Nyx does
not create or verify the VM boundary.

#### `strace`

- Binary: `strace` from `PATH`.
- Invocation: `strace -f -qq -c -o strace.txt -- <target-path>`.
- Output: `strace.txt` syscall summary, parsed into bounded call/error counts.
- Rule `dynamic.strace.syscalls`: single observation subject `process` with
  `syscalls` map of syscall name to `calls`/`errors` (up to 256 syscalls).

#### Frida

- Binary: `frida-trace` only (`frida` is not used as a fallback).
- Invocation: `frida-trace -f <target-path> -o frida.log -q -I * -i "open*"
  -i connect -i execve -i "CreateFile*"`.
- Output: `frida.log` trace text (or JSON shapes), parsed into bounded
  function-call counts (up to 512 event names).
- Rule `dynamic.frida.events`: single observation subject `process` with
  `events` map of function name to count.

## Requested tools and status

Status values: **implemented** means adapter, gating, containment path,
artifacts, fact observations, tests and documentation exist. **excluded**
means intentionally unsupported.

| Area | Tool | Status | Gate / notes |
| --- | --- | --- | --- |
| Web fingerprint | `httpx` | implemented | Web, `active: true`; `web.httpx.endpoint` facts |
| Web fingerprint | WhatWeb | implemented | Web, `active: true`; `web.whatweb.fingerprint` facts, plugins only |
| TLS | `testssl.sh` | implemented | Web `https`, `active: true`; `web.testssl.tls` facts, verdicts stripped |
| TLS | SSLyze | implemented | Web `https`, `active: true`; `web.sslyze.tls` facts |
| Endpoints | katana | implemented | Web, `active: true`; depth-1 crawl with safe paths/exclusions, bodies/raw omitted |
| Endpoints | `ffuf` (active) | implemented | Web, `active: true`; fixed filtered wordlist, bounded rate/concurrency |
| APIs | Schemathesis | implemented | Web, `active: true`; JUnit report facts, include/exclude regex filters |
| Known issues | `nuclei` (active) | implemented | Web, `active: true`; generated allowlist template only, no interactsh/update check |
| Known issues | ZAP baseline | implemented | Web, `active: true`; fact-only alert metadata, no `zap.sh` fallback |
| Known issues | Wapiti | implemented | Web, `active: true`; fixed module allowlist `sql,file,exec,xss,ssrf` |
| Network | `nmap` (active) | implemented | Web, `active: true`; only origin host/origin port connect scan |
| Binary capability | `capa` | implemented | Local ELF/PE; `binary.capa.capability` facts, no execution |
| Binary capability | YARA-X | implemented | Local ELF/PE; built-in fixed magic rules, no external rules |
| Binary capability | FLOSS | implemented | Local ELF/PE; bounded categorized string facts |
| Secrets | `gitleaks` | implemented | Local ELF/PE file scan; rule/file/line facts only, secrets omitted from observations |
| Dependencies | `syft` + `grype` | implemented | Local ELF/PE; SBOM and vulnerability facts, DB auto-update disabled |
| Dependencies | OSV-Scanner | implemented | Local ELF/PE; vulnerability/alias facts; raw-file and offline lookup limitations noted above |
| Dynamic VM | `strace` | implemented | `execute: true` plus disposable VM; syscall summary facts |
| Dynamic VM | Frida | implemented | `execute: true` plus disposable VM; `frida-trace` event count facts |
| Exploitation | `sqlmap` and similar | excluded | Not supported; manual post-triage only |

## Adding an adapter

New adapters should follow the same pattern:

1. Register a `rules.Tool` entry with capture/analyzer names, target kind(s)
   and required scope gates; add aliases only when they resolve unambiguously.
2. Run the executable only through `toolrun.Run` with a fixed argument list,
   private work directory, allowlisted environment, bounded output and a
   timeout. Never interpolate target data into shell commands or file names.
3. Store raw output through the artifact store and parse a bounded,
   machine-readable subset in an analyzer. Emit facts with evidence and stable
   IDs, and omit verdicts, severity and non-deterministic fields.
4. Add tests using self-executing fake tools (no network dependencies beyond
   loopback and no host `/etc/hosts` edits), gating tests, malformed-input
   tests, fact-only filtering tests and end-to-end pipeline tests.
