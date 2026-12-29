# External tool adapters

External tools are opt-in pentest adapters that produce machine-readable facts.
They are not part of the core analyzer path and are never invoked unless a
profile lists them under `tools`. Milestone 4.2 starts with two adapters,
`httpx` and `testssl.sh`, to validate the containment and fact-extraction
model before other tools are added.

> Raw tool output is stored as hashed artifacts and can contain credentials and
> target data. D-05 (no redaction) applies to every run directory.

## Enabling adapters

Add tool names to a web profile and make the scope explicitly active:

```yaml
# profile.yaml
target: web
analyze: [headers, cookies]
tools: [httpx, testssl]
limits:
  rate_per_minute: 30
  concurrency: 2
  timeout: 10s
```

```yaml
# scope.yaml
active: true
```

Rules enforced before a run directory is created or any traffic is sent:

- tool names must be known, non-empty and unique (strict YAML still rejects
  unknown profile fields);
- web tool adapters require `target: web`;
- each tool's gating requirements (currently `active: true`) must be satisfied;
- selecting `httpx` or `testssl` auto-adds its capture stage and fact analyzer,
  and marks auto-added stages in the manifest;
- tool fact analyzers (`httpx_facts`, `testssl_facts`) are rejected if their
  owning tool is not selected;
- selecting a tool never adds credentials or arbitrary command arguments from a
  handoff or target.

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
   target host and port.
3. **Policy and rate-limit relay.** Connections from the tool go through a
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
   and process limits. stdout/stderr are capped (`httpx` allows 16 MiB stdout,
   `testssl` allows 1 MiB stdout, and both allow 256 KiB stderr; the helper's
   own defaults are 64 MiB and 1 MiB). A timeout kills the whole process group.
   Read loops, file reads and row counts are bounded.
7. **Facts, not verdicts.** Raw machine output is written to the artifact store
   by SHA-256 digest. Analyzers read only that hashed artifact, emit
   facts-only observations with artifact evidence and locators, and never turn
   tool severity labels, CVEs or vulnerability verdicts into observations.
   The analyzer worker cannot import network or filesystem packages.

Filesystem access is not chrooted: the tool executes as the unprivileged Nyx
user and can read host files that user can read. Only install trusted,
non-interactive tool binaries. Containment must be verified locally before a
new active adapter is enabled; dynamic tools that execute a target binary
require a disposable VM in addition to `execute: true`.

## Implemented adapters

### `httpx` (web fingerprint / endpoint facts)

- Profile entry: `tools: [httpx]`.
- Gate: web target, `active: true`. No identity credentials are sent.
- Binary: `httpx` from `PATH`.
- Input: the target origin plus `/` and configured scope paths. Paths that
  are relative, contain whitespace/control characters, are templated or match
  `exclude` are dropped before writing the fixed URL list. There is no
  crawling.
- Invocation (inside containment, in the private work directory):
  `httpx -json -silent -nc -duc -sc -ct -title -server -td -timeout N
  -threads C -retries 0 -random-agent=false -probe -nfs [-rlm R] -l targets.txt`.
  `-rlm` mirrors the profile rate limit as a defense in depth alongside the
  relay limiter.
- Output: httpx JSON Lines stdout is stored as one artifact. The
  `httpx_facts` analyzer parses bounded JSONL (max 10,000 rows) and emits rule
  `web.httpx.endpoint` with subject = request path, identity = `anonymous`, and
  facts `status_code`, `failed`, plus bounded `content_type`, `title`,
  `webserver`, `tech` and failure `error`. Timing and timestamps are omitted
  for determinism.
- Status: complete if rows succeeded; `partial` if some probes failed, the tool
  timed out or it exited non-zero after producing valid rows; `failed` if all
  probes failed, no rows were produced, malformed JSONL was returned or the
  output limit was exceeded. All-failed and invalid-output captures make the
  dependent analyzer skip, matching core HTTP capture semantics.

### `testssl.sh` (TLS facts)

- Profile entry: `tools: [testssl]` (the executable name `testssl.sh` is
  accepted as an alias by the profile/tool registry).
- Gate: web target with an `https` origin, `active: true`.
- Binary: `testssl.sh`, falling back to `testssl`, from `PATH`.
- Invocation (inside containment, in the private work directory):
  `testssl.sh --jsonfile-pretty testssl.json --quiet --color 0 --nodns none
  --disable-rating <host:port>`. The target is passed as the final argument;
  no `--phone-out` or external lookup options are used.
- Output: the regular, non-symlink file `testssl.json` is read with a 16 MiB
  bound and stored as one artifact. The `testssl_facts` analyzer parses only
  `scanResult` facts and emits rule `web.testssl.tls` with subject `/`,
  identity `anonymous`, and facts: `service`, sorted unique
  `protocols_offered`, sorted unique `ciphers_offered`, and an allowlisted
  `certificate` map (`cert_keySize`, `cert_signatureAlgorithm`,
  `cert_notBefore`, `cert_notAfter`, `cert_caIssuers`, `cert_serialNumber`,
  `cert_keyUsage`, `cert_extKeyUsage`). Severity, CVE/CWE, hints,
  vulnerability findings, trust/expiration verdicts and `rating` are
  deliberately ignored.
- Status: `partial` with the emitted artifact when testssl exits non-zero or is
  killed by timeout after writing JSON (testssl uses non-zero exits for some
  findings/warnings); `failed` if no output file is written, it is empty or the
  run failed before output. A symlink or oversized/non-regular output file is a
  capture error. Output values are length-bounded and list-sorted for stable
  observations; extra certificates (`cert_* <hostCert#N>`) are not extracted.

## Requested tools and status

Status values: **implemented** means adapter, gating, containment path,
artifacts, fact observations, tests and documentation exist. **planned** means
the tool is in the milestone scope but has no adapter yet; no profile entry is
accepted for it.

| Area | Tool | Status | Intended gate / notes |
| --- | --- | --- | --- |
| Web fingerprint | `httpx` | implemented | Web, `active: true`; `web.httpx.endpoint` facts |
| Web fingerprint | WhatWeb | planned | Web, `active: true`; structured facts only |
| TLS | `testssl.sh` | implemented | Web `https`, `active: true`; `web.testssl.tls` facts, verdicts stripped |
| TLS | SSLyze | planned | Web `https`, `active: true`; compact JSON facts |
| Endpoints | katana | planned | Web, `active: true`; bounded crawl scope/exclusions |
| Endpoints | `ffuf` (active) | planned | Web, `active: true`; fixed wordlists and bounded rate |
| APIs | Schemathesis | planned | Active API testing; **not yet covered** by an adapter |
| Known issues | `nuclei` (active) | planned | `active: true`; only after rate limits and containment are verified; template allowlist |
| Known issues | ZAP baseline | planned | Web, `active: true`; fact-only output, no verdict escalation |
| Known issues | Wapiti | planned | Web, `active: true`; fact-only output |
| Network | `nmap` (active) | planned | `active: true`; target-scoped port facts, no broad scans |
| Binary capability | `capa` | planned | Local binary target; no execution required |
| Binary capability | YARA-X | planned | Local binary target; **not yet covered** by an adapter |
| Binary capability | FLOSS | planned | Local binary target; no execution required |
| Secrets | `gitleaks` | planned | Local source/artifact scan; bounded outputs |
| Dependencies | `syft` + `grype` | planned | Local SBOM and vulnerability database facts; verdicts not promoted |
| Dependencies | OSV-Scanner | planned | Local dependency facts; no target execution |
| Dynamic VM | `strace` | planned | `execute: true` plus disposable VM; **not yet covered** by an adapter |
| Dynamic VM | Frida | planned | `execute: true` plus disposable VM; **not yet covered** by an adapter |
| Exploitation | `sqlmap` and similar | excluded | Not supported; manual post-triage only |

## Adding an adapter

New adapters should follow the same pattern:

1. Register a `rules.Tool` entry with capture/analyzer names, target kind and
   required scope gates.
2. Run the executable only through `toolrun.Run` with a fixed argument list,
   private work directory, allowlisted environment, bounded output and a
   timeout. Never interpolate target data into shell commands or file names.
3. Store raw output through the artifact store and parse a bounded,
   machine-readable subset in an analyzer. Emit facts with evidence and stable
   IDs, and omit verdicts, severity and non-deterministic fields.
4. Add tests using self-executing fake tools (no network dependencies beyond
   loopback and no host `/etc/hosts` edits), gating tests, malformed-input
   tests and end-to-end pipeline tests.
