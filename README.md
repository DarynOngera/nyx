# Nyx

Reproducible security triage for web applications and binaries, on Linux. One command, one target, one run directory of facts you can diff and hand to the next step.

> **Pre-release (0.4.0-dev). Do not use on client systems yet.** Raw captures and artifacts contain credentials and target data (D-05, no redaction). Treat every run directory as a credential store. See [Known issues](#known-issues).

Use it only on systems you are authorized to test.

## Build

Requires Go 1.27.5 or later.

```sh
go build -o nyx ./cmd/nyx
```

## Quick start

```sh
# Binary (the file is never executed)
./nyx run --profile examples/binary-profile.yaml \
          --scope examples/binary-scope.yaml \
          --target ./nyx --out runs/demo

cat runs/demo/observations.jsonl
```

For a web target, copy `examples/web-scope.yaml`, set your own authorization reference and host, then:

```sh
./nyx run --profile examples/web-profile.yaml --scope my-scope.yaml \
          --target https://app.example.test --out runs/app-01
```

## Commands

| Command                                                                       | Purpose                                              |
| ----------------------------------------------------------------------------- | ---------------------------------------------------- |
| `nyx run --profile F --scope F --target T --out DIR [--name N] [--handoff H]` | Run triage into an empty directory                   |
| `nyx diff RUN_A RUN_B`                                                        | Added, removed, changed, unknown                     |
| `nyx digest RUN [--baseline RUN] [--max-bytes N] [--max-parts N] [--profile F]` | Rebuild the short summary. Flags may go before or after `RUN` |
| `nyx handoff NAME RUN`                                                        | Pass the digest to your own command                  |
| `nyx version`                                                                 | Version                                              |

Exit codes: `0` complete, `1` error, `2` incomplete, `3` refused.

## Configuration

**Scope** says what you are allowed to do: authorization reference, time window, hosts, networks, paths, identities and data policy. Private and loopback addresses must be listed in `allowed_networks`. `allowed_hosts`, `excluded_hosts` and `exclude` are enforced before traffic is sent and on every redirect and session check.

**Profile** says what to run: target type, analyzers, opt-in external tools and limits. `rate_per_minute` applies to all target-facing requests, `timeout` applies to each request, and `concurrency` bounds parallel independent requests. YAML files reject unknown fields and trailing documents.

**External tools** are opt-in via the profile `tools` list and run in a contained helper with network policy/rate-limit relaying, allowlisted environment, bounded output and hashed raw artifacts.

| Area | Adapters | Requirements |
| --- | --- | --- |
| Web fingerprint | `httpx`, `whatweb` | `target: web`, `active: true` |
| TLS | `testssl`, `sslyze` | `target: web`, `active: true`, `https` origin |
| Endpoints | `katana`, `ffuf` | `target: web`, `active: true` |
| APIs | `schemathesis` | `target: web`, `active: true` |
| Known issues | `nuclei`, `zap`, `wapiti` | `target: web`, `active: true` |
| Network | `nmap` | `target: web`, `active: true` |
| Binary capability | `capa`, `yara-x`, `floss` | `target: elf` or `pe` |
| Secrets | `gitleaks` | `target: elf` or `pe` |
| Dependencies | `syft`, `grype`, `osv-scanner` | `target: elf` or `pe` |
| Dynamic analysis | `strace`, `frida` | `target: elf` or `pe`, `execute: true`, disposable VM |

See [NYX_TOOLS.md](NYX_TOOLS.md) for containment details, fixed invocations, fact rules and limitations.

```yaml
target: web
analyze: [headers, cookies]
tools: [httpx, whatweb, testssl, sslyze]
```

**Authenticated runs** add identities to the scope. Secrets are referenced, never written in the file:

```yaml
identities:
  - name: user
    header: { Authorization: "env:NYX_USER_TOKEN" } # or file:/path (mode 0600)
    check: { url: /api/me, expect_status: 200 }
paths: [/api/me, /api/orders]
```

See `examples/web-auth-scope.yaml`.

**Handoffs** live in `~/.config/nyx/handoffs.yaml`:

```yaml
handoffs:
  review:
    dir: /home/you/tools
    argv: [./review.sh, "{digest}"]
    models: local # "cloud" is refused when data_policy is local-only
```

Placeholders `{digest}`, `{run}`, `{observations}` and `{manifest}` are replaced with absolute paths. A command using `{digest}` runs once per digest part; a command using only run-level placeholders runs once per run. Handoff commands receive only the allowlisted environment (`PATH`, `HOME`, `TMPDIR`, `LANG`, `LC_ALL`, `TZ`); cloud handoffs are refused for `local-only` runs regardless of environment overrides.

## Output

```text
runs/app-01/
  manifest.json        what ran and whether each stage completed
  observations.jsonl   one fact per line, with evidence and a stable ID
  captures.jsonl       request records
  artifacts/<sha256>   raw responses or the input file
  digest/001.json      ranked summary
```

Run directories are schema `2.0`. `diff` and `digest --baseline` reject manifests or digests from an incompatible schema major, including older `1.x` runs. `digest` rewrites `RUN/digest/` in place and removes stale parts; `--baseline` changes ordering only.

Treat run directories as sensitive: raw captures and artifacts can contain tokens and client data. Text taken from a target is untrusted, including when a model reads it.

## Known issues

- **No redaction before write (D-05 retained):** supplied secrets are masked in observations, digests, manifests and captures metadata, and are excluded from handoff environments, but raw response artifacts can still contain them. Do not share run directories without reviewing them.
- **Baseline digest output location:** design section 8.2 calls for writing a digest against a baseline outside the run directory; `digest` updates the run directory in place and has no external output option.
- **No link crawling:** anonymous capture requests `/` plus configured paths only.
- **All-request-failed status:** the capture stage is recorded as `failed` and dependents as `skipped`; the run exits `2` (incomplete).
- **External tool containment:** filesystem access is not chrooted; only install trusted tool binaries. Raw tool artifacts are unredacted under D-05. `strace` and `frida` execute the target and must only be used with `execute: true` inside a disposable VM. The contained environment has no outbound network, so Grype and OSV-Scanner vulnerability lookups require locally provisioned data; OSV-Scanner's `scan source` semantics also expect a source directory/lockfile rather than a single binary.

## Development

```sh
gofmt -l .
go vet ./...
go test -race ./...
bash tests/intergration.sh      # needs python3 and openssl; uses 127.0.0.1:8443
```
