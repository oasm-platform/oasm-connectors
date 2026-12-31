# Dalfox Connector

Runs [hahwul/dalfox](https://github.com/hahwul/dalfox) 3.4.1 (MIT) via the OASM Worker gRPC bridge. Dalfox analyses a URL's parameters, mines hidden ones, and tests them for cross-site scripting: reflected XSS confirmed on the parsed response DOM, DOM XSS from a JavaScript AST source-to-sink pass, stored and blind XSS, with WAF fingerprinting and bypass. It can also report outdated, known-vulnerable JavaScript libraries.

## Requirements

- Go 1.26+, Docker, Worker reachable at `WORKER_GRPC_ADDR`
- Tool binary `dalfox` bundled in the image from the upstream release tarball (static musl build, SHA-256 pinned)

This connector is its own Go module. All dependencies, including the SDK (pulled in via a local `replace` to `../../sdk`), are declared in this directory's `go.mod`, so run build and test commands from here.

### Why a CLI wrapper

The framework prefers in-process libraries. Dalfox v3 is a Rust rewrite with no Go library; the Go line (v2, which has a `lib/` package) receives security backports only and drags in headless Chrome. The adapter therefore runs the v3 CLI with `-f jsonl` and parses its documented output, and `testdata/fake-dalfox` guards that contract.

## Configuration

| Parameter | env | default | mandatory | description |
|-----------|-----|---------|-----------|-------------|
| Worker address | `WORKER_GRPC_ADDR` | — | yes | Worker gRPC endpoint (missing → fatal) |
| Worker token | `WORKER_TOKEN` | `` | no | Auth token if Worker requires it |
| Execution ID | `EXECUTION_ID` | — | yes | Job identity; the Worker routes `ExecuteJob` by it |
| Target | `inputs.target` | — | yes | `http(s)://` URL (ideally with parameters) or bare host |
| Dalfox binary | `DALFOX_BIN` | `dalfox` | no | Override path to the dalfox binary |
| Keep work dir | `DALFOX_KEEP_WORKDIR` | `` | no | Non-empty keeps the per-job work dir for debugging |
| Egress proxy | `HTTPS_PROXY` / `HTTP_PROXY` | injected by the Worker | no | Passed to dalfox as `--proxy` (see below) |

The capability's `inputsSchema` (see `manifest.yaml`): `{target: string (uri)}`, with `inputs: [url, web]` — discovered URLs that carry parameters first (katana, gau, arjun), else the web service root, where dalfox discovers and mines parameters itself.

Per-scan options come from the `OASM_CONFIG` JSON profile and map 1:1 onto the `configSchema` keys in `manifest.yaml`; `config.go` holds the mapping and `config_test.go` has one row per key. Every value is validated before dalfox starts (`fatal:` on a bad profile): enums and ranges, no CR/LF, no value that dalfox could read as a flag (leading `-`), URL regexes must compile.

Deliberately **not** configurable, and asserted absent from argv by `TestBuildArgsNeverEmitsForbiddenFlags`:

- Flags that read or write container paths: `--output`, `--state-file`, `--baseline`, `--retest`, `--mining-dict-word`, `--cookie-from-raw`, `--out-of-scope-file`, `--custom-blind-xss-payload`, `--config`, `--input-type`, `-f` (the last three are adapter-owned). Custom payloads are accepted inline (`customPayloads`) and written to a file in the job's work dir.
- `--blind-oob`: it registers with the public interactsh mesh and sends it data about the target. Use `blindCallback` with your own listener instead.
- `--include-request` / `--include-response`: they would put raw responses (and any session tokens in them) into persisted findings.
- `--proxy`: the worker egress proxy is always used (see below).

## Example config profile

```yaml
slug: dalfox
image: ghcr.io/oasm-platform/connector-dalfox:3.4.1
inputs:
  target: https://example.com/search?q=a
config:
  minConfidence: high
  excludeUrl: ['/logout']
  scanTimeout: 600
```

## Deployment

### Docker

```bash
docker build -t ghcr.io/oasm-platform/connector-dalfox:3.4.1 -f vulnerabilities/dalfox/Dockerfile .
docker run --rm -e WORKER_GRPC_ADDR=worker:50051 -e EXECUTION_ID=job-1 \
  ghcr.io/oasm-platform/connector-dalfox:3.4.1
```

The image builds for `linux/amd64` and `linux/arm64` (`TARGETARCH` picks the matching tarball and checksum) and runs as uid 10001.

### Manual

```bash
cd vulnerabilities/dalfox && go run .
```

## Behavior

- `adapter.go` — `DalfoxAdapter`: work dir, subprocess, JSONL streaming, exit-code policy, error redaction
- `config.go` — `dalfoxConfig`, `validate`, `buildArgs`, `resolveProxy`
- `adapter.go` also holds `childEnv`, `redact` and `logf` (the redacted job log)
- `target.go` — `normalizeTarget`: one absolute http(s) URL, nothing else
- `dalfox.go` — JSONL line decoding (`dalfoxMeta`, `dalfoxFinding`)
- `findings.go` — `toFinding`: name, severity, CWE/CVE, references, description
- `testdata/fake-dalfox/` — test double driven by `FAKE_MODE`; `fixtures/` is real dalfox 3.3.0 output

### Command line

```
dalfox scan --input-type url -f jsonl --silence --no-color --config <workdir>/config.json \
  <profile flags…> --limit <maxFindings> [--proxy <worker proxy>] -- <target>
```

- `--input-type url`: dalfox auto-detects its input, and a target that names an existing file would be read as a target list.
- `--` before the target, on top of `normalizeTarget`, so the target can never be parsed as a flag.
- `--config` points at a file in a per-job temp dir, and `XDG_CONFIG_HOME`/`HOME` point there too: dalfox creates `~/.config/dalfox/config.toml` on first run, which would otherwise be shared by every job a warm-pool container serves.
- `--limit` is always passed (default 1000) and the adapter stops reading at the same count.

### Egress proxy

**Dalfox ignores `HTTP_PROXY`/`HTTPS_PROXY` for scan traffic** (only remote payload downloads honour them). The adapter therefore passes the worker's egress proxy explicitly as `--proxy` (`httphelper.ProxyOrEnv`). The worker's proxy URL carries its token as userinfo (`http://<token>@worker:26277`); dalfox turns that into `Proxy-Authorization`, which `TestE2EWorkerProxyWithTokenIsUsed` verifies against the real binary.

The profile cannot set a proxy. The connector runs on an internal-only network whose only way out is the egress proxy, so a profile proxy could not reach the internet; it could only point dalfox at internal hosts around the egress policy.

Dalfox runs with a minimal environment (`childEnv`): `PATH`, temp/locale/CA variables, and its own `HOME`/`XDG_CONFIG_HOME`. It does not inherit `WORKER_TOKEN`, `OASM_CONFIG`, the mTLS paths or `HTTP(S)_PROXY`.

Caveat: if a proxy rejects requests, dalfox treats the rejections as the target's answers and reports the target `clean` with exit 0 (observed with HTTP 407 from a proxy that lacked its token; a 403 from the egress policy is expected to behave the same). The adapter cannot tell this apart from a genuinely clean target.

### Output and findings

Dalfox writes its JSONL report **when the scan ends** (`--stream-findings` only works with the plain format): the first line is `{"meta": {…}}`, each following line is one finding. The adapter still parses line by line and streams each finding as soon as it is read.

| Finding field | Source |
|---------------|--------|
| `Name` | V: `Cross-Site Scripting in <location> parameter "<p>" at <path>` · A: `DOM-based XSS flow from parameter "<p>" at <path>` · R: `Unconfirmed XSS reflection in … at <path>` · I: dalfox's message (`Outdated JavaScript library: jQuery 1.12.4`) |
| `Severity` | dalfox `severity` by table (`High`→`high` …); unknown → `info`. Dalfox derives it from the tier: V high, A medium, R info; I carries the advisory severity |
| `Description` | message, evidence, payload, injection context, detection method, confidence and reason (≤ 8 KiB) |
| `MatchedAt` | the PoC URL (`data`) when it is an absolute http(s) URL, else the scanned URL |
| `CWEID`, `References` | `cwe` (CWE-79, CWE-1104) and its MITRE link |
| `CVEID`, `References` | CVE ids quoted in a library finding's evidence, with NVD links |
| `Tags` | exactly one category: `Cross-Site Scripting` or `Vulnerable JavaScript Library` (core renders `tags[0]` verbatim) |
| `Confidence` | `high` → 90, `low` → 50, none → 0 |
| `Host`, `Ports` | from the scanned URL |

The name is the finding's identity. Core deduplicates host findings on `md5(name + assetId + toolId)` and ignores `Finding.Fingerprint`, which this connector leaves empty. The name therefore holds the page path, parameter and location, and **never** the payload or PoC URL. The path is the vulnerable request's (dalfox also tests form actions found on the page, e.g. a finding on `/search/results` while scanning `/`), except for `Path` parameters, whose PoC path carries the payload, so the scanned path is used: dalfox embeds a random marker (`class=dlx…`) in every payload, so those change on every run. A library finding names only the library, so one outdated jQuery is one finding per host.

`R` (unconfirmed reflection) findings are reported at `info`. Set `minConfidence: high` or `onlyPoc: [v]` to drop them.

### Exit codes and error policy

Dalfox exits 0 for a clean run, 1 when it found something, and 2 for an input/config error or a run that tested nothing. The meta envelope decides between the last two:

| Condition | Result |
|-----------|--------|
| ≥ 1 finding (any exit code, `incomplete` or not) | success — partial results are kept; a warning is logged |
| 0 findings, exit 0, meta complete | success (clean target) |
| 0 findings, `meta.incomplete` (session lost, `--scan-timeout`, ≥ 10 % failed requests) | `retryable: dalfox: scan incomplete: …` with the failed-request ratio and each target's status and `error_code` |
| 0 findings, exit 2 with meta (target skipped, e.g. `CONNECTION_FAILED`) | `retryable: dalfox: nothing was tested: …` |
| exit 2 without meta (rejected flag or config) | `fatal: dalfox: exit 2: <stderr tail>` |
| no meta, exit 0/1 | `retryable: dalfox: no scan report on stdout` |
| crash / other exit, 0 findings | `retryable: dalfox: <exit>: <stderr tail>` |
| line over 4 MiB | `retryable: dalfox: reading output: …` |
| bad target or profile | `fatal: dalfox: …` before dalfox starts |
| cancelled by the caller | the context error; dalfox gets SIGINT, then SIGKILL after 10 s |

A run that tested nothing is never reported as a clean success. Error messages **and job-log lines** (the connector's stderr, which the Worker keeps) are redacted: values of credential-shaped names (cookie, auth, token, secret, password, api key, session) and URL userinfo are replaced with `<redacted>`, because dalfox echoes rejected values in its own messages.

### Time budget

The adapter imposes no time limit. A scan ends when dalfox finishes, when the profile's `scanTimeout` stops the injection stage (parameter discovery and mining run before it and are not covered), or when the Worker cancels the job at `resourceDefaults.timeoutSeconds` (7200 s). Because dalfox writes its findings only at the end, a cancelled scan delivers nothing: set `scanTimeout` well below the job timeout for long scans.

### Image scanning

Trivy scans the alpine packages and the connector's Go binary. The dalfox binary is Rust without embedded dependency metadata, so Trivy does not see its crates; track upstream releases (`CHANGELOG.md`, GitHub security advisories) when bumping the version.

### Bumping the dalfox version

1. Update `version` and `image` in `manifest.yaml`, and `DALFOX_VERSION` plus both `DALFOX_SHA256_*` in the `Dockerfile` (from the release's `.sha256` files).
2. Re-capture `testdata/fake-dalfox/fixtures/*.jsonl` from the new binary if the output format changed.
3. Run the unit tests and the E2E tests (below) against the new image.

## Testing

```bash
cd vulnerabilities/dalfox && go test ./... -v -count=1
cd vulnerabilities/dalfox && go vet ./...
```

`testdata/fake-dalfox` is built on demand by the tests; `FAKE_MODE` selects the behaviour (`vulnerable`, `clean`, `skipped`, `incomplete`, `incomplete-exit0`, `incomplete-with-findings`, `startup-error`, `no-meta-exit0`, `malformed-line`, `malformed-meta`, `hang`, `many`, `stubborn-many` (ignores SIGINT), `huge-line`, `crash`, `crash-after-findings`). The fixtures are real dalfox 3.3.0 output, except the `R` line, which follows the documented shape (a small local target rarely makes dalfox grade a reflection `R`).

### E2E against the real tool

`e2e_test.go` is behind the `e2e` build tag. It starts local `httptest` servers (a reflecting page, a static page, a closed port, and a proxy that requires the worker-style token) and runs the adapter against a real dalfox:

```bash
cd vulnerabilities/dalfox
DALFOX_E2E=1 DALFOX_BIN=/path/to/dalfox go test -tags e2e -run E2E -v -count=1 ./...
```

The tests skip unless `DALFOX_E2E` is set and the binary is found. The simplest way to get a Linux dalfox is to copy it from the connector image (`/usr/local/bin/dalfox`).
