# Obscura browser connector

One image, `ghcr.io/oasm-platform/connector-obscura` (manifest name "Obscura", slug `obscura`, formerly `screenshot`), with the Obscura 0.3.0 (`h4ckf0r0day/obscura`) headless browser in two modes, chosen by `OASM_OBSCURA_MODE` before the SDK starts:

- **Job mode** (default): the `screenshot` capability (category). Captures one web page over CDP via the OASM Worker gRPC bridge. It replaced the worker's former built-in Chromium `screenshot` tool. The connector was first published under the slug `screenshot`; `formerSlugs: [screenshot]` makes core keep that tool row (so job history, findings and saved workflows still work) and resolve it to this connector, while new workflows run `obscura`. The finding data is core's `ScreenshotPayload`. Most of this README describes this mode.
- **Session mode** (`OASM_OBSCURA_MODE=session`): one AI-agent browser. The worker starts a container per agent session and speaks MCP JSON-RPC to Obscura's own server on port 3000; the worker no longer ships a browser of its own. See [Session mode](#session-mode).

## Requirements

- Go 1.26+, Docker, Worker reachable at `WORKER_GRPC_ADDR`
- `obscura` binary copied from `h4ckf0r0day/obscura:0.3.0`, pinned by digest in the Dockerfile
- Egress through the worker proxy (`ALL_PROXY`, SOCKS5). Names are resolved by the proxy.

This connector is its own Go module. Run build and test commands from this directory.

## Configuration

| Parameter | env | default | mandatory | description |
|-----------|-----|---------|-----------|-------------|
| Worker address | `WORKER_GRPC_ADDR` | — | yes | Worker gRPC endpoint (missing → fatal) |
| Execution ID | `EXECUTION_ID` | — | yes | Job identity; the Worker routes `ExecuteJob` by it |
| Target | `inputs.target` | — | yes | One absolute `http`/`https` URL (the `web` input kind) |
| Egress proxy | `ALL_PROXY` | — | no | `socks5h://user:pass@host:port` from the Worker. Unset means direct (local runs only) |
| obscura binary | `OBSCURA_BIN` | `/obscura` | no | Override path to the obscura binary |

No `configSchema`: the capture matches the built-in tool (1920×1080 viewport, JPEG quality 80, 30 s navigation timeout).

## How it runs

```
/obscura serve --host 127.0.0.1 --port 0 --ready-file <tmp>/ready.json --font-dir /fonts --quiet \
  [--allow-private-network --proxy socks5h://127.0.0.1:<relay port>]   # only behind the egress proxy
env: PATH HOME XDG_CACHE_HOME TZ LANG SSL_CERT_FILE SSL_CERT_DIR (those set) + OBSCURA_CDP_TOKEN=<random, per run> OBSCURA_NAV_TIMEOUT_MS=30000
```

The adapter reads the ready file, connects to the CDP websocket with the bearer token, and runs `Target.createTarget` → `Target.attachToTarget` → `Page.enable` → `Emulation.setDeviceMetricsOverride` (1920×1080) → `Page.addScriptToEvaluateOnNewDocument` (counts the page's `fetch`/XHR requests in flight) → `Page.navigate` with `waitUntil: "load"` (obscura answers when the document commits, or with an error when it never does; without `waitUntil` raw CDP would stop at DOMContentLoaded) → wait for `Page.loadEventFired` (the main frame's `Page.frameStoppedLoading` without it means the page did not load, e.g. at obscura's 30 s deadline; the client caps navigation and load at 33 s) → settle with `Runtime.evaluate` → `Page.captureScreenshot` (JPEG, quality 80). The whole run is bounded at 55 s and obscura is killed when it ends. The manifest's `timeoutSeconds` is 600 only because the worker requires it to exceed its 5 min connector connect timeout; the adapter's 55 s bound is what limits a render.

Settling is for client-rendered pages that fetch their data after load: the adapter waits until no `fetch`/XHR is in flight and the DOM has not changed for 500 ms, then up to 1 s for web fonts. A page that never goes quiet (polling, animations) is captured after 10 s as it is. A failed settle is ignored and the page captured anyway, unless the browser went away. Only the main frame is watched: what an iframe fetches or draws after load is not waited for. Obscura's own `networkidle0` is not used: a page that never goes idle would fail navigation at the 30 s deadline and get no screenshot.

`serve` is used rather than `obscura fetch -s` because only `serve` takes `--font-dir`; without the Noto fonts CJK renders as boxes.

The proxy credential is the per-execution worker token, and obscura renders untrusted pages, so obscura never gets it: not in argv (visible in `ps`/`docker top`) and not in its environment, which is built from an allowlist (above) and so carries no `WORKER_*`, `EXECUTION_ID`, `OASM_*` or `*_PROXY` variable. `serve` could read `OBSCURA_PROXY`, but that would put the credential in its environment. Instead the adapter runs a credential-free SOCKS5 relay on `127.0.0.1` that forwards each CONNECT to `ALL_PROXY` with the credential, and obscura gets the relay address in `--proxy`. Every request of the page (subresources, `fetch`/XHR, iframes, redirects, private IPs and names) goes through it; verified against the real binary. Page `WebSocket`s open no connection at all in obscura 0.3.0 (verified with the real image): `typeof WebSocket` is `function` and `onopen` fires, but a listener reachable directly saw no connection and none came through the proxy, so they cannot bypass it. `--allow-private-network` turns off obscura's own SSRF guard, and is passed only with the relay: the egress proxy is then the policy point and enforces the workspace allowlist. Without `ALL_PROXY` (worker egress proxy off) obscura connects directly with its guard on, so a private, loopback or link-local target (or a name resolving to one, or a redirect to one) is refused. The adapter recognises obscura 0.3.0's refusal (`Request blocked: Access to private/internal IP address …`, `… localhost domain …`, `Request blocked: SSRF blocked: …`) and fails the job with a plain error instead of an empty screenshot.

Obscura runs as the adapter's uid, so the adapter (PID 1) makes itself non-dumpable at start (`PR_SET_DUMPABLE` 0): its `/proc` entries become root-owned and a compromised renderer cannot read `/proc/1/environ` (verified on the image: a uid-65532 process gets `permission denied`; readable before the change). If the call fails the adapter logs it once and continues. Obscura runs in its own process group, and the whole group is killed when a run ends on any path, so nothing it spawned survives into the next job of a reused container. A renderer can leave that group with `setsid`, so after each run the adapter, as PID 1 of the container, also kills every other process in the PID namespace (`kill(-1, SIGKILL)`) and reaps them; verified on the image with a stand-in for obscura whose `setsid` child was still running before the change and gone after. Outside PID 1 (tests, local runs) only the group kill applies.

## Output

One finding per run, `Data` = `{"screenshot":"<base64 JPEG>","url":"<target>"}`.

| Outcome | Result |
|---------|--------|
| Page rendered (any HTTP status, 404 included) | JPEG in `screenshot` |
| Page did not load in 30 s, JS never yields, no or invalid JPEG | `screenshot: ""`, job succeeds (same as the built-in tool) |
| Browser exited or dropped the CDP connection before the screenshot (typically OOM-killed at the memory limit) | plain error `browser exited before the screenshot was taken (it may have run out of memory; raise the connector's memory limit)`, nothing emitted, not retried |
| Egress proxy failure: proxy unreachable, credential refused, CONNECT refused | `retryable:` error, nothing emitted |
| Browser did not start or CDP could not be driven before navigation | `retryable:` error, nothing emitted |
| No egress proxy and a private target (obscura's SSRF guard) | plain error `private target refused without the egress proxy: run the worker with the egress proxy and list the range in WORKER_EGRESS_ALLOW`, nothing emitted, not retried |
| Invalid target | config error, not retried |

A proxy failure is recognised from the relay's own record for the target's host:port, or from the main document's navigation error naming the SOCKS proxy. A subresource the proxy refused does not count: a page that then times out is a render failure. Nor does a JavaScript redirect to a host the proxy refuses: obscura has already answered `Page.navigate` for the first document and does not report why the next one failed, so the screenshot is empty.

The worker proxy answers a policy denial, an unresolvable name, and an unreachable or refusing target with SOCKS replies obscura reports the same way (`SOCKS error: host unreachable` / `connection refused`). They cannot be told apart from inside the container, so all of them are retried. A dead host therefore fails after the retries instead of producing an empty screenshot.

## Fonts

`/fonts` holds a trimmed Noto set (~21 MB): Noto Sans and Noto Sans Arabic (regular and bold), Noto Sans Hebrew, Thai and Devanagari, and Noto Sans CJK Regular (SC/TC/JP/KR in one `.ttc`), with their licence files under `/fonts/licenses`. Obscura's built-in fonts already cover Latin, Cyrillic, Vietnamese and Arabic.

## Memory

The default is `memory: 1Gi`. A simple page peaks around 45 MiB, but real sites use far more: in the end-to-end run github.com peaked at ~504 MiB and aljazeera.net at ~1.5 GiB (OOM-killed at 512 MiB). 1Gi covers most sites; very heavy pages need a higher memory limit. A page beyond the limit gets obscura OOM-killed; the adapter survives and fails the job with an error that says to raise the memory limit.

## Session mode

No SDK, no gateway, no job. The worker starts the container with Init=false (the adapter is PID 1) on its internal connector network and sets:

| env | mandatory | description |
|-----|-----------|-------------|
| `OASM_OBSCURA_MODE` | yes | `session`; any other value runs job mode |
| `OBSCURA_MCP_TOKEN` | yes | At least 64 hex characters (32 random bytes). Obscura requires it as `Authorization: Bearer` on every request (401 without). Missing, short or not hex: the adapter exits 1 before starting Obscura |
| `ALL_PROXY` | no | Egress proxy, as in job mode. Unset means direct, with Obscura's SSRF guard on (local runs only) |

```
/obscura mcp --http --host 0.0.0.0 --port 3000 --font-dir /fonts \
  [--allow-private-network --proxy socks5h://127.0.0.1:<relay port>]   # only behind the egress proxy
env: the job-mode allowlist (those set) + OBSCURA_MCP_TOKEN
```

The worker, not the adapter, owns the session lifecycle: it starts a container on an agent's first browser call (1 CPU, 1 GiB, agent lane, outside the connector job budget), runs at most 8 per worker, removes one after 10 minutes idle, on `browser_close`, when the subagent run that owns it ends, and on worker shutdown, and takes a screenshot through `browser_screenshot` after each action for the user's live view. On a sandboxed worker the egress proxy lets sessions reach public addresses only. Details: `docs/worker/browser.md` in open-asm.

The egress credential stays in the adapter exactly as in job mode: Obscura gets the credential-free loopback relay, never `ALL_PROXY`, and the adapter is non-dumpable. Obscura 0.3.0 keeps one browser per process and sets no `Mcp-Session-Id`, so one container is one session. The adapter runs until SIGTERM/SIGINT (exit 0) or until Obscura exits (exit 1, whatever Obscura's status: the session is gone). Either way it closes the relay, kills Obscura's process group and, as PID 1, every other process in the container.

Core learns the tools from the manifest's `agentBrowser` section: `tools` is `agent-browser-tools.json` (inlined by `combine-manifest`), Obscura's own `tools/list` minus `browser_screenshot` and `browser_pdf`, and `readOnly` names the tools that run without approval (Obscura sets no MCP annotations, so that list is ours). After bumping Obscura, run `scripts/gen-obscura-mcp-tools.sh` (reads the pinned image from the Dockerfile), review `readOnly` against new tools, and run `task manifest`. `TestAgentBrowserToolsIT` fails when the file drifts from the pinned image:

```bash
cd obscura && OBSCURA_IT=1 GOWORK=off go test -count=1 -run TestAgentBrowserToolsIT -v .
```

## Testing

```bash
GOWORK=off go test -race -count=1 ./...
```

Tests use `testdata/fake-obscura`, a fake `obscura serve` (ready file + CDP websocket) and `obscura mcp` (a process that stays up or exits) whose error texts are copied from obscura 0.3.0. Re-check them against the real binary when bumping the version.

The session-mode integration test runs the real image: a container on an internal Docker network whose only way out is a credentialed SOCKS egress, the target page on a second internal network only the egress joins. It checks `initialize`, `browser_navigate` and `browser_snapshot` through the relay, 401 without the token, that Obscura's `/proc/<pid>/environ` and argv hold no egress credential, and that SIGTERM ends the container with exit 0 within 2 s. Helpers come from `testdata/it-helper`, bind-mounted into containers of the same image.

```bash
# from the repo root
docker build -f obscura/Dockerfile -t ghcr.io/oasm-platform/connector-obscura:0.3.0 .
cd obscura && OBSCURA_IT=1 GOWORK=off go test -count=1 -run TestSessionIT -v .
```
