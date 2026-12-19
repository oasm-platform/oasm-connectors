# Screenshot Connector (Obscura)

Captures one web page with the Obscura 0.2.9 (`h4ckf0r0day/obscura`) headless browser via the OASM Worker gRPC bridge. It replaces core's built-in Chromium `screenshot` tool, so the slug is `screenshot` and the finding data is core's `ScreenshotPayload`. The image is published as `ghcr.io/oasm-platform/connector-obscura`.

## Requirements

- Go 1.26+, Docker, Worker reachable at `WORKER_GRPC_ADDR`
- `obscura` binary copied from `h4ckf0r0day/obscura:0.2.9`, pinned by digest in the Dockerfile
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
/obscura fetch <url> -s <tmp>/shot.png --wait-until load --timeout 30 \
  --allow-private-network --proxy socks5h://127.0.0.1:<relay port>
env: OBSCURA_SHOT_W=1920 OBSCURA_SHOT_H=1080
```

The run is bounded at 45 s, under the manifest's 60 s `timeoutSeconds`. The PNG is laid on white (obscura leaves a page without a background transparent) and re-encoded as JPEG q80.

`obscura fetch` reads its proxy only from `--proxy`; `OBSCURA_PROXY` is honoured by `serve` alone. The proxy credential is the per-execution token and must not appear in argv (`ps`, `docker top`), so the adapter runs a credential-free SOCKS5 relay on `127.0.0.1` that forwards each CONNECT to `ALL_PROXY` with the credential. Obscura gets the relay address and no proxy variables in its environment. `--allow-private-network` turns off obscura's own SSRF guard: the egress proxy is the policy point and enforces the workspace allowlist.

## Output

One finding per run, `Data` = `{"screenshot":"<base64 JPEG>","url":"<target>"}`.

| Outcome | Result |
|---------|--------|
| Page rendered (any HTTP status, 404 included) | JPEG in `screenshot` |
| Page did not load in 30 s, JS never yields, no or unreadable PNG | `screenshot: ""`, job succeeds (same as the built-in tool) |
| Egress proxy failure: proxy unreachable, credential refused, CONNECT refused | `retryable:` error, nothing emitted |
| Invalid target | config error, not retried |

The worker proxy answers a policy denial, an unresolvable name, and an unreachable or refusing target with SOCKS replies obscura reports the same way (`SOCKS error: host unreachable` / `connection refused`). They cannot be told apart from inside the container, so all of them are retried. A dead host therefore fails after the retries instead of producing an empty screenshot.

## Fonts

`obscura fetch` renders with its built-in fonts. It has no `--font-dir` (only `serve` does) and does not scan `/usr/share/fonts`, so the image ships no font packages. Latin text renders; CJK and other scripts outside the built-in set render as boxes.

## Testing

```bash
GOWORK=off go test -race -count=1 ./...
```

Tests use `testdata/fake-obscura`, whose stderr lines are copied from obscura 0.2.9. Re-check them against the real binary when bumping the version.
