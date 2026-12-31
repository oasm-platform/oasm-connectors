# Nuclei Connector

Reference connector proving Core → Worker (docker.sock) → Connector SDK → tool → back.
Embeds [projectdiscovery/nuclei](https://github.com/projectdiscovery/nuclei) v3.11.1 as a Go library (`github.com/projectdiscovery/nuclei/v3/lib`) and scans in-process.

## Requirements

- Go 1.26+, Docker, Worker reachable at `WORKER_GRPC_ADDR`
- Nuclei v3.11.1 embedded as a Go library dependency (`github.com/projectdiscovery/nuclei/v3/lib`); scans run in-process

This connector is its own Go module. All dependencies, including the SDK (pulled in via a local `replace` to `../../sdk`), are declared in this directory's `go.mod`, so run build and test commands from here.

## Configuration

| Parameter | env | default | mandatory | description |
|-----------|-----|---------|-----------|-------------|
| Worker address | `WORKER_GRPC_ADDR` | `localhost:50051` | yes | Worker gRPC endpoint (missing → fatal) |
| Worker token | `WORKER_TOKEN` | `` | no | Auth token if Worker requires it |
| Execution ID | `EXECUTION_ID` | — | yes | Job identity; the Worker routes `ExecuteJob` by it |
| Target | `inputs.target` | — | yes | Scan target: `http(s)://` URL or bare domain |

The capability's `inputsSchema` (see `manifest.yaml`): `{target: string (uri)}`.

## Example config profile

```yaml
# Connector profile submitted to the Worker (ExecutionCommand spec)
slug: nuclei
image: ghcr.io/oasm-platform/connector-nuclei:3.11.1
inputs:
  target: https://example.com
config: # matches configSchema in manifest.yaml
  severity: [info, low, medium, high, critical]
  interactsh: true
  tags: [cves]
  rateLimit: 150
  concurrency: 25
  followRedirects: true
```

`interactsh` (default `true`) enables out-of-band detection for blind SSRF/RCE/XXE
templates; it needs outbound access to a public interactsh server. Set it to
`false` in air-gapped environments (OOB templates then return nothing).

## Egress

Inside the worker's internal network nuclei reaches targets only through the
worker proxy. `ALL_PROXY` (SOCKS5) is used when set, because nuclei tunnels
network, ssl, dns, javascript and websocket templates only over SOCKS;
`HTTPS_PROXY`/`HTTP_PROXY` is the fallback and carries http templates only.

- Names are resolved by the SDK's DNS forwarder (DNS over TCP through the proxy).
  The scan fails as retryable when no resolver answers; its findings are kept.
- Outside the image set `DISABLE_ZTLS_FALLBACK=true`, or nuclei dials targets the
  proxy refused directly.
- `dns` templates query `OASM_DNS_RESOLVERS` over TCP through the proxy, or
  nuclei's public defaults (1.1.1.1, 8.8.8.8, ...) when it is unset.
- Not proxied by nuclei v3.11.1 (fastdialer v0.5.14 ignores the proxy there):
  UDP, and TLS opened by a `tls://` network host or a javascript `OpenTLS`/`ldaps`
  call. Those find nothing on the internal network. TLS is fixed in fastdialer
  v0.6.0, which needs a newer nuclei.

## Deployment

### Docker

```bash
docker build -t ghcr.io/oasm-platform/connector-nuclei:3.11.1 -f vulnerabilities/nuclei/Dockerfile .
docker run --rm -e WORKER_GRPC_ADDR=worker:50051 -e EXECUTION_ID=job-1 \
  ghcr.io/oasm-platform/connector-nuclei:3.11.1
```

### Manual

```bash
cd vulnerabilities/nuclei && go run .
```

## Behavior

- `adapter.go` — `NucleiAdapter` (tool-specific parsing stub); `Validate` + `Execute`
- `main.go` — wires `NucleiAdapter` + SDK (`sdk/connector`, `sdk/runtime`)
- `manifest.yaml` — source of truth for `manifest.json` (image `ghcr.io/oasm-platform/connector-nuclei:3.11.1-1` is a single binary embedding the nuclei library)
- `Dockerfile` — `golang:1.27-alpine` builder → `alpine:3.25` non-root single-binary image; templates baked at build time via `cmd/templates` + installer API

## Testing

```bash
cd vulnerabilities/nuclei && go test ./... -v -count=1
cd vulnerabilities/nuclei && go vet ./...
```

## 14-step trace

Core (`manifest.json` via `ConnectorRegistry`) → `WorkerStream ExecutionCommand{spec{image, inputs}}` → Worker `ExecutionManager` → `DockerRuntime.Create(Image: spec.Image)` via `docker.sock` → Connector SDK → `NucleiAdapter.Execute` → proxy → Core persist.
