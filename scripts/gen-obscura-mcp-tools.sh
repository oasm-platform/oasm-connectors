#!/usr/bin/env bash
# Regenerates obscura/agent-browser-tools.json: the MCP tools/list of the
# pinned Obscura image, minus the tools the agent browser does not expose,
# as sorted [{name, description, inputSchema}]. combine-manifest inlines the
# file as agentBrowser.tools; TestAgentBrowserToolsIT (OBSCURA_IT=1) fails
# when it drifts from the binary. Re-run after bumping the Obscura image in
# obscura/Dockerfile (the `FROM ... AS obscura` line, read here).
#
# Usage: scripts/gen-obscura-mcp-tools.sh [output]   (needs docker, curl, jq, openssl)
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
out=${1:-$root/obscura/agent-browser-tools.json}

IMAGE=$(awk 'toupper($1) == "FROM" && tolower($3) == "as" && $4 == "obscura" { print $2 }' "$root/obscura/Dockerfile")
[[ -n $IMAGE ]] || { echo "error: no 'FROM <image> AS obscura' in obscura/Dockerfile" >&2; exit 1; }
# browser_screenshot/browser_pdf return binary blocks; the connector takes
# screenshots itself for the live view. Keep in step with excludedTools in
# obscura/tools_it_test.go.
EXCLUDE='["browser_screenshot","browser_pdf"]'

for bin in docker curl jq openssl; do
	command -v "$bin" >/dev/null || { echo "error: $bin not found" >&2; exit 1; }
done

OBSCURA_MCP_TOKEN=$(openssl rand -hex 32)
export OBSCURA_MCP_TOKEN
name=oasm-obscura-gen-tools-$(openssl rand -hex 4)
cleanup() { docker rm -f "$name" >/dev/null 2>&1 || true; }
trap cleanup EXIT

# The token travels by name (-e VAR), so it never shows in docker's argv.
docker run -d --name "$name" -p 127.0.0.1::3000 -e OBSCURA_MCP_TOKEN \
	"$IMAGE" mcp --http --host 0.0.0.0 --port 3000 >/dev/null
addr=$(grep -m1 '^127\.0\.0\.1:' <<<"$(docker port "$name" 3000/tcp)")
url="http://$addr/mcp"

rpc() {
	curl -fsS --noproxy '*' --max-time 30 "$url" \
		-H 'Content-Type: application/json' \
		-H 'Accept: application/json, text/event-stream' \
		-H "Authorization: Bearer $OBSCURA_MCP_TOKEN" \
		--data "$1"
}

init='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"oasm-gen-tools","version":"0"}}}'
for _ in $(seq 1 100); do
	rpc "$init" >/dev/null 2>&1 && break
	sleep 0.2
done
rpc "$init" >/dev/null || { docker logs "$name" >&2; exit 1; }
rpc '{"jsonrpc":"2.0","method":"notifications/initialized"}' >/dev/null || true

list=$(rpc '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}')
tools=$(jq --argjson exclude "$EXCLUDE" '
	if .error then error("tools/list: \(.error)") else . end
	| .result.tools
	| map(select(.name as $n | $exclude | index($n) | not))
	| map({name, description, inputSchema})
	| sort_by(.name)' <<<"$list")
printf '%s\n' "$tools" >"$out"
echo "wrote $out with $(jq length <<<"$tools") tools" >&2
