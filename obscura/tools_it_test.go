package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"reflect"
	"strings"
	"testing"
	"time"
)

// excludedTools are left out of agent-browser-tools.json (binary results; the
// connector screenshots for the live view itself). Keep in step with
// EXCLUDE in scripts/gen-obscura-mcp-tools.sh.
var excludedTools = []string{"browser_screenshot", "browser_pdf"}

// TestAgentBrowserToolsIT checks that agent-browser-tools.json, which
// combine-manifest inlines as agentBrowser.tools, is what the pinned Obscura
// image lists, minus excludedTools. On failure, re-run
// scripts/gen-obscura-mcp-tools.sh.
//
//	OBSCURA_IT=1 go test -run TestAgentBrowserToolsIT -v ./obscura/
func TestAgentBrowserToolsIT(t *testing.T) {
	if os.Getenv("OBSCURA_IT") != "1" {
		t.Skip("set OBSCURA_IT=1 (needs Docker and the pinned Obscura image)")
	}
	image := obscuraBaseImage(t)

	var want []json.RawMessage
	raw, err := os.ReadFile("agent-browser-tools.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &want); err != nil {
		t.Fatal(err)
	}

	token := randHex(t, 32)
	name := "oasm-obscura-tools-it-" + randHex(t, 4)
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", name).Run() })
	run := exec.Command("docker", "run", "-d", "--name", name, "-p", "127.0.0.1::3000",
		"-e", "OBSCURA_MCP_TOKEN", image, "mcp", "--http", "--host", "0.0.0.0", "--port", "3000")
	run.Env = append(os.Environ(), "OBSCURA_MCP_TOKEN="+token)
	if out, err := run.CombinedOutput(); err != nil {
		t.Fatalf("docker run: %v\n%s", err, out)
	}
	addr := ""
	for _, line := range strings.Split(docker(t, "port", name, "3000/tcp"), "\n") {
		if strings.HasPrefix(line, "127.0.0.1:") {
			addr = strings.TrimSpace(line)
		}
	}
	if addr == "" {
		t.Fatalf("no 127.0.0.1 port published for 3000/tcp\n%s", logs(name))
	}
	endpoint := "http://" + addr + "/mcp"

	initReq := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"oasm-it","version":"0"}}}`
	deadline := time.Now().Add(20 * time.Second)
	for {
		if _, err := mcpPost(endpoint, token, initReq); err == nil {
			break
		} else if time.Now().After(deadline) {
			t.Fatalf("initialize: %v\n%s", err, logs(name))
		}
		time.Sleep(200 * time.Millisecond)
	}
	_, _ = mcpPost(endpoint, token, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	body, err := mcpPost(endpoint, token, `{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`)
	if err != nil {
		t.Fatalf("tools/list: %v", err)
	}
	var list struct {
		Result struct {
			Tools []map[string]json.RawMessage `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(body, &list); err != nil || len(list.Result.Tools) == 0 {
		t.Fatalf("tools/list response %s: %v", body, err)
	}

	live := map[string]bool{}
	var got []json.RawMessage
	for _, tool := range list.Result.Tools {
		var name string
		_ = json.Unmarshal(tool["name"], &name)
		live[name] = true
		// readOnly in obscura/manifest.yaml is our call because Obscura sets
		// no annotations; if it starts to, review the list against them.
		if a, ok := tool["annotations"]; ok {
			t.Errorf("%s now has MCP annotations %s: review agentBrowser.readOnly", name, a)
		}
		if contains(excludedTools, name) {
			continue
		}
		entry, _ := json.Marshal(map[string]json.RawMessage{
			"name": tool["name"], "description": tool["description"], "inputSchema": tool["inputSchema"],
		})
		got = append(got, entry)
	}
	for _, name := range excludedTools {
		if !live[name] {
			t.Errorf("excluded tool %s is no longer listed by Obscura", name)
		}
	}
	if !sameTools(t, got, want) {
		t.Errorf("agent-browser-tools.json differs from the live tools/list (minus %v); re-run scripts/gen-obscura-mcp-tools.sh",
			excludedTools)
	}
}

// obscuraBaseImage is the pinned `FROM <image> AS obscura` of the Dockerfile.
func obscuraBaseImage(t *testing.T) string {
	t.Helper()
	f, err := os.Open("Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) == 4 && strings.EqualFold(fields[0], "FROM") && strings.EqualFold(fields[2], "AS") && fields[3] == "obscura" {
			return fields[1]
		}
	}
	t.Fatal("no 'FROM <image> AS obscura' in Dockerfile")
	return ""
}

// sameTools compares two tool lists as sets of JSON values, ignoring order.
func sameTools(t *testing.T, a, b []json.RawMessage) bool {
	t.Helper()
	index := func(list []json.RawMessage) map[string]any {
		m := make(map[string]any, len(list))
		for _, raw := range list {
			var v map[string]any
			if err := json.Unmarshal(raw, &v); err != nil {
				t.Fatal(err)
			}
			m[v["name"].(string)] = v
		}
		return m
	}
	ia, ib := index(a), index(b)
	for name := range ia {
		if !reflect.DeepEqual(ia[name], ib[name]) {
			t.Logf("tool %s differs", name)
		}
	}
	for name := range ib {
		if _, ok := ia[name]; !ok {
			t.Logf("tool %s is not listed by Obscura", name)
		}
	}
	return len(a) == len(b) && reflect.DeepEqual(ia, ib)
}

func mcpPost(endpoint, token, body string) ([]byte, error) {
	req, err := http.NewRequest(http.MethodPost, endpoint, strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := (&http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{Proxy: nil}}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusAccepted {
		return nil, fmt.Errorf("status %d: %s", resp.StatusCode, bytes.TrimSpace(raw))
	}
	return raw, nil
}
