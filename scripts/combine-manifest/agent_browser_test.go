package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const agentBrowserTools = `[
  {"name": "browser_navigate", "description": "Go to a URL.", "inputSchema": {"type": "object", "properties": {"url": {"type": "string"}}, "required": ["url"]}},
  {"name": "browser_snapshot", "description": "Page snapshot.", "inputSchema": {"type": "object", "properties": {}}}
]
`

const agentBrowserYAML = validYAML + `agentBrowser:
  protocol: mcp
  port: 3000
  readOnly: [browser_snapshot]
  toolsFile: tools.json
`

// writeAgentBrowser writes a connector with an agentBrowser section and, when
// tools is non-empty, its tools file. It returns the repo root.
func writeAgentBrowser(t *testing.T, manifest, tools string) string {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, "obscura")
	writeManifest(t, dir, manifest)
	if tools != "" {
		if err := os.WriteFile(filepath.Join(dir, "tools.json"), []byte(tools), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func runAgentBrowser(t *testing.T, manifest, tools string) (map[string]any, error) {
	t.Helper()
	root := writeAgentBrowser(t, manifest, tools)
	out := filepath.Join(t.TempDir(), "manifest.json")
	if err := run(root, out); err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Connectors []map[string]any `json:"connectors"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	return doc.Connectors[0], nil
}

func TestAgentBrowserInlinesToolsFile(t *testing.T) {
	c, err := runAgentBrowser(t, agentBrowserYAML, agentBrowserTools)
	if err != nil {
		t.Fatal(err)
	}
	var wantTools any
	if err := json.Unmarshal([]byte(agentBrowserTools), &wantTools); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"protocol": "mcp",
		"port":     float64(3000),
		"readOnly": []any{"browser_snapshot"},
		"tools":    wantTools,
	}
	if got := c["agentBrowser"]; !reflect.DeepEqual(got, want) {
		gotJSON, _ := json.MarshalIndent(got, "", "  ")
		t.Fatalf("agentBrowser =\n%s", gotJSON)
	}
}

func TestAgentBrowserOmittedWhenAbsent(t *testing.T) {
	c, err := runAgentBrowser(t, validYAML, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := c["agentBrowser"]; ok {
		t.Fatalf("agentBrowser emitted for a connector without one: %v", c["agentBrowser"])
	}
}

func TestAgentBrowserRejects(t *testing.T) {
	section := func(body string) string { return validYAML + "agentBrowser:\n" + body }
	const rest = "  readOnly: [browser_snapshot]\n  toolsFile: tools.json\n"
	cases := []struct {
		name, manifest, tools, want string
	}{
		{"unknown readOnly tool", section("  protocol: mcp\n  port: 3000\n  readOnly: [browser_snapshot, browser_nope]\n  toolsFile: tools.json\n"), agentBrowserTools, `readOnly tool "browser_nope" is not in`},
		{"duplicate readOnly tool", section("  protocol: mcp\n  port: 3000\n  readOnly: [browser_snapshot, browser_snapshot]\n  toolsFile: tools.json\n"), agentBrowserTools, `duplicate readOnly tool "browser_snapshot"`},
		{"missing tools file", agentBrowserYAML, "", "tools.json"},
		{"no toolsFile", section("  protocol: mcp\n  port: 3000\n  readOnly: [browser_snapshot]\n"), agentBrowserTools, "toolsFile required"},
		{"toolsFile outside the connector", section("  protocol: mcp\n  port: 3000\n  readOnly: []\n  toolsFile: ../tools.json\n"), agentBrowserTools, "must be a path inside the connector directory"},
		{"unknown protocol", section("  protocol: http\n  port: 3000\n" + rest), agentBrowserTools, `invalid protocol "http"`},
		{"missing port", section("  protocol: mcp\n" + rest), agentBrowserTools, "invalid port 0"},
		{"port out of range", section("  protocol: mcp\n  port: 70000\n" + rest), agentBrowserTools, "invalid port 70000"},
		{"unknown field", section("  protocol: mcp\n  port: 3000\n  tools: []\n" + rest), agentBrowserTools, "field tools not found"},
		{"unknown tool field", agentBrowserYAML, `[{"name": "browser_snapshot", "description": "d", "inputSchema": {}, "annotations": {}}]`, `unknown field "annotations"`},
		{"empty tools", agentBrowserYAML, "[]", "no tools"},
		{"duplicate tool", agentBrowserYAML, `[{"name": "browser_snapshot", "description": "d", "inputSchema": {"type": "object"}}, {"name": "browser_snapshot", "description": "d", "inputSchema": {"type": "object"}}]`, `duplicate tool "browser_snapshot"`},
		{"tool without inputSchema", agentBrowserYAML, `[{"name": "browser_snapshot", "description": "d"}]`, `tool "browser_snapshot": inputSchema required`},
		{"tool without description", agentBrowserYAML, `[{"name": "browser_snapshot", "inputSchema": {"type": "object"}}]`, `tool "browser_snapshot": description required`},
		{"trailing data", agentBrowserYAML, agentBrowserTools + "[]", "tools.json"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := runAgentBrowser(t, tc.manifest, tc.tools)
			if err == nil {
				t.Fatal("expected an error")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not mention %q", err, tc.want)
			}
		})
	}
}
