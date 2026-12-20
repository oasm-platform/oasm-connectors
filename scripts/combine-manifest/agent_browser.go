package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// AgentBrowser declares that the connector also serves AI agent browser
// sessions. Core builds one agent tool per entry of Tools, with the
// upstream's own name, description and inputSchema, and skips approval for
// the names in ReadOnly (the upstream sets no MCP annotations, so this list
// is ours).
type AgentBrowser struct {
	Protocol string   `yaml:"protocol" json:"protocol"`
	Port     int      `yaml:"port"     json:"port"`
	ReadOnly []string `yaml:"readOnly" json:"readOnly"`
	// ToolsFile is generated from the pinned image (scripts/gen-obscura-mcp-tools.sh)
	// rather than written by hand, so it lives beside manifest.yaml and is
	// inlined into manifest.json as Tools.
	ToolsFile string             `yaml:"toolsFile" json:"-"`
	Tools     []AgentBrowserTool `yaml:"-"         json:"tools"`
}

type AgentBrowserTool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

// loadAgentBrowser validates the section and inlines its tools file, read
// relative to the connector directory dir.
func loadAgentBrowser(a *AgentBrowser, dir string) error {
	if a.Protocol != "mcp" {
		return fmt.Errorf("invalid protocol %q (must be mcp)", a.Protocol)
	}
	if a.Port < 1 || a.Port > 65535 {
		return fmt.Errorf("invalid port %d", a.Port)
	}
	if a.ToolsFile == "" {
		return fmt.Errorf("toolsFile required")
	}
	if !filepath.IsLocal(a.ToolsFile) {
		return fmt.Errorf("toolsFile %q must be a path inside the connector directory", a.ToolsFile)
	}
	tools, err := readTools(filepath.Join(dir, a.ToolsFile))
	if err != nil {
		return err
	}
	if len(tools) == 0 {
		return fmt.Errorf("%s: no tools", a.ToolsFile)
	}
	names := make(map[string]bool, len(tools))
	for _, tool := range tools {
		switch {
		case tool.Name == "":
			return fmt.Errorf("%s: tool without a name", a.ToolsFile)
		case names[tool.Name]:
			return fmt.Errorf("%s: duplicate tool %q", a.ToolsFile, tool.Name)
		case tool.Description == "":
			return fmt.Errorf("%s: tool %q: description required", a.ToolsFile, tool.Name)
		case tool.InputSchema == nil:
			return fmt.Errorf("%s: tool %q: inputSchema required", a.ToolsFile, tool.Name)
		}
		names[tool.Name] = true
	}
	seen := make(map[string]bool, len(a.ReadOnly))
	for _, name := range a.ReadOnly {
		if !names[name] {
			return fmt.Errorf("readOnly tool %q is not in %s", name, a.ToolsFile)
		}
		if seen[name] {
			return fmt.Errorf("duplicate readOnly tool %q", name)
		}
		seen[name] = true
	}
	a.Tools = tools
	return nil
}

func readTools(path string) ([]AgentBrowserTool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var tools []AgentBrowserTool
	if err := dec.Decode(&tools); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("%s: unexpected data after the tool list", path)
	}
	return tools, nil
}
