package main

import (
	"fmt"
	"net/url"
	"strings"
	"unicode"

	"github.com/oasm-platform/oasm-connectors/sdk/connector"
)

// normalizeTarget turns inputs["target"] into the one absolute http(s) URL
// dalfox scans. A bare host gets https://; port, path and query survive.
//
// The result is always a URL — never something dalfox could read as a flag or
// as a target-list file path — which is what makes it safe to hand to a CLI
// that auto-detects its input type.
func normalizeTarget(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("target required")
	}
	if strings.IndexFunc(trimmed, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
		return "", fmt.Errorf("invalid target %q: contains whitespace or control characters", raw)
	}
	if strings.Contains(trimmed, "://") && !strings.HasPrefix(trimmed, "http://") && !strings.HasPrefix(trimmed, "https://") {
		return "", fmt.Errorf("invalid target %q: scheme must be http or https", raw)
	}
	if !strings.Contains(trimmed, "://") && hasOpaqueScheme(trimmed) {
		// "javascript:alert(1)", "mailto:x" — a scheme without "//".
		return "", fmt.Errorf("invalid target %q: scheme must be http or https", raw)
	}
	target := connector.WebURL(trimmed)
	u, err := url.Parse(target)
	if err != nil {
		return "", fmt.Errorf("invalid target %q: %w", raw, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("invalid target %q: scheme must be http or https", raw)
	}
	if u.Hostname() == "" {
		return "", fmt.Errorf("invalid target %q: missing host", raw)
	}
	if u.User != nil {
		return "", fmt.Errorf("invalid target %q: credentials in the URL are not allowed, use the headers or cookies config", raw)
	}
	return target, nil
}

// hasOpaqueScheme reports whether a scheme-less target is really
// "scheme:opaque" ("javascript:alert(1)") rather than "host[:port][/path]".
// Only the authority part is inspected, so a colon in the path or query does
// not count; a bracketed IPv6 literal is a host.
func hasOpaqueScheme(s string) bool {
	authority := s
	if i := strings.IndexAny(authority, "/?#"); i >= 0 {
		authority = authority[:i]
	}
	if strings.HasPrefix(authority, "[") {
		return false
	}
	_, port, found := strings.Cut(authority, ":")
	if !found {
		return false
	}
	return port == "" || strings.IndexFunc(port, func(r rune) bool { return r < '0' || r > '9' }) >= 0
}
