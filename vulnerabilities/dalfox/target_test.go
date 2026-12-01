package main

import (
	"strings"
	"testing"
)

func TestNormalizeTargetAddsHTTPS(t *testing.T) {
	got, err := normalizeTarget("example.com")
	if err != nil || got != "https://example.com" {
		t.Fatalf("normalizeTarget = %q, %v", got, err)
	}
}

func TestNormalizeTargetKeepsPortPathQuery(t *testing.T) {
	in := "http://example.com:8080/search?q=a&page=2"
	got, err := normalizeTarget("  " + in + " ")
	if err != nil || got != in {
		t.Fatalf("normalizeTarget = %q, %v", got, err)
	}
}

func TestNormalizeTargetAcceptsColonsOutsideAuthority(t *testing.T) {
	for in, want := range map[string]string{
		"example.com/a?t=10:30": "https://example.com/a?t=10:30",
		"example.com:8443/x":    "https://example.com:8443/x",
		"[::1]:8080/search?q=a": "https://[::1]:8080/search?q=a",
		"http://[::1]/?q=a:b":   "http://[::1]/?q=a:b",
	} {
		if got, err := normalizeTarget(in); err != nil || got != want {
			t.Errorf("normalizeTarget(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
}

func TestNormalizeTargetRejectsInvalid(t *testing.T) {
	for _, in := range []string{
		"",
		"   ",
		"https://exa mple.com",
		"https://example.com/\nX: y",
		"https://example.com/\tq",
		"file:///etc/passwd",
		"ftp://example.com",
		"javascript:alert(1)",
		"https://user:pass@example.com",
		"https://",
		"https:///path",
	} {
		if got, err := normalizeTarget(in); err == nil {
			t.Errorf("normalizeTarget(%q) = %q, want error", in, got)
		}
	}
}

func TestNormalizeTargetNeverStartsWithDash(t *testing.T) {
	for _, in := range []string{"-o", "--output=/tmp/x", "-example.com"} {
		got, err := normalizeTarget(in)
		if err == nil && strings.HasPrefix(got, "-") {
			t.Fatalf("normalizeTarget(%q) = %q starts with a dash", in, got)
		}
	}
}
