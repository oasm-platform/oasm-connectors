package main

import (
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/oasm-platform/oasm-connectors/sdk/connector"
)

// naabuConfig mirrors manifest.yaml configSchema (camelCase, as in OASM_CONFIG).
type naabuConfig struct {
	TopPorts string `json:"topPorts"` // naabu -top-ports: 100 | 1000 | full; default 100
	Ports    string `json:"ports"`    // naabu -p; replaces TopPorts when set
}

// naabuLine is the subset of a naabu -json record the Finding needs.
type naabuLine struct {
	Host string `json:"host"`
	IP   string `json:"ip"`
	Port int    `json:"port"`
}

// validate rejects values that would reach argv malformed.
func (c *naabuConfig) validate() error {
	if c.Ports != "" {
		if !validPortSpec(c.Ports) {
			return fmt.Errorf("invalid ports %q (digits, commas and hyphens only)", c.Ports)
		}
		return nil
	}
	switch c.TopPorts {
	case "", "100", "1000", "full":
		return nil
	}
	return fmt.Errorf("invalid topPorts %q (want 100, 1000 or full)", c.TopPorts)
}

// validPortSpec accepts only digits, commas and hyphens, so a hostile spec
// cannot smuggle a flag into the naabu command line.
func validPortSpec(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if (r < '0' || r > '9') && r != ',' && r != '-' {
			return false
		}
	}
	return true
}

// buildArgs is the naabu command line: CONNECT scan (the container has no raw
// sockets), JSON lines out, DNS through the local forwarder, and the worker's
// SOCKS5 proxy when one is configured.
func buildArgs(target, resolver string, cfg *naabuConfig, allProxy string) []string {
	args := []string{"-host", target, "-s", "c", "-json", "-silent", "-r", resolver}
	if cfg.Ports != "" {
		args = append(args, "-p", cfg.Ports)
	} else {
		top := cfg.TopPorts
		if top == "" {
			top = "100"
		}
		args = append(args, "-top-ports", top)
	}
	if addr, auth := splitProxy(allProxy); addr != "" {
		args = append(args, "-proxy", addr)
		if auth != "" {
			args = append(args, "-proxy-auth", auth)
		}
	}
	return args
}

// splitProxy turns ALL_PROXY (socks5h://user:pass@host:port) into naabu's
// -proxy host:port and -proxy-auth user:pass. Empty or unparsable input yields
// no proxy flags.
func splitProxy(raw string) (addr, auth string) {
	if raw == "" {
		return "", ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "", ""
	}
	if u.User != nil {
		pass, _ := u.User.Password()
		auth = u.User.Username() + ":" + pass
	}
	return u.Host, auth
}

// openPortFinding mirrors the nmap connector's finding: Ports uses the
// "<proto>/<port>" form the worker parses.
func openPortFinding(target string, l naabuLine) connector.Finding {
	port := fmt.Sprint(l.Port)
	endpoint := "tcp/" + port
	host := strings.TrimSpace(l.Host)
	if host == "" {
		host = target
	}
	return connector.Finding{
		Name:      "open " + endpoint,
		Severity:  "info",
		MatchedAt: host + ":" + port,
		Host:      host,
		IP:        l.IP,
		Ports:     []string{endpoint},
		Tags:      []string{"port", "tcp"},
		Timestamp: time.Now(),
	}
}

// benignNoTarget is what naabu prints (and exits non-zero) when the host has
// no usable address; the core treated it as "nothing to scan", not a failure.
const benignNoTarget = "no valid ipv4 or ipv6 targets were found"
