package main

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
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
			return fmt.Errorf("invalid ports %q (comma list of ports or ranges, 1-65535)", c.Ports)
		}
		return nil
	}
	switch c.TopPorts {
	case "", "100", "1000", "full":
		return nil
	}
	return fmt.Errorf("invalid topPorts %q (want 100, 1000 or full)", c.TopPorts)
}

// portSpec is a comma list of ports or hyphen ranges. Stricter than nmap's
// digits/commas/hyphens check (which would let "1--2" or ",80" through), and it
// keeps a hostile spec from smuggling a flag into the naabu command line.
var portSpec = regexp.MustCompile(`^\d+(-\d+)?(,\d+(-\d+)?)*$`)

// validPortSpec also range-checks each part: naabu exits non-zero on an
// out-of-range port, which would surface as a retryable failure instead of a
// config error.
func validPortSpec(s string) bool {
	if !portSpec.MatchString(s) {
		return false
	}
	for _, part := range strings.Split(s, ",") {
		lo, hi, isRange := strings.Cut(part, "-")
		start, _ := strconv.Atoi(lo)
		end := start
		if isRange {
			end, _ = strconv.Atoi(hi)
		}
		if start < 1 || end > 65535 || start > end {
			return false
		}
	}
	return true
}

// buildArgs is the naabu command line: CONNECT scan (the container has no raw
// sockets), JSON lines out, DNS through the local forwarder, and the worker's
// SOCKS5 proxy when one is configured. Not -silent: it hides lossWarning, and
// without it stdout still carries only the JSON lines.
func buildArgs(target, resolver string, cfg *naabuConfig, allProxy string) ([]string, error) {
	// SingleHost keeps IPv6 literals bracketed; naabu -host rejects brackets.
	args := []string{"-duc", "-host", strings.Trim(target, "[]"), "-s", "c", "-json", "-nc", "-r", resolver}
	if cfg.Ports != "" {
		args = append(args, "-p", cfg.Ports)
	} else {
		top := cfg.TopPorts
		if top == "" {
			top = "100"
		}
		args = append(args, "-top-ports", top)
	}
	addr, auth, err := splitProxy(allProxy)
	if err != nil {
		return nil, err
	}
	if addr != "" {
		args = append(args, "-proxy", addr)
		if auth != "" {
			args = append(args, "-proxy-auth", auth)
		}
	}
	return args, nil
}

// splitProxy turns ALL_PROXY (socks5h://user:pass@host:port) into naabu's
// -proxy host:port and -proxy-auth user:pass. Empty input yields no proxy
// flags; an unparsable value is an error, since scanning without the proxy
// would bypass the worker's egress policy.
func splitProxy(raw string) (addr, auth string, err error) {
	if raw == "" {
		return "", "", nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "", "", errors.New("naabu: ALL_PROXY is not a valid proxy URL")
	}
	if u.User != nil {
		pass, _ := u.User.Password()
		auth = u.User.Username() + ":" + pass
	}
	return u.Host, auth, nil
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

// lossWarning is in the stderr warning naabu ends with, still exiting 0, when
// probes failed because the container ran out of sockets or source ports.
// Those ports read as closed.
const lossWarning = "results may be incomplete"

// benignNoTarget is what naabu prints (and exits non-zero) when the host has
// no usable address; the core treated it as "nothing to scan", not a failure.
const benignNoTarget = "no valid ipv4 or ipv6 targets were found"
