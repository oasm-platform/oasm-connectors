package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/oasm-platform/oasm-connectors/sdk/connector"
)

const (
	// maxDataBytes caps Finding.Data. The SDK batches by size up to 1 MiB and the
	// worker's gRPC receive limit is 4 MiB, so one finding must stay well under
	// both. A typical httpx line is 2-20 KiB; only -irr bodies get anywhere near.
	maxDataBytes = 512 << 10
	// maxFieldBytes is the per-field cap applied when a line is over maxDataBytes.
	maxFieldBytes = 128 << 10
	// maxLineBytes bounds a single stdout line. httpx is told to read at most
	// maxResponseRead bytes of a body (-rstr), so a line is far below this.
	maxLineBytes    = 64 << 20
	maxResponseRead = 4 << 20
)

// bulkFields are the -irr fields that carry raw request/response bytes.
var bulkFields = []string{"body", "raw_header", "request", "response"}

// httpxLine is the subset of an httpx -json record the Finding envelope needs.
// Everything else travels untouched in Finding.Data.
type httpxLine struct {
	URL    string   `json:"url"`
	Input  string   `json:"input"`
	Host   string   `json:"host"`
	HostIP string   `json:"host_ip"`
	A      []string `json:"a"`
}

// buildArgs is the built-in httpx command line (-u host:port, JSON out) plus
// the connector wiring: the DNS forwarder as resolver, the worker proxy for
// traffic (SOCKS5, see socksProxy), and a response read cap that bounds
// adapter memory.
func buildArgs(target, resolver, proxy string) []string {
	args := []string{
		"-duc", "-u", target,
		"-status-code", "-favicon", "-asn", "-title", "-web-server", "-irr", "-tech-detect",
		"-ip", "-cname", "-location", "-tls-grab", "-cdn", "-probe", "-json",
		"-follow-redirects", "-timeout", "10", "-threads", "100", "-silent",
		"-rstr", strconv.Itoa(maxResponseRead),
		"-r", resolver,
	}
	if proxy != "" {
		args = append(args, "-http-proxy", proxy)
	}
	return args
}

// socksProxy turns ALL_PROXY (socks5h://user:pass@host:port) into the value for
// -http-proxy. httpx must use the SOCKS5 listener, not the HTTP forward proxy:
// for http:// targets the forward proxy answers dial failures and policy
// denials itself with synthetic 502/403 responses, which httpx would record as
// the target's real answer. Over SOCKS5 they are connection errors (failed
// probe). Go's transport resolves names remotely for socks5 as well, so the
// scheme is normalised to socks5. Empty input means no proxy.
func socksProxy(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "socks5" && u.Scheme != "socks5h") {
		return "", errors.New("httpx: ALL_PROXY must be a socks5 or socks5h proxy URL")
	}
	u.Scheme = "socks5"
	return u.String(), nil
}

// parseLine turns one httpx JSON line into a Finding. A failed probe (httpx
// -probe prints `"failed": true`) is kept: core marks the service as an error
// page from it, as before.
func parseLine(raw []byte, target string) (connector.Finding, error) {
	var l httpxLine
	if err := json.Unmarshal(raw, &l); err != nil {
		return connector.Finding{}, err
	}
	name := firstNonEmpty(l.URL, l.Input, target)
	host := firstNonEmpty(l.Host, connector.HostOnly(l.URL), connector.HostOnly(l.Input), connector.HostOnly(target))
	ip := l.HostIP
	if ip == "" && len(l.A) > 0 {
		ip = l.A[0]
	}
	return connector.Finding{
		Name:      name,
		Severity:  "info",
		Host:      host,
		IP:        ip,
		MatchedAt: name,
		Tags:      []string{"http"},
		Data:      capData(raw),
		Timestamp: time.Now(),
	}, nil
}

// minimalFields is what survives when even dropping every bulk field and
// `header` leaves a line over the cap: enough for the core to keep the row.
var minimalFields = []string{"url", "input", "host", "port", "status_code", "failed", "title", "webserver", "content_type", "a", "scheme"}

// capData returns the line verbatim unless it exceeds maxDataBytes. Then, in
// order until it fits: the bulk fields are truncated, dropped, `header` is
// dropped, and finally only minimalFields are kept. The result is always valid
// JSON and never above maxDataBytes.
func capData(raw []byte) string {
	if len(raw) <= maxDataBytes {
		return string(raw)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber() // keep numbers exactly as httpx wrote them
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return "{}"
	}
	fits := func() (string, bool) {
		out, err := json.Marshal(m)
		return string(out), err == nil && len(out) <= maxDataBytes
	}
	for _, f := range bulkFields {
		if s, ok := m[f].(string); ok {
			m[f] = truncateUTF8(s, maxFieldBytes)
		}
	}
	if out, ok := fits(); ok {
		return out
	}
	for _, f := range bulkFields {
		delete(m, f)
	}
	if out, ok := fits(); ok {
		return out
	}
	delete(m, "header")
	if out, ok := fits(); ok {
		return out
	}
	min := make(map[string]any, len(minimalFields))
	for _, f := range minimalFields {
		if v, ok := m[f]; ok {
			min[f] = v
		}
	}
	out, _ := json.Marshal(min)
	if len(out) > maxDataBytes {
		return "{}"
	}
	return string(out)
}

func truncateUTF8(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	cut := limit
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v = strings.TrimSpace(v); v != "" {
			return v
		}
	}
	return ""
}
