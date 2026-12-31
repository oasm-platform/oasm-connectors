package main

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// queriedTypes is the full record-type set requested by buildDnsxArgs. A
// finding is emitted only when every one of these queries has a usable
// response; a partial set must not be stored over previously good records.
var queriedTypes = []string{"A", "AAAA", "CNAME", "MX", "NS", "SOA", "TXT"}

// dnsxLine is the subset of a `dnsx -json -raw` record this connector reads.
// SOA is an array of objects in dnsx v1.3.1; every other type is a string
// array. Raw holds the text of every response, including failed attempts,
// which is how per-question-type status is recovered (status_code only
// reflects the last response, and dnsx queries NS last).
type dnsxLine struct {
	Host       string    `json:"host"`
	StatusCode string    `json:"status_code"`
	Raw        string    `json:"raw"`
	A          []string  `json:"a"`
	AAAA       []string  `json:"aaaa"`
	CNAME      []string  `json:"cname"`
	MX         []string  `json:"mx"`
	NS         []string  `json:"ns"`
	TXT        []string  `json:"txt"`
	SOA        []soaItem `json:"soa"`
}

type soaItem struct {
	Name    string `json:"name"`
	NS      string `json:"ns"`
	Mailbox string `json:"mailbox"`
}

// dnsxResult is one parsed output line: the normalized host, the last
// response status, the raw response text and the records that belong to the
// host.
type dnsxResult struct {
	Host       string
	StatusCode string
	Raw        string
	Records    map[string][]string
}

// hostnameData is the Finding.Data document the platform stores per host. It
// matches the shape subfinder emits for the subdomains category, so core can
// reuse the same result path.
type hostnameData struct {
	Value      string              `json:"value"`
	DNSRecords map[string][]string `json:"dnsRecords"`
	// Negative marks an authoritative NXDOMAIN with no records. Core clears
	// stale DNS records for it, while timeouts/errors emit nothing and keep them.
	Negative bool `json:"negative,omitempty"`
}

// normalizeName lowercases a DNS name and strips a trailing root dot.
func normalizeName(name string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
}

// parseRawStatuses recovers the response status for every question type from
// dnsx's -raw text. A raw response looks like:
//
//	;; opcode: QUERY, status: NOERROR, id: 123
//	;; flags: qr rd ra; ...
//	...
//	;; QUESTION SECTION:
//	;app.example.com.	IN	 A
//
// Responses are concatenated without a blank separator, and a failed type may
// have several responses (retries). We keep every status seen per qtype.
func parseRawStatuses(raw string) map[string][]string {
	statuses := map[string][]string{}
	status := ""
	inQuestion := false
	for _, rawLine := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		line := strings.TrimRight(rawLine, "\r")
		if strings.HasPrefix(line, ";; opcode: QUERY, status: ") {
			rest := strings.TrimPrefix(line, ";; opcode: QUERY, status: ")
			if comma := strings.Index(rest, ","); comma >= 0 {
				rest = rest[:comma]
			}
			status = strings.ToUpper(strings.TrimSpace(rest))
			inQuestion = false
			continue
		}
		if strings.HasPrefix(line, ";; QUESTION SECTION:") {
			inQuestion = true
			continue
		}
		if !inQuestion {
			continue
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if !strings.HasPrefix(trimmed, ";") {
			inQuestion = false
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) < 3 {
			inQuestion = false
			continue
		}
		qtype := strings.ToUpper(fields[len(fields)-1])
		if status != "" {
			statuses[qtype] = append(statuses[qtype], status)
		}
		inQuestion = false
	}
	return statuses
}

// evaluateResolution decides whether one parsed dnsx line is a clean NXDOMAIN
// negative, a usable record set, or a retryable failure. It never emits a
// partial record set: if any requested type has no NOERROR/NXDOMAIN response,
// or the host exists without usable records, the whole lookup is retryable.
func evaluateResolution(res dnsxResult) (map[string][]string, bool, error) {
	statuses := parseRawStatuses(res.Raw)
	failed := make([]string, 0, len(queriedTypes))
	noError := 0
	nxdomain := 0
	for _, typ := range queriedTypes {
		seen := statuses[typ]
		if len(seen) == 0 {
			failed = append(failed, typ+" (no response)")
			continue
		}
		hasNoError, hasNXDomain := false, false
		for _, status := range seen {
			switch status {
			case "NOERROR":
				hasNoError = true
			case "NXDOMAIN":
				hasNXDomain = true
			}
		}
		if !hasNoError && !hasNXDomain {
			failed = append(failed, fmt.Sprintf("%s (%s)", typ, strings.Join(seen, ",")))
			continue
		}
		if hasNoError {
			noError++
		} else if hasNXDomain {
			nxdomain++
		}
	}
	if len(failed) > 0 {
		return nil, false, fmt.Errorf(
			"retryable: dnsx: DNS lookup failed for %s: %s",
			res.Host,
			strings.Join(failed, "; "),
		)
	}
	if cname := res.Records["CNAME"]; len(cname) > 0 && isDanglingCNAME(statuses) {
		// The alias exists but its chain ends at a missing name, a subdomain
		// takeover candidate. Keep the chain only, drop any other record.
		return map[string][]string{"CNAME": cname}, false, nil
	}
	if noError == 0 {
		// Every requested type answered NXDOMAIN: the name does not exist.
		return map[string][]string{}, true, nil
	}
	if nxdomain > 0 {
		return nil, false, fmt.Errorf(
			"retryable: dnsx: inconsistent DNS status for %s",
			res.Host,
		)
	}
	usable := false
	for typ, values := range res.Records {
		if typ != "SOA" && len(values) > 0 {
			usable = true
			break
		}
	}
	if !usable {
		return nil, false, fmt.Errorf(
			"retryable: dnsx: no usable DNS records for %s",
			res.Host,
		)
	}
	return res.Records, false, nil
}

// isDanglingCNAME reports whether every type that follows an alias answered
// NXDOMAIN. The CNAME query itself is not followed, so it normally answers
// NOERROR, but some resolvers return NXDOMAIN for it too.
func isDanglingCNAME(statuses map[string][]string) bool {
	for _, typ := range queriedTypes {
		if typ != "CNAME" && slices.Contains(statuses[typ], "NOERROR") {
			return false
		}
	}
	return true
}

// parseDnsxLine turns one JSON line into the normalized host, its status,
// raw responses and record map (uppercase type keys, only types that have
// records). SOA is flattened the same way subfinder flattens it: each SOA
// record contributes its primary NS, then its mailbox. An SOA reached through
// an alias is dropped; only a SOA whose owner name is the target itself belongs
// to the host. Values are de-duplicated per
// type, order kept.
func parseDnsxLine(line []byte) (dnsxResult, error) {
	var l dnsxLine
	if err := json.Unmarshal(line, &l); err != nil {
		return dnsxResult{}, err
	}
	host := normalizeName(l.Host)
	var soa []string
	for _, s := range l.SOA {
		name := normalizeName(s.Name)
		if name != "" && name != host {
			continue
		}
		soa = append(soa, s.NS, s.Mailbox)
	}
	records := map[string][]string{}
	for typ, vals := range map[string][]string{
		"A": l.A, "AAAA": l.AAAA, "CNAME": l.CNAME, "MX": l.MX, "NS": l.NS, "SOA": soa, "TXT": l.TXT,
	} {
		if vals = dedupe(vals); len(vals) > 0 {
			records[typ] = vals
		}
	}
	return dnsxResult{
		Host:       host,
		StatusCode: l.StatusCode,
		Raw:        l.Raw,
		Records:    records,
	}, nil
}

func dedupe(in []string) []string {
	seen := make(map[string]bool, len(in))
	var out []string
	for _, v := range in {
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

// buildDnsxArgs makes dnsx query exactly queriedTypes against the local
// forwarder. They are selected as -recon (all types) minus the others, not one
// by one: since v1.3.0 dnsx prints nothing for a name without any selected
// record, which would hide NXDOMAIN and failed lookups, and only -recon turns
// that filter off. -raw is required for per-type status validation
// (status_code alone is the last response's status); -duc disables the update
// check and -silent keeps the JSON stream clean.
func buildDnsxArgs(resolver string) []string {
	return []string{"-duc", "-silent", "-json", "-raw", "-recon", "-exclude-type", "axfr,caa,ptr,srv", "-r", resolver}
}
