package main

import (
	"encoding/json"
	"strings"
)

// dnsxLine is the subset of a `dnsx -json` record this connector reads. SOA is
// an array of objects in dnsx v1.2.3; every other type is a string array.
type dnsxLine struct {
	Host       string    `json:"host"`
	StatusCode string    `json:"status_code"`
	A          []string  `json:"a"`
	AAAA       []string  `json:"aaaa"`
	CNAME      []string  `json:"cname"`
	MX         []string  `json:"mx"`
	NS         []string  `json:"ns"`
	TXT        []string  `json:"txt"`
	SOA        []soaItem `json:"soa"`
}

type soaItem struct {
	NS      string `json:"ns"`
	Mailbox string `json:"mailbox"`
}

// dnsxResult is one parsed output line: the normalized host, the response
// status dnsx reported, and the records that belong to the host.
type dnsxResult struct {
	Host       string
	StatusCode string
	Records    map[string][]string
}

// hostnameData is the Finding.Data document the platform stores per host. It
// matches the shape subfinder emits for the subdomains category, so core can
// reuse the same result path.
type hostnameData struct {
	Value      string              `json:"value"`
	DNSRecords map[string][]string `json:"dnsRecords"`
}

// normalizeName lowercases a DNS name and strips a trailing root dot.
func normalizeName(name string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
}

// negative reports whether dnsx labelled the response as a failed lookup. dnsx
// still prints the parent zone's SOA for NXDOMAIN; that SOA does not belong to
// the target, so the adapter treats the whole line as a negative answer.
func negative(status string) bool {
	switch strings.ToUpper(strings.TrimSpace(status)) {
	case "", "NOERROR":
		return false
	default:
		return true
	}
}

// parseDnsxLine turns one JSON line into the normalized host, its status, and
// the record map (uppercase type keys, only types that have records). SOA is
// flattened the same way subfinder flattens it: each SOA record contributes its
// primary NS, then its mailbox. Values are de-duplicated per type, order kept.
func parseDnsxLine(line []byte) (dnsxResult, error) {
	var l dnsxLine
	if err := json.Unmarshal(line, &l); err != nil {
		return dnsxResult{}, err
	}
	var soa []string
	for _, s := range l.SOA {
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
		Host:       normalizeName(l.Host),
		StatusCode: l.StatusCode,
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

// buildDnsxArgs makes dnsx query only the explicitly requested record types
// against the local forwarder; -duc disables the update check and -silent
// keeps the JSON stream clean.
func buildDnsxArgs(resolver string) []string {
	return []string{"-duc", "-silent", "-json", "-a", "-aaaa", "-cname", "-mx", "-ns", "-soa", "-txt", "-r", resolver}
}
