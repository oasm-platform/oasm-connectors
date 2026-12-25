package main

import (
	"encoding/json"
	"strings"
)

// dnsxLine is the subset of a `dnsx -json` record this connector reads. SOA is
// an array of objects in dnsx v1.2.3; every other type is a string array.
type dnsxLine struct {
	Host  string    `json:"host"`
	A     []string  `json:"a"`
	AAAA  []string  `json:"aaaa"`
	CNAME []string  `json:"cname"`
	MX    []string  `json:"mx"`
	NS    []string  `json:"ns"`
	TXT   []string  `json:"txt"`
	SOA   []soaItem `json:"soa"`
}

type soaItem struct {
	NS      string `json:"ns"`
	Mailbox string `json:"mailbox"`
}

// subdomainData is the Finding.Data document the platform stores per name.
type subdomainData struct {
	Value      string              `json:"value"`
	DNSRecords map[string][]string `json:"dnsRecords"`
}

// parseDnsxLine turns one JSON line into the record map (uppercase type keys,
// only types that have records). SOA is flattened exactly as the text output of
// `dnsx -resp` printed it: for each SOA record the primary NS, then the
// mailbox. Values are de-duplicated per type, order kept.
func parseDnsxLine(line []byte) (name string, records map[string][]string, err error) {
	var l dnsxLine
	if err := json.Unmarshal(line, &l); err != nil {
		return "", nil, err
	}
	var soa []string
	for _, s := range l.SOA {
		soa = append(soa, s.NS, s.Mailbox)
	}
	records = map[string][]string{}
	for typ, vals := range map[string][]string{
		"A": l.A, "AAAA": l.AAAA, "CNAME": l.CNAME, "MX": l.MX, "NS": l.NS, "SOA": soa, "TXT": l.TXT,
	} {
		if vals = dedupe(vals); len(vals) > 0 {
			records[typ] = vals
		}
	}
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(l.Host), ".")), records, nil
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

func buildSubfinderArgs(target, proxy, providerConfigPath string, sources []string) []string {
	args := []string{"-duc", "-silent", "-d", target}
	if proxy != "" {
		args = append(args, "-proxy", proxy)
	}
	if providerConfigPath != "" {
		args = append(args, "-pc", providerConfigPath)
	}
	if len(sources) > 0 {
		args = append(args, "-s", strings.Join(sources, ","))
	}
	return args
}

func buildDnsxArgs(resolver string) []string {
	return []string{"-duc", "-silent", "-json", "-a", "-aaaa", "-cname", "-mx", "-ns", "-soa", "-txt", "-r", resolver}
}
