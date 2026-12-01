package main

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/oasm-platform/oasm-connectors/sdk/connector"
)

// maxDescription caps a finding's description: evidence can quote large
// response fragments, and findings are persisted.
const maxDescription = 8 * 1024

// Categories rendered verbatim by core as the finding's category (tags[0]).
const (
	categoryXSS     = "Cross-Site Scripting"
	categoryLibrary = "Vulnerable JavaScript Library"
)

const (
	solutionXSS = "Encode untrusted data for the context it is written into (HTML body, attribute, " +
		"JavaScript, URL) at output time, validate input against an allow-list, and avoid DOM sinks such as " +
		"innerHTML, document.write and eval for untrusted values. Deploy a Content-Security-Policy that blocks " +
		"inline script as defence in depth."
	solutionLibrary = "Upgrade the library to a version without known vulnerabilities, or remove it if unused."
)

// severities maps dalfox's severity onto the platform enum. Dalfox derives it
// from the tier (V→High, A→Medium, R→Info); only I carries an advisory severity.
var severities = map[string]string{
	"critical": "critical",
	"high":     "high",
	"medium":   "medium",
	"low":      "low",
	"info":     "info",
}

// confidences maps dalfox's confidence grade onto Finding.Confidence (0-100).
var confidences = map[string]float64{"high": 90, "low": 50}

var (
	cweRe = regexp.MustCompile(`^CWE-(\d+)$`)
	cveRe = regexp.MustCompile(`CVE-\d{4}-\d{4,}`)
)

func mapSeverity(s string) string {
	if v, ok := severities[strings.ToLower(strings.TrimSpace(s))]; ok {
		return v
	}
	return "info"
}

// toFinding maps one dalfox result onto the platform Finding. target is the
// URL that was scanned.
//
// Core deduplicates host findings on md5(name + asset + tool) and ignores
// Finding.Fingerprint (reserved for repository findings), so the name is the
// finding's identity. It is built only from what identifies the vulnerability
// (page path, parameter, location, context), never from the payload or PoC
// URL: dalfox embeds a random marker in each payload, so those differ on
// every run.
func toFinding(d dalfoxFinding, target string, now time.Time) connector.Finding {
	f := connector.Finding{
		Name:        findingName(d, target),
		Severity:    mapSeverity(d.Severity),
		Description: description(d),
		Tags:        []string{categoryXSS},
		Solution:    solutionXSS,
		MatchedAt:   target,
		Host:        connector.HostOf(target),
		Confidence:  confidences[strings.ToLower(d.Confidence)],
		Timestamp:   now,
	}
	if d.Type == "I" {
		f.Tags = []string{categoryLibrary}
		f.Solution = solutionLibrary
	}
	if u, err := url.Parse(target); err == nil && u.Port() != "" {
		f.Ports = []string{u.Port()}
	}
	if isAbsoluteHTTP(d.Data) {
		f.MatchedAt = d.Data
	}
	if m := cweRe.FindStringSubmatch(strings.TrimSpace(d.CWE)); m != nil {
		f.CWEID = []string{m[0]}
		f.References = append(f.References, "https://cwe.mitre.org/data/definitions/"+m[1]+".html")
	}
	seen := map[string]bool{}
	for _, cve := range cveRe.FindAllString(d.Evidence+" "+d.MessageStr, -1) {
		if !seen[cve] {
			seen[cve] = true
			f.CVEID = append(f.CVEID, cve)
			f.References = append(f.References, "https://nvd.nist.gov/vuln/detail/"+cve)
		}
	}
	return f
}

// findingName names an XSS finding by what and where: tier, parameter and its
// location, and the vulnerable page's path ("… at /search"), so two pages of
// one host with the same parameter stay two findings. A library finding is
// named by the library alone: one outdated jQuery is one finding per host
// however many pages load it.
func findingName(d dalfoxFinding, target string) string {
	where := ""
	switch {
	case d.Param != "" && d.Location != "":
		where = fmt.Sprintf(" in %s parameter %q", d.Location, truncate(d.Param, 100))
	case d.Param != "":
		where = fmt.Sprintf(" from parameter %q", truncate(d.Param, 100))
	case d.InjectType != "":
		where = " (" + d.InjectType + ")"
	}
	where += " at " + pagePath(vulnerableURL(d, target))
	switch d.Type {
	case "V":
		return "Cross-Site Scripting" + where
	case "A":
		return "DOM-based XSS flow" + where
	case "R":
		return "Unconfirmed XSS reflection" + where
	case "I":
		if d.MessageStr != "" {
			return d.MessageStr
		}
		return "Vulnerable JavaScript library"
	}
	if d.MessageStr != "" {
		return "Dalfox finding: " + d.MessageStr
	}
	return "Dalfox finding" + where
}

func description(d dalfoxFinding) string {
	var b strings.Builder
	line := func(label, v string) {
		if v == "" {
			return
		}
		if b.Len() > 0 {
			b.WriteString("\n")
		}
		b.WriteString(label + v)
	}
	line("", d.MessageStr)
	line("Evidence: ", d.Evidence)
	line("Payload: ", d.Payload)
	line("Context: ", d.InjectType)
	line("Detection: ", d.DetectionMethod)
	if d.Confidence != "" {
		c := d.Confidence
		if d.ConfidenceReason != "" {
			c += " (" + d.ConfidenceReason + ")"
		}
		line("Confidence: ", c)
	}
	line("Dalfox verdict: ", d.TypeDescription)
	return truncate(b.String(), maxDescription)
}

// maxNamePath bounds the page path quoted in a finding name.
const maxNamePath = 150

// vulnerableURL is the URL whose path identifies the finding. Dalfox also
// tests form actions found on the scanned page, so the PoC URL (data) can be
// on another path than the target. A path parameter is the exception: its
// payload sits in the PoC URL's path, which changes every run, so the
// scanned URL is used instead.
func vulnerableURL(d dalfoxFinding, target string) string {
	if isAbsoluteHTTP(d.Data) && !strings.EqualFold(d.Location, "path") {
		return d.Data
	}
	return target
}

// pagePath is the URL's path ("/" when empty), without query or
// fragment: query values differ between discovered URLs of one page.
func pagePath(target string) string {
	p := "/"
	if u, err := url.Parse(target); err == nil && u.EscapedPath() != "" {
		p = u.EscapedPath()
	}
	return truncate(p, maxNamePath)
}

func isAbsoluteHTTP(s string) bool {
	u, err := url.Parse(s)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
}

// truncate cuts s to at most max bytes without splitting a UTF-8 sequence.
func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	const marker = "…[truncated]"
	cut := max - len(marker)
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + marker
}
