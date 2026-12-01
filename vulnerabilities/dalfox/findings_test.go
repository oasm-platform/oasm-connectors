package main

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/oasm-platform/oasm-connectors/sdk/connector"
)

const scanTarget = "http://127.0.0.1:8081/?q=a"

var fixedNow = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

// mappedFixture maps every finding of the vulnerable fixture: V, A, R, I.
func mappedFixture(t *testing.T) []connector.Finding {
	t.Helper()
	var out []connector.Finding
	for _, l := range fixtureLines(t, "vulnerable")[1:] {
		line, err := decodeLine([]byte(l))
		if err != nil || line.Finding == nil {
			t.Fatalf("decode %s: %v", l, err)
		}
		out = append(out, toFinding(*line.Finding, scanTarget, fixedNow))
	}
	if len(out) != 4 {
		t.Fatalf("fixture has %d findings, want 4", len(out))
	}
	return out
}

func TestSeverityTable(t *testing.T) {
	for in, want := range map[string]string{
		"Critical": "critical", "High": "high", "Medium": "medium", "Low": "low", "Info": "info",
		"HIGH": "high", "medium": "medium", " info ": "info", "": "info", "Severe": "info",
	} {
		if got := mapSeverity(in); got != want {
			t.Errorf("mapSeverity(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestNamePerTier(t *testing.T) {
	got := mappedFixture(t)
	want := []string{
		`Cross-Site Scripting in Query parameter "q" at /`,
		`DOM-based XSS flow from parameter "name" at /`,
		`Unconfirmed XSS reflection in Query parameter "lang" at /`,
		`Outdated JavaScript library: jQuery 1.12.4`,
	}
	for i := range want {
		if got[i].Name != want[i] {
			t.Errorf("finding %d name = %q, want %q", i, got[i].Name, want[i])
		}
	}
}

func TestNameForUnknownTierAndMissingParam(t *testing.T) {
	f := toFinding(dalfoxFinding{Type: "Z", MessageStr: "something new"}, scanTarget, fixedNow)
	if f.Name != "Dalfox finding: something new" {
		t.Fatalf("name = %q", f.Name)
	}
	f = toFinding(dalfoxFinding{Type: "V", InjectType: "inJS"}, "https://example.com/app/view", fixedNow)
	if f.Name != "Cross-Site Scripting (inJS) at /app/view" {
		t.Fatalf("name = %q", f.Name)
	}
	f = toFinding(dalfoxFinding{}, scanTarget, fixedNow)
	if f.Name == "" {
		t.Fatal("empty dalfox finding must still get a name")
	}
}

func TestSeverityFollowsDalfox(t *testing.T) {
	got := mappedFixture(t)
	want := []string{"high", "medium", "info", "medium"}
	for i := range want {
		if got[i].Severity != want[i] {
			t.Errorf("finding %d severity = %q, want %q", i, got[i].Severity, want[i])
		}
	}
}

// Core deduplicates host findings on md5(name + asset + tool) and ignores
// Finding.Fingerprint, so the name is the finding's identity.
//
// Dalfox embeds a random class marker in every payload, so the same
// vulnerability gets a different payload and PoC URL on each run. The name
// must not change with it, or re-scans would never deduplicate.
func TestNameIsPayloadIndependent(t *testing.T) {
	line, _ := decodeLine([]byte(fixtureLines(t, "vulnerable")[1]))
	a := *line.Finding
	b := a
	b.Payload = strings.ReplaceAll(a.Payload, "dlx887fa6ec", "dlx00000000")
	b.Data = strings.ReplaceAll(a.Data, "dlx887fa6ec", "dlx00000000")
	b.MessageStr = strings.ReplaceAll(a.MessageStr, "dlx887fa6ec", "dlx00000000")
	fa, fb := toFinding(a, scanTarget, fixedNow), toFinding(b, scanTarget, fixedNow)
	if fa.Name != fb.Name {
		t.Fatalf("name changed with payload: %q vs %q", fa.Name, fb.Name)
	}
	if toFinding(a, "http://127.0.0.1:8081/?q=other", fixedNow).Name != fa.Name {
		t.Fatal("the scanned URL's query values must not change the name")
	}
}

// Distinct vulnerabilities on one host must not collapse into one row.
func TestNameSeparatesParametersAndPaths(t *testing.T) {
	seen := map[string]int{}
	for i, f := range mappedFixture(t) {
		if j, dup := seen[f.Name]; dup {
			t.Fatalf("findings %d and %d share name %q", j, i, f.Name)
		}
		seen[f.Name] = i
	}
	line, _ := decodeLine([]byte(fixtureLines(t, "vulnerable")[1]))
	other := *line.Finding
	other.Param = "search"
	if toFinding(other, scanTarget, fixedNow).Name == toFinding(*line.Finding, scanTarget, fixedNow).Name {
		t.Fatal("a different parameter must give a different name")
	}
	elsewhere := *line.Finding
	elsewhere.Data = "http://127.0.0.1:8081/other?q=%3Csvg%3E"
	if toFinding(elsewhere, scanTarget, fixedNow).Name == toFinding(*line.Finding, scanTarget, fixedNow).Name {
		t.Fatal("a different path must give a different name")
	}
}

// Dalfox also tests form actions it finds on the scanned page; the finding
// is on the form's path (real dalfox 3.3.0 output).
func TestNameUsesPathOfVulnerableRequest(t *testing.T) {
	d := dalfoxFinding{
		Type: "V", Param: "term", Location: "Query", InjectType: "inHTML",
		Data: "http://127.0.0.1:8081/search/results?term=%3Csvg%20onload%3Dalert%281%29%20class%3Ddlx40ca48b5%3E",
	}
	f := toFinding(d, "http://127.0.0.1:8081/", fixedNow)
	if f.Name != `Cross-Site Scripting in Query parameter "term" at /search/results` {
		t.Fatalf("name = %q", f.Name)
	}
}

// For a path parameter the payload is in the PoC URL's path (real dalfox
// 3.3.0 output), so the scanned path is the stable identity.
func TestNameKeepsTargetPathForPathParameters(t *testing.T) {
	d := dalfoxFinding{
		Type: "V", Param: "path_segment_1", Location: "Path", InjectType: "inHTML",
		Data: "http://127.0.0.1:8081/p/%3Csvg%20onload=alert(1)%20class=dlxb024464f%3E",
	}
	f := toFinding(d, "http://127.0.0.1:8081/p/abc", fixedNow)
	if f.Name != `Cross-Site Scripting in Path parameter "path_segment_1" at /p/abc` {
		t.Fatalf("name = %q", f.Name)
	}
}

func TestNamePathIsBounded(t *testing.T) {
	long := "https://example.com/" + strings.Repeat("seg/", 200) + "?q=a"
	f := toFinding(dalfoxFinding{Type: "V", Param: "q", Location: "Query"}, long, fixedNow)
	if len(f.Name) > 300 {
		t.Fatalf("name is %d bytes", len(f.Name))
	}
}

// Host findings leave Fingerprint empty: the platform contract reserves it
// for repository findings and core ignores it for hosts.
func TestHostFindingsLeaveFingerprintEmpty(t *testing.T) {
	for i, f := range mappedFixture(t) {
		if f.Fingerprint != "" {
			t.Errorf("finding %d has fingerprint %q", i, f.Fingerprint)
		}
	}
}

func TestTagsHoldOnlyCategory(t *testing.T) {
	got := mappedFixture(t)
	want := []string{"Cross-Site Scripting", "Cross-Site Scripting", "Cross-Site Scripting", "Vulnerable JavaScript Library"}
	for i := range want {
		if !slices.Equal(got[i].Tags, []string{want[i]}) {
			t.Errorf("finding %d tags = %q, want [%q]", i, got[i].Tags, want[i])
		}
	}
}

func TestCWEAndReferences(t *testing.T) {
	got := mappedFixture(t)
	if !slices.Equal(got[0].CWEID, []string{"CWE-79"}) ||
		!slices.Contains(got[0].References, "https://cwe.mitre.org/data/definitions/79.html") {
		t.Fatalf("V: cwe=%q refs=%q", got[0].CWEID, got[0].References)
	}
	lib := got[3]
	if !slices.Equal(lib.CWEID, []string{"CWE-1104"}) {
		t.Fatalf("I: cwe=%q", lib.CWEID)
	}
	if !slices.Equal(lib.CVEID, []string{"CVE-2015-9251", "CVE-2019-11358", "CVE-2020-11022", "CVE-2020-11023"}) {
		t.Fatalf("I: cve=%q", lib.CVEID)
	}
	if !slices.Contains(lib.References, "https://nvd.nist.gov/vuln/detail/CVE-2020-11022") {
		t.Fatalf("I: refs=%q", lib.References)
	}
	if f := toFinding(dalfoxFinding{Type: "V", CWE: "79; DROP"}, scanTarget, fixedNow); len(f.CWEID) != 0 {
		t.Fatalf("malformed cwe accepted: %q", f.CWEID)
	}
}

func TestMatchedAtIsPoCURLOrTarget(t *testing.T) {
	got := mappedFixture(t)
	if !strings.HasPrefix(got[0].MatchedAt, "http://127.0.0.1:8081/?q=%3Csvg") {
		t.Fatalf("MatchedAt = %q", got[0].MatchedAt)
	}
	for _, data := range []string{"", "not a url", "javascript:alert(1)", "/relative?q=1"} {
		f := toFinding(dalfoxFinding{Type: "V", Data: data}, scanTarget, fixedNow)
		if f.MatchedAt != scanTarget {
			t.Errorf("data %q: MatchedAt = %q, want target", data, f.MatchedAt)
		}
	}
}

func TestHostPortsAndTimestamp(t *testing.T) {
	f := mappedFixture(t)[0]
	if f.Host != "127.0.0.1:8081" || !slices.Equal(f.Ports, []string{"8081"}) || !f.Timestamp.Equal(fixedNow) {
		t.Fatalf("host=%q ports=%q ts=%v", f.Host, f.Ports, f.Timestamp)
	}
	if g := toFinding(dalfoxFinding{Type: "V"}, "https://example.com/", fixedNow); len(g.Ports) != 0 {
		t.Fatalf("implicit port reported: %q", g.Ports)
	}
}

func TestConfidenceMapping(t *testing.T) {
	got := mappedFixture(t)
	want := []float64{90, 90, 50, 0}
	for i := range want {
		if got[i].Confidence != want[i] {
			t.Errorf("finding %d confidence = %v, want %v", i, got[i].Confidence, want[i])
		}
	}
}

func TestDescriptionCarriesEvidenceAndPayload(t *testing.T) {
	d := mappedFixture(t)[0].Description
	for _, want := range []string{
		"Triggered XSS Payload",
		"Evidence: DOM verification successful for param q",
		"Payload: <svg onload=alert(1) class=dlx887fa6ec>",
		"Context: inHTML",
		"Detection: reflection",
		"Confidence: high (payload reached an executable position in the parsed response)",
	} {
		if !strings.Contains(d, want) {
			t.Errorf("description lacks %q:\n%s", want, d)
		}
	}
}

func TestDescriptionTruncatedAt8KiB(t *testing.T) {
	f := toFinding(dalfoxFinding{Type: "V", Evidence: strings.Repeat("e", 20000)}, scanTarget, fixedNow)
	if len(f.Description) > maxDescription {
		t.Fatalf("description is %d bytes, cap %d", len(f.Description), maxDescription)
	}
}

func TestSolutionPerCategory(t *testing.T) {
	got := mappedFixture(t)
	if !strings.Contains(got[0].Solution, "Encode untrusted data") || !strings.Contains(got[3].Solution, "Upgrade the library") {
		t.Fatalf("solutions: %q / %q", got[0].Solution, got[3].Solution)
	}
}

func TestEveryMappedFindingValidates(t *testing.T) {
	for i, f := range mappedFixture(t) {
		if err := f.Validate(); err != nil {
			t.Errorf("finding %d invalid: %v", i, err)
		}
	}
}
