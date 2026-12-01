package main

import (
	"os"
	"strings"
	"testing"
)

// fixtureLines returns the non-empty lines of a fake-dalfox fixture.
func fixtureLines(t *testing.T, name string) []string {
	t.Helper()
	raw, err := os.ReadFile("testdata/fake-dalfox/fixtures/" + name + ".jsonl")
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, l := range strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		if strings.TrimSpace(l) != "" {
			out = append(out, l)
		}
	}
	return out
}

func TestDecodeMetaLine(t *testing.T) {
	line, err := decodeLine([]byte(fixtureLines(t, "skipped")[0]))
	if err != nil {
		t.Fatal(err)
	}
	m := line.Meta
	if m == nil || line.Finding != nil {
		t.Fatalf("want meta only, got %+v", line)
	}
	if m.DalfoxVersion != "3.3.0" || m.FindingsCount != 0 || m.Incomplete || m.TotalRequests != 2 {
		t.Fatalf("meta = %+v", m)
	}
	if len(m.TargetSummary) != 1 || m.TargetSummary[0].Status != "skipped" || m.TargetSummary[0].ErrorCode != "CONNECTION_FAILED" {
		t.Fatalf("target summary = %+v", m.TargetSummary)
	}
}

func TestDecodeFindingLine(t *testing.T) {
	line, err := decodeLine([]byte(fixtureLines(t, "vulnerable")[1]))
	if err != nil {
		t.Fatal(err)
	}
	f := line.Finding
	if f == nil || line.Meta != nil {
		t.Fatalf("want finding only, got %+v", line)
	}
	if f.Type != "V" || f.Param != "q" || f.Location != "Query" || f.InjectType != "inHTML" ||
		f.CWE != "CWE-79" || f.Severity != "High" || f.Confidence != "high" || f.MessageID != 606 ||
		f.DetectionMethod != "reflection" || !strings.HasPrefix(f.Data, "http://127.0.0.1:8081/?q=") {
		t.Fatalf("finding = %+v", f)
	}
}

func TestDecodeToleratesUnknownFields(t *testing.T) {
	line, err := decodeLine([]byte(`{"type":"V","message_str":"x","future_field":{"a":1}}`))
	if err != nil || line.Finding == nil || line.Finding.Type != "V" {
		t.Fatalf("line = %+v, err = %v", line, err)
	}
}

func TestDecodeRejectsNonFindings(t *testing.T) {
	for _, in := range []string{`["a"]`, `"str"`, `{"type":"V", trunc`, `{}`, `{"unrelated":1}`, `{"meta": nope}`} {
		if line, err := decodeLine([]byte(in)); err == nil {
			t.Errorf("decodeLine(%s) = %+v, want error", in, line)
		}
	}
}
