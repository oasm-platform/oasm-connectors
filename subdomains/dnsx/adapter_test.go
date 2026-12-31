package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/oasm-platform/oasm-connectors/sdk/connector"
)

var (
	fakeDnsxOnce sync.Once
	fakeDnsxBin  string
)

// buildFake compiles the fake dnsx once per test run (os.MkdirTemp, not
// t.TempDir, so the binary outlives the first test) and points the adapter at
// it via DNSX_BIN.
func buildFake(t *testing.T) string {
	t.Helper()
	fakeDnsxOnce.Do(func() {
		dir, err := os.MkdirTemp("", "fake-dnsx-*")
		if err != nil {
			t.Fatalf("create temp dir: %v", err)
		}
		bin := filepath.Join(dir, "fake-dnsx")
		cmd := exec.Command("go", "build", "-o", bin, "./testdata/fake-dnsx")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build fake-dnsx: %v\n%s", err, out)
		}
		fakeDnsxBin = bin
	})
	return fakeDnsxBin
}

func run(t *testing.T, mode string, inputs map[string]any) ([]connector.Finding, error) {
	t.Helper()
	t.Setenv("DNSX_BIN", buildFake(t))
	t.Setenv("FAKE_MODE", mode)
	forwarderListen = "127.0.0.1:0"
	t.Cleanup(func() { forwarderListen = "127.0.0.1:5353" })
	out := make(chan connector.Finding, 8)
	err := Adapter{}.Execute(context.Background(), inputs, out)
	close(out)
	var fs []connector.Finding
	for f := range out {
		fs = append(fs, f)
	}
	return fs, err
}

type item struct {
	Value      string              `json:"value"`
	DNSRecords map[string][]string `json:"dnsRecords"`
	Negative   bool                `json:"negative,omitempty"`
}

func TestExecute_EmitsOneNormalizedFinding(t *testing.T) {
	dir := t.TempDir()
	argsFile := filepath.Join(dir, "args.json")
	stdinFile := filepath.Join(dir, "stdin")
	t.Setenv("FAKE_DNSX_ARGS_FILE", argsFile)
	t.Setenv("FAKE_DNSX_STDIN_FILE", stdinFile)

	fs, err := run(t, "default", map[string]any{"target": "https://App.Example.COM./some/path"})
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 {
		t.Fatalf("want exactly 1 finding (unrelated, lookalike and malformed lines ignored), got %d: %+v", len(fs), fs)
	}
	f := fs[0]
	if err := f.Validate(); err != nil {
		t.Fatalf("invalid finding: %v", err)
	}
	if f.Name != "app.example.com" || f.Host != "app.example.com" || f.Severity != "info" {
		t.Errorf("finding identity = Name %q Host %q Severity %q", f.Name, f.Host, f.Severity)
	}
	if !slices.Contains(f.Tags, "subdomain") {
		t.Errorf("tags = %v, want subdomain", f.Tags)
	}

	var got item
	if err := json.Unmarshal([]byte(f.Data), &got); err != nil {
		t.Fatalf("Data is not the item JSON: %v: %s", err, f.Data)
	}
	want := item{
		Value: "app.example.com",
		DNSRecords: map[string][]string{
			"A":     {"93.184.216.34"},
			"AAAA":  {"2606:2800:21f:cb07:6820:80da:af6b:8b2c"},
			"CNAME": {"example.com"},
			"MX":    {"mail.example.com"},
			"NS":    {"ns1.example.com", "ns2.example.com"},
			"SOA":   {"ns1.example.com", "hostmaster.example.com", "ns2.example.com"},
			"TXT":   {"v=spf1 -all"},
		},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("item:\n got %+v\nwant %+v", got, want)
	}

	stdin, err := os.ReadFile(stdinFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(stdin) != "app.example.com\n" {
		t.Errorf("dnsx stdin = %q, want only the normalized target", stdin)
	}

	raw, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatal(err)
	}
	var args []string
	if err := json.Unmarshal(raw, &args); err != nil {
		t.Fatal(err)
	}
	wantFlags := []string{"-duc", "-silent", "-json", "-raw", "-recon", "-exclude-type", "axfr,caa,ptr,srv", "-r"}
	if len(args) != len(wantFlags)+1 || !slices.Equal(args[:len(wantFlags)], wantFlags) || !strings.HasPrefix(args[len(args)-1], "127.0.0.1:") {
		t.Errorf("dnsx argv = %v, want %v plus a 127.0.0.1 forwarder address", args, wantFlags)
	}
}

func TestExecute_NXDomainEmitsExplicitNegative(t *testing.T) {
	fs, err := run(t, "nxdomain", map[string]any{"target": "app.example.com"})
	if err != nil {
		t.Fatalf("want a clean NXDOMAIN result, got error: %v", err)
	}
	if len(fs) != 1 {
		t.Fatalf("want one explicit negative finding, got %d: %+v", len(fs), fs)
	}
	var got item
	if err := json.Unmarshal([]byte(fs[0].Data), &got); err != nil {
		t.Fatalf("Data is not item JSON: %v: %s", err, fs[0].Data)
	}
	if got.Value != "app.example.com" || !got.Negative || len(got.DNSRecords) != 0 {
		t.Fatalf("negative data = %+v, want value app.example.com, negative true, empty records", got)
	}
}

func TestExecute_DanglingCNAMEEmitsCNAMEOnly(t *testing.T) {
	for _, mode := range []string{"dangling-cname", "dangling-cname-nxdomain"} {
		t.Run(mode, func(t *testing.T) {
			fs, err := run(t, mode, map[string]any{"target": "app.example.com"})
			if err != nil {
				t.Fatalf("want the dangling CNAME reported, got error: %v", err)
			}
			if len(fs) != 1 {
				t.Fatalf("want one finding, got %d: %+v", len(fs), fs)
			}
			var got item
			if err := json.Unmarshal([]byte(fs[0].Data), &got); err != nil {
				t.Fatalf("Data is not item JSON: %v: %s", err, fs[0].Data)
			}
			want := item{
				Value:      "app.example.com",
				DNSRecords: map[string][]string{"CNAME": {"gone.example.invalid"}},
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("item:\n got %+v\nwant %+v", got, want)
			}
		})
	}
}

// A CNAME must not excuse a real inconsistency or a failed lookup.
func TestEvaluateResolutionCNAMEInconsistencies(t *testing.T) {
	cname := map[string][]string{"CNAME": {"gone.example.invalid"}}
	cases := []struct {
		name     string
		statuses map[string]string // types not listed answer NXDOMAIN
		records  map[string][]string
		want     string
	}{
		{"another type answers", map[string]string{"CNAME": "NOERROR", "TXT": "NOERROR"}, cname, "inconsistent DNS status"},
		{"no CNAME record", map[string]string{"CNAME": "NOERROR"}, nil, "inconsistent DNS status"},
		{"failed type", map[string]string{"CNAME": "NOERROR", "A": "SERVFAIL"}, cname, "DNS lookup failed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var raw strings.Builder
			for _, qtype := range queriedTypes {
				status := tc.statuses[qtype]
				if status == "" {
					status = "NXDOMAIN"
				}
				raw.WriteString(";; opcode: QUERY, status: " + status + ", id: 1\n;; QUESTION SECTION:\n;app.example.com.\tIN\t " + qtype + "\n")
			}
			records, negative, err := evaluateResolution(dnsxResult{Host: "app.example.com", Raw: raw.String(), Records: tc.records})
			if err == nil || !strings.Contains(err.Error(), "retryable:") || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want retryable containing %q", err, tc.want)
			}
			if records != nil || negative {
				t.Fatalf("records = %v negative = %v, want nothing", records, negative)
			}
		})
	}
}

func TestExecute_UnusableOrPartialOutputIsRetryable(t *testing.T) {
	cases := []struct{ mode, want string }{
		{"garbage", "no DNS response"},
		{"empty", "no DNS response"},
		{"servfail", "DNS lookup failed"},
		{"partial", "NS (SERVFAIL)"},
		{"partial-a", "A (SERVFAIL)"},
		{"nodata", "no usable DNS records"},
		{"soaonly", "no usable DNS records"},
		{"inconsistent", "inconsistent DNS status"},
	}
	for _, tc := range cases {
		t.Run(tc.mode, func(t *testing.T) {
			fs, err := run(t, tc.mode, map[string]any{"target": "app.example.com"})
			if err == nil || !strings.Contains(err.Error(), "retryable:") || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want retryable containing %q", err, tc.want)
			}
			if len(fs) != 0 {
				t.Fatalf("want no findings on failure, got %d: %+v", len(fs), fs)
			}
		})
	}
}

func TestExecute_DnsxFailureReturnsError(t *testing.T) {
	fs, err := run(t, "fail", map[string]any{"target": "app.example.com"})
	if len(fs) != 0 {
		t.Fatalf("want no findings on failure, got %d", len(fs))
	}
	if err == nil || !strings.Contains(err.Error(), "retryable:") || !strings.Contains(err.Error(), "dnsx: exited") || !strings.Contains(err.Error(), "dnsx: boom") {
		t.Fatalf("err = %v, want retryable dnsx exit error with stderr tail", err)
	}
}

func TestExecute_CancelKillsHungDnsx(t *testing.T) {
	t.Setenv("DNSX_BIN", buildFake(t))
	t.Setenv("FAKE_MODE", "hang")
	forwarderListen = "127.0.0.1:0"
	t.Cleanup(func() { forwarderListen = "127.0.0.1:5353" })

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		out := make(chan connector.Finding, 8)
		err := Adapter{}.Execute(ctx, map[string]any{"target": "app.example.com"}, out)
		close(out)
		done <- err
	}()
	time.Sleep(300 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err == nil || !errors.Is(err, context.Canceled) {
			t.Fatalf("want context.Canceled, got %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Execute did not return after cancel")
	}
}

func TestParseRawStatusesReadsQuestionTypes(t *testing.T) {
	raw := ";; opcode: QUERY, status: NOERROR, id: 1\n" +
		";; flags: qr rd ra; QUERY: 1, ANSWER: 0, AUTHORITY: 0, ADDITIONAL: 0\n\n" +
		";; QUESTION SECTION:\n;app.example.com.\tIN\t A\n" +
		";; opcode: QUERY, status: SERVFAIL, id: 1\n" +
		";; QUESTION SECTION:\n;app.example.com.\tIN\t NS\n"
	got := parseRawStatuses(raw)
	if !reflect.DeepEqual(got, map[string][]string{"A": {"NOERROR"}, "NS": {"SERVFAIL"}}) {
		t.Fatalf("statuses = %v", got)
	}
}

func TestParseDnsxLineDropsParentZoneSOA(t *testing.T) {
	line := `{"host":"app.example.com","a":["93.184.216.34"],"soa":[{"name":"example.com","ns":"ns.parent.example.com","mailbox":"hostmaster.example.com"},{"name":"app.example.com","ns":"ns1.example.com","mailbox":"hostmaster.example.com"}]}`
	res, err := parseDnsxLine([]byte(line))
	if err != nil {
		t.Fatal(err)
	}
	if got := res.Records["SOA"]; !reflect.DeepEqual(got, []string{"ns1.example.com", "hostmaster.example.com"}) {
		t.Fatalf("SOA records = %v, want only the target-owned SOA", got)
	}
}

func TestValidate(t *testing.T) {
	for _, in := range []map[string]any{
		{"target": "app.example.com"},
		{"target": "https://App.Example.com./path"},
		{"target": "app.example.com."},
	} {
		if err := (Adapter{}).Validate(context.Background(), in); err != nil {
			t.Errorf("valid input %v rejected: %v", in, err)
		}
	}
	for _, in := range []map[string]any{
		{},
		{"target": "  "},
		{"target": "*.example.com"},
		{"target": "10.0.0.0/24"},
		{"target": "a.example.com,b.example.com"},
		{"target": "AS64500."},
		{"target": "AS-1"},
	} {
		if err := (Adapter{}).Validate(context.Background(), in); err == nil {
			t.Errorf("invalid input %v accepted", in)
		}
	}
}

func TestExecute_ConnectorVariablesStayOutOfDnsx(t *testing.T) {
	envFile := filepath.Join(t.TempDir(), "env.json")
	t.Setenv("FAKE_DNSX_ENV_FILE", envFile)
	t.Setenv("WORKER_TOKEN", "tok")
	t.Setenv("OASM_CONFIG", "{}")
	if _, err := run(t, "default", map[string]any{"target": "app.example.com"}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(envFile)
	if err != nil {
		t.Fatal(err)
	}
	var env []string
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatal(err)
	}
	for _, kv := range env {
		if strings.HasPrefix(kv, "WORKER_") || strings.HasPrefix(kv, "OASM_") {
			t.Errorf("dnsx inherited %s", kv)
		}
	}
	if !slices.ContainsFunc(env, func(kv string) bool { return strings.HasPrefix(kv, "PATH=") }) {
		t.Error("PATH must stay")
	}
}
