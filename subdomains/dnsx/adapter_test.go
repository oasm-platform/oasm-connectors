package main

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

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
	wantFlags := []string{"-duc", "-silent", "-json", "-a", "-aaaa", "-cname", "-mx", "-ns", "-soa", "-txt", "-r"}
	if len(args) != len(wantFlags)+1 || !slices.Equal(args[:len(wantFlags)], wantFlags) || !strings.HasPrefix(args[len(args)-1], "127.0.0.1:") {
		t.Errorf("dnsx argv = %v, want %v plus a 127.0.0.1 forwarder address", args, wantFlags)
	}
}

func TestExecute_NoFindingsForNegativeOrMalformedOutput(t *testing.T) {
	for _, mode := range []string{"nxdomain", "garbage", "empty"} {
		t.Run(mode, func(t *testing.T) {
			fs, err := run(t, mode, map[string]any{"target": "app.example.com"})
			if err != nil {
				t.Fatalf("want a clean negative result, got error: %v", err)
			}
			if len(fs) != 0 {
				t.Fatalf("want no findings, got %d: %+v", len(fs), fs)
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

func TestValidate(t *testing.T) {
	for _, in := range []map[string]any{
		{"target": "app.example.com"},
		{"target": "https://App.Example.com./path"},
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
	} {
		if err := (Adapter{}).Validate(context.Background(), in); err == nil {
			t.Errorf("invalid input %v accepted", in)
		}
	}
}
