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
	"time"

	"github.com/oasm-platform/oasm-connectors/sdk/connector"
)

var (
	fakeBins    = map[string]string{}
	fakeBinOnce sync.Once
)

// buildFakes compiles the fake subfinder/dnsx once per test run (os.MkdirTemp,
// not t.TempDir, so the binaries outlive the first test) and points the adapter
// at them.
func buildFakes(t *testing.T) {
	t.Helper()
	fakeBinOnce.Do(func() {
		dir, err := os.MkdirTemp("", "fake-subfinder-*")
		if err != nil {
			t.Fatalf("create temp dir: %v", err)
		}
		for _, name := range []string{"subfinder", "dnsx"} {
			bin := filepath.Join(dir, "fake-"+name)
			cmd := exec.Command("go", "build", "-o", bin, "./testdata/fake-"+name)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("build fake-%s: %v\n%s", name, err, out)
			}
			fakeBins[name] = bin
		}
	})
	for name, bin := range fakeBins {
		t.Setenv(strings.ToUpper(name)+"_BIN", bin)
	}
}

func run(t *testing.T, mode string) ([]connector.Finding, error) {
	return runWithProviderConfig(t, mode, nil)
}

func runWithProviderConfig(t *testing.T, mode string, providerConfig *string) ([]connector.Finding, error) {
	t.Helper()
	buildFakes(t)
	forwarderListen = "127.0.0.1:0"
	t.Cleanup(func() { forwarderListen = "127.0.0.1:5353" })
	t.Setenv("FAKE_MODE", mode)
	ctx := context.Background()
	if providerConfig != nil {
		raw, err := json.Marshal(map[string]string{"providerConfig": *providerConfig})
		if err != nil {
			t.Fatal(err)
		}
		ctx = connector.WithConfig(ctx, string(raw))
	}
	out := make(chan connector.Finding, 64)
	err := Adapter{}.Execute(ctx, map[string]any{"target": "example.com"}, out)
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

func decode(t *testing.T, f connector.Finding) item {
	t.Helper()
	var it item
	if err := json.Unmarshal([]byte(f.Data), &it); err != nil {
		t.Fatalf("Data is not the item JSON: %v: %s", err, f.Data)
	}
	return it
}

func TestExecute_ItemsWithAllRecordTypes(t *testing.T) {
	fs, err := run(t, "default")
	if err != nil {
		t.Fatal(err)
	}
	// example.com is both the input and echoed by subfinder (must not duplicate).
	// mail.example.com is an empty record in the fake: names without records
	// produce no finding.
	byName := map[string]connector.Finding{}
	for _, f := range fs {
		if _, dup := byName[f.Name]; dup {
			t.Errorf("duplicate finding for %s", f.Name)
		}
		byName[f.Name] = f
		if err := f.Validate(); err != nil {
			t.Errorf("%s invalid: %v", f.Name, err)
		}
		if f.Host != f.Name || f.Severity != "info" {
			t.Errorf("%s: Host=%q Severity=%q", f.Name, f.Host, f.Severity)
		}
	}
	if len(fs) != 2 {
		t.Fatalf("want 2 findings (example.com, www.example.com), got %d: %v", len(fs), byName)
	}

	apex := decode(t, byName["example.com"])
	want := map[string][]string{
		"A":    {"93.184.216.34"},
		"AAAA": {"2606:2800:21f:cb07:6820:80da:af6b:8b2c"},
		"MX":   {"mail.example.com"},
		"NS":   {"ns1.example.com", "ns2.example.com"},
		"SOA":  {"ns1.example.com", "hostmaster.example.com", "ns2.example.com"},
		"TXT":  {"v=spf1 -all"},
	}
	if apex.Value != "example.com" || !reflect.DeepEqual(apex.DNSRecords, want) {
		t.Errorf("apex item:\n got %+v\nwant %+v", apex, want)
	}

	www := decode(t, byName["www.example.com"])
	wantWWW := map[string][]string{"A": {"93.184.216.34"}, "CNAME": {"example.com"}}
	if !reflect.DeepEqual(www.DNSRecords, wantWWW) {
		t.Errorf("www records: got %v want %v", www.DNSRecords, wantWWW)
	}
	if _, ok := www.DNSRecords["MX"]; ok {
		t.Error("types without records must be omitted")
	}
}

func TestParseDnsxLine_SevenTypes(t *testing.T) {
	line := `{"host":"x.example.com.","a":["1.1.1.1"],"aaaa":["::1"],"cname":["c.example.com"],"mx":["m.example.com"],"ns":["n.example.com"],"soa":[{"ns":"n.example.com","mailbox":"h.example.com"}],"txt":["a","a"]}`
	name, rec, err := parseDnsxLine([]byte(line))
	if err != nil {
		t.Fatal(err)
	}
	if name != "x.example.com" {
		t.Errorf("name %q", name)
	}
	want := map[string][]string{
		"A": {"1.1.1.1"}, "AAAA": {"::1"}, "CNAME": {"c.example.com"}, "MX": {"m.example.com"},
		"NS": {"n.example.com"}, "SOA": {"n.example.com", "h.example.com"}, "TXT": {"a"},
	}
	if !reflect.DeepEqual(rec, want) {
		t.Errorf("got %v want %v", rec, want)
	}
}

func TestExecute_InputDomainIsFedToDnsxFirst(t *testing.T) {
	stdin := filepath.Join(t.TempDir(), "stdin")
	t.Setenv("FAKE_DNSX_STDIN_FILE", stdin)
	if _, err := run(t, "default"); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(stdin)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Split(string(raw), "\n"); got[0] != "example.com" || !slices.Contains(got, "www.example.com") {
		t.Errorf("dnsx stdin = %v, want target first then subfinder names", got)
	}
}

func TestExecute_NoOutputIsSuccess(t *testing.T) {
	fs, err := run(t, "empty")
	if err != nil || len(fs) != 0 {
		t.Fatalf("want 0 findings and nil error, got %d, %v", len(fs), err)
	}
}

func TestExecute_PassesProxyAndResolver(t *testing.T) {
	dir := t.TempDir()
	subArgs, dnsxArgs := filepath.Join(dir, "sub.json"), filepath.Join(dir, "dnsx.json")
	t.Setenv("FAKE_SUBFINDER_ARGS_FILE", subArgs)
	t.Setenv("FAKE_DNSX_ARGS_FILE", dnsxArgs)
	t.Setenv("HTTPS_PROXY", "http://u:p@proxy:3128")
	if _, err := run(t, "default"); err != nil {
		t.Fatal(err)
	}
	if got := readArgs(t, subArgs); !slices.Equal(got, []string{"-duc", "-silent", "-d", "example.com", "-proxy", "http://u:p@proxy:3128"}) {
		t.Errorf("subfinder argv = %v", got)
	}
	wantDnsx := []string{"-duc", "-silent", "-json", "-a", "-aaaa", "-cname", "-mx", "-ns", "-soa", "-txt", "-r"}
	got := readArgs(t, dnsxArgs)
	// The forwarder address is the bound one (port 0 here, 5353 in production).
	if len(got) != len(wantDnsx)+1 || !slices.Equal(got[:len(wantDnsx)], wantDnsx) || !strings.HasPrefix(got[len(got)-1], "127.0.0.1:") {
		t.Errorf("dnsx argv = %v", got)
	}
}

func TestExecute_OmitsProxyWhenUnset(t *testing.T) {
	subArgs := filepath.Join(t.TempDir(), "sub.json")
	t.Setenv("FAKE_SUBFINDER_ARGS_FILE", subArgs)
	t.Setenv("HTTPS_PROXY", "")
	if _, err := run(t, "default"); err != nil {
		t.Fatal(err)
	}
	if got := readArgs(t, subArgs); slices.Contains(got, "-proxy") {
		t.Errorf("-proxy must be omitted, got %v", got)
	}
}

func TestExecute_UsesProviderConfigFile(t *testing.T) {
	dir := t.TempDir()
	subArgs := filepath.Join(dir, "sub.json")
	pcDump := filepath.Join(dir, "pc.json")
	t.Setenv("FAKE_SUBFINDER_ARGS_FILE", subArgs)
	t.Setenv("FAKE_SUBFINDER_PC_DUMP", pcDump)
	t.Setenv("HTTPS_PROXY", "")
	providerConfig := "securitytrails:\n  - super-secret-key\n"

	if _, err := runWithProviderConfig(t, "default", &providerConfig); err != nil {
		t.Fatal(err)
	}

	args := readArgs(t, subArgs)
	var path string
	for i, arg := range args {
		if arg == "-pc" && i+1 < len(args) {
			path = args[i+1]
		}
	}
	if path == "" {
		t.Fatalf("subfinder argv has no -pc path: %v", args)
	}
	if len(args) != 6 || !slices.Equal(args[:4], []string{"-duc", "-silent", "-d", "example.com"}) {
		t.Errorf("unexpected subfinder argv: %v", args)
	}

	raw, err := os.ReadFile(pcDump)
	if err != nil {
		t.Fatal(err)
	}
	var dump struct {
		Found   bool   `json:"found"`
		Path    string `json:"path"`
		Content string `json:"content"`
		Mode    int    `json:"mode"`
		Error   string `json:"error"`
	}
	if err := json.Unmarshal(raw, &dump); err != nil {
		t.Fatal(err)
	}
	if !dump.Found || dump.Error != "" || dump.Path != path {
		t.Fatalf("provider config was not readable at %q: %+v", path, dump)
	}
	if dump.Content != strings.TrimSpace(providerConfig) {
		t.Errorf("provider config content = %q, want %q", dump.Content, strings.TrimSpace(providerConfig))
	}
	if dump.Mode != 0o600 {
		t.Errorf("provider config mode = %o, want 600", dump.Mode)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("provider config temp file still exists after Execute: %v", err)
	}
}

func TestExecute_WhitespaceProviderConfigUsesDefaultPath(t *testing.T) {
	subArgs := filepath.Join(t.TempDir(), "sub.json")
	t.Setenv("FAKE_SUBFINDER_ARGS_FILE", subArgs)
	t.Setenv("HTTPS_PROXY", "")
	providerConfig := " \n\t "

	if _, err := runWithProviderConfig(t, "default", &providerConfig); err != nil {
		t.Fatal(err)
	}
	if got := readArgs(t, subArgs); slices.Contains(got, "-pc") {
		t.Errorf("blank providerConfig must not pass -pc, got %v", got)
	}
}

func TestExecute_InvalidProviderConfigIsFatalAndNotPassedToTool(t *testing.T) {
	subArgs := filepath.Join(t.TempDir(), "sub.json")
	t.Setenv("FAKE_SUBFINDER_ARGS_FILE", subArgs)
	t.Setenv("HTTPS_PROXY", "")
	providerConfig := "securitytrails: [unterminated"

	_, err := runWithProviderConfig(t, "default", &providerConfig)
	if err == nil || !strings.Contains(err.Error(), "fatal:") || strings.Contains(err.Error(), "unterminated") {
		t.Fatalf("want fatal config error without echoing the config, got %v", err)
	}
	if _, statErr := os.Stat(subArgs); !os.IsNotExist(statErr) {
		t.Errorf("subfinder must not start for an invalid provider config")
	}
}

func TestExecute_ToolFailuresAreRetryable(t *testing.T) {
	for mode, want := range map[string]string{"subfail": "all sources failed", "dnsxfail": "dnsx: boom"} {
		_, err := run(t, mode)
		if err == nil || !strings.Contains(err.Error(), "retryable:") || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err = %v, want retryable containing %q", mode, err, want)
		}
	}
}

func TestExecute_GarbageOutputIsError(t *testing.T) {
	fs, err := run(t, "garbage")
	if err == nil || !strings.Contains(err.Error(), "unreadable output line") || len(fs) != 0 {
		t.Fatalf("want unreadable-line error and no findings, got %d, %v", len(fs), err)
	}
}

func TestValidate(t *testing.T) {
	if err := (Adapter{}).Validate(context.Background(), map[string]any{"target": "example.com"}); err != nil {
		t.Errorf("valid target rejected: %v", err)
	}
	if err := (Adapter{}).Validate(context.Background(), map[string]any{"target": "*.example.com"}); err == nil {
		t.Error("wildcard target must be rejected")
	}
}

func readArgs(t *testing.T, path string) []string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var a []string
	if err := json.Unmarshal(raw, &a); err != nil {
		t.Fatal(err)
	}
	return a
}

// dnsx dying early while subfinder keeps writing must not hang on a full pipe.
func TestExecute_DnsxExitsEarlyDoesNotHang(t *testing.T) {
	done := make(chan error, 1)
	go func() {
		_, err := run(t, "dnsxdie")
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "dnsx: exited") {
			t.Fatalf("want dnsx exit error, got %v", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("Execute hung after dnsx exited early")
	}
}

func TestExecute_SOAOnlyNamesSkippedExceptInput(t *testing.T) {
	fs, err := run(t, "soaonly")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, f := range fs {
		names = append(names, f.Name)
	}
	slices.Sort(names)
	// dead.example.com has only a SOA -> skipped; example.com (input) has only a
	// SOA in this mode but is always emitted.
	if !slices.Equal(names, []string{"example.com", "www.example.com"}) {
		t.Fatalf("names = %v", names)
	}
}
