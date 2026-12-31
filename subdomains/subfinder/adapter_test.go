package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"math"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/oasm-platform/oasm-connectors/sdk/connector"
	"gopkg.in/yaml.v3"
)

var (
	fakeBins    = map[string]string{}
	fakeBinOnce sync.Once
)

func init() {
	childEnvKeys = append(childEnvKeys, "FAKE_MODE", "FAKE_SUBFINDER_ARGS_FILE", "FAKE_SUBFINDER_PC_DUMP", "FAKE_SUBFINDER_ENV_FILE",
		"FAKE_DNSX_ARGS_FILE", "FAKE_DNSX_STDIN_FILE", "FAKE_DNSX_ENV_FILE")
}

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
	return runWithConfig(t, mode, nil)
}

func runWithConfig(t *testing.T, mode string, cfg map[string]string) ([]connector.Finding, error) {
	t.Helper()
	buildFakes(t)
	forwarderListen = "127.0.0.1:0"
	t.Cleanup(func() { forwarderListen = "127.0.0.1:5353" })
	t.Setenv("FAKE_MODE", mode)
	ctx := context.Background()
	if cfg != nil {
		raw, err := json.Marshal(cfg)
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

type pcDump struct {
	Found   bool   `json:"found"`
	Path    string `json:"path"`
	Content string `json:"content"`
	Mode    int    `json:"mode"`
	Error   string `json:"error"`
}

func readPCDump(t *testing.T, path string) pcDump {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var d pcDump
	if err := json.Unmarshal(raw, &d); err != nil {
		t.Fatal(err)
	}
	return d
}

func readProviderConfig(t *testing.T, path string) map[string][]string {
	t.Helper()
	d := readPCDump(t, path)
	if !d.Found || d.Error != "" {
		t.Fatalf("provider config was not readable at %q: %+v", d.Path, d)
	}
	var providers map[string][]string
	if err := yaml.Unmarshal([]byte(d.Content), &providers); err != nil {
		t.Fatalf("provider config is not valid YAML: %v\n%s", err, d.Content)
	}
	return providers
}

func flagValue(args []string, flag string) string {
	for i, arg := range args {
		if arg == flag && i+1 < len(args) {
			return args[i+1]
		}
	}
	return ""
}

func TestExecute_UsesProviderConfigFile(t *testing.T) {
	dir := t.TempDir()
	subArgs := filepath.Join(dir, "sub.json")
	pcDumpPath := filepath.Join(dir, "pc.json")
	t.Setenv("FAKE_SUBFINDER_ARGS_FILE", subArgs)
	t.Setenv("FAKE_SUBFINDER_PC_DUMP", pcDumpPath)
	t.Setenv("HTTPS_PROXY", "")

	cfg := map[string]string{"securitytrailsApiKey": "super-secret-key"}
	if _, err := runWithConfig(t, "default", cfg); err != nil {
		t.Fatal(err)
	}

	args := readArgs(t, subArgs)
	path := flagValue(args, "-pc")
	if path == "" {
		t.Fatalf("subfinder argv has no -pc path: %v", args)
	}
	if want := []string{"-duc", "-silent", "-d", "example.com", "-pc", path}; !slices.Equal(args, want) {
		t.Errorf("subfinder argv = %v, want %v", args, want)
	}
	if slices.Contains(args, "-s") {
		t.Errorf("default provider must not add -s, got %v", args)
	}

	dump := readPCDump(t, pcDumpPath)
	if !dump.Found || dump.Error != "" || dump.Path != path {
		t.Fatalf("provider config was not readable at %q: %+v", path, dump)
	}
	var providers map[string][]string
	if err := yaml.Unmarshal([]byte(dump.Content), &providers); err != nil {
		t.Fatalf("provider config is not valid YAML: %v\n%s", err, dump.Content)
	}
	if want := map[string][]string{"securitytrails": {"super-secret-key"}}; !reflect.DeepEqual(providers, want) {
		t.Errorf("provider config = %v, want %v", providers, want)
	}
	if dump.Mode != 0o600 {
		t.Errorf("provider config mode = %o, want 600", dump.Mode)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("provider config temp file still exists after Execute: %v", err)
	}
}

func TestExecute_GeneratesProviderConfigAndSelectsNonDefaultSources(t *testing.T) {
	dir := t.TempDir()
	subArgs := filepath.Join(dir, "sub.json")
	pcDumpPath := filepath.Join(dir, "pc.json")
	t.Setenv("FAKE_SUBFINDER_ARGS_FILE", subArgs)
	t.Setenv("FAKE_SUBFINDER_PC_DUMP", pcDumpPath)
	t.Setenv("HTTPS_PROXY", "")

	cfg := map[string]string{
		"securitytrailsApiKey": "st-1, st-2\nst-3\nst-1",
		"shodanApiKey":         "shodan-key",
		"virustotalApiKey":     "vt-key",
		"githubApiKey":         "gh-key",
		"netlasApiKey":         "netlas-key",
	}
	if _, err := runWithConfig(t, "default", cfg); err != nil {
		t.Fatal(err)
	}

	args := readArgs(t, subArgs)
	path := flagValue(args, "-pc")
	if path == "" {
		t.Fatalf("subfinder argv has no -pc path: %v", args)
	}
	wantSources := append(slices.Clone(defaultSubfinderSources), "github", "netlas")
	slices.Sort(wantSources)
	if got := flagValue(args, "-s"); got != strings.Join(wantSources, ",") {
		t.Errorf("-s = %q, want defaults plus github and netlas: %q", got, strings.Join(wantSources, ","))
	}
	if want := []string{"-duc", "-silent", "-d", "example.com", "-pc", path, "-s", strings.Join(wantSources, ",")}; !slices.Equal(args, want) {
		t.Errorf("subfinder argv = %v, want %v", args, want)
	}

	dump := readPCDump(t, pcDumpPath)
	var providers map[string][]string
	if err := yaml.Unmarshal([]byte(dump.Content), &providers); err != nil {
		t.Fatalf("provider config is not valid YAML: %v\n%s", err, dump.Content)
	}
	want := map[string][]string{
		"securitytrails": {"st-1", "st-2", "st-3"},
		"shodan":         {"shodan-key"},
		"virustotal":     {"vt-key"},
		"github":         {"gh-key"},
		"netlas":         {"netlas-key"},
	}
	if !reflect.DeepEqual(providers, want) {
		t.Errorf("provider config = %v, want %v", providers, want)
	}
	if dump.Mode != 0o600 {
		t.Errorf("provider config mode = %o, want 600", dump.Mode)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("provider config temp file still exists after Execute: %v", err)
	}
}

func TestExecute_FofaAndCensysCredentials(t *testing.T) {
	dir := t.TempDir()
	subArgs := filepath.Join(dir, "sub.json")
	pcDumpPath := filepath.Join(dir, "pc.json")
	t.Setenv("FAKE_SUBFINDER_ARGS_FILE", subArgs)
	t.Setenv("FAKE_SUBFINDER_PC_DUMP", pcDumpPath)
	t.Setenv("HTTPS_PROXY", "")

	cfg := map[string]string{
		"fofaCredential":   "alice@example.com:secret, bob@example.com:key2\n alice@example.com:secret ",
		"censysCredential": " pat1 , pat2:org-1\npat1 ",
	}
	if _, err := runWithConfig(t, "default", cfg); err != nil {
		t.Fatal(err)
	}

	args := readArgs(t, subArgs)
	path := flagValue(args, "-pc")
	if path == "" {
		t.Fatalf("subfinder argv has no -pc path: %v", args)
	}
	if want := []string{"-duc", "-silent", "-d", "example.com", "-pc", path}; !slices.Equal(args, want) {
		t.Errorf("subfinder argv = %v, want %v", args, want)
	}
	if slices.Contains(args, "-s") {
		t.Errorf("fofa and censys are default sources and need no -s, got %v", args)
	}

	got := readProviderConfig(t, pcDumpPath)
	want := map[string][]string{
		"fofa":   {"alice@example.com:secret", "bob@example.com:key2"},
		"censys": {"pat1", "pat2:org-1"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("provider config = %v, want %v", got, want)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("provider config temp file still exists after Execute: %v", err)
	}
}

func TestExecute_InvalidCompositeCredentialIsFatalAndNotEchoed(t *testing.T) {
	cases := []struct {
		name    string
		field   string
		value   string
		wantErr string
	}{
		{name: "fofa missing key", field: "fofaCredential", value: "topsecret", wantErr: "expected email:API-key"},
		{name: "fofa empty email", field: "fofaCredential", value: ":topsecret", wantErr: "expected non-empty email:API-key"},
		{name: "fofa empty key", field: "fofaCredential", value: "user@example.com:", wantErr: "expected non-empty email:API-key"},
		{name: "fofa extra colon", field: "fofaCredential", value: "user@example.com:topsecret:extra", wantErr: "expected email:API-key"},
		{name: "censys empty org", field: "censysCredential", value: "topsecret:", wantErr: "expected non-empty PAT or PAT:ORG_ID"},
		{name: "censys empty pat", field: "censysCredential", value: ":topsecret", wantErr: "expected non-empty PAT or PAT:ORG_ID"},
		{name: "censys extra colon", field: "censysCredential", value: "pat:org:extra", wantErr: "expected PAT or PAT:ORG_ID"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			subArgs := filepath.Join(t.TempDir(), "sub.json")
			t.Setenv("FAKE_SUBFINDER_ARGS_FILE", subArgs)
			t.Setenv("HTTPS_PROXY", "")

			_, err := runWithConfig(t, "default", map[string]string{tc.field: tc.value})
			if err == nil || !strings.Contains(err.Error(), "fatal:") || !strings.Contains(err.Error(), tc.field) || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("want fatal %s error, got %v", tc.wantErr, err)
			}
			for _, secret := range []string{"topsecret", "user@example.com", "example.com"} {
				if strings.Contains(err.Error(), secret) {
					t.Errorf("error echoed credential value %q: %v", secret, err)
				}
			}
			if _, statErr := os.Stat(subArgs); !os.IsNotExist(statErr) {
				t.Errorf("subfinder must not start for an invalid credential")
			}
		})
	}
}

// Provider values must reach their source as written, so $ is not accepted.
func TestExecute_ProviderValueWithDollarIsFatalAndNotEchoed(t *testing.T) {
	for field, value := range map[string]string{
		"shodanApiKey":     "$topsecret",
		"githubApiKey":     "good-key, a $topsecret",
		"netlasApiKey":     `"$topsecret"`,
		"fofaCredential":   "$topsecret:key",
		"censysCredential": "pat:$topsecret",
	} {
		t.Run(field, func(t *testing.T) {
			subArgs := filepath.Join(t.TempDir(), "sub.json")
			t.Setenv("FAKE_SUBFINDER_ARGS_FILE", subArgs)
			_, err := runWithConfig(t, "default", map[string]string{field: value})
			if err == nil || !strings.HasPrefix(err.Error(), "fatal: subfinder: "+field+": ") || strings.Contains(err.Error(), "topsecret") {
				t.Fatalf("want a fatal %s error without the value, got %v", field, err)
			}
			if _, statErr := os.Stat(subArgs); !os.IsNotExist(statErr) {
				t.Error("subfinder must not start for a rejected value")
			}
		})
	}
}

func TestExecute_BlankProviderFieldsUseDefaultPath(t *testing.T) {
	subArgs := filepath.Join(t.TempDir(), "sub.json")
	t.Setenv("FAKE_SUBFINDER_ARGS_FILE", subArgs)
	t.Setenv("HTTPS_PROXY", "")

	cfg := map[string]string{
		"securitytrailsApiKey": " \n\t ",
		"githubApiKey":         ",",
		"fofaCredential":       " , ",
		"censysCredential":     "\n",
	}
	if _, err := runWithConfig(t, "default", cfg); err != nil {
		t.Fatal(err)
	}
	if got := readArgs(t, subArgs); !slices.Equal(got, []string{"-duc", "-silent", "-d", "example.com"}) {
		t.Errorf("blank provider fields must keep default argv, got %v", got)
	}
}

func TestExecute_OversizedProviderFieldIsFatalAndNotPassedToTool(t *testing.T) {
	subArgs := filepath.Join(t.TempDir(), "sub.json")
	t.Setenv("FAKE_SUBFINDER_ARGS_FILE", subArgs)
	t.Setenv("HTTPS_PROXY", "")
	secret := strings.Repeat("k", maxAPIKeyFieldBytes+1)

	_, err := runWithConfig(t, "default", map[string]string{"shodanApiKey": secret})
	if err == nil || !strings.Contains(err.Error(), "fatal:") || !strings.Contains(err.Error(), "shodanApiKey") || strings.Contains(err.Error(), strings.Repeat("k", 32)) {
		t.Fatalf("want fatal field error without echoing the key, got %v", err)
	}
	if _, statErr := os.Stat(subArgs); !os.IsNotExist(statErr) {
		t.Errorf("subfinder must not start for an oversized provider field")
	}
}

func TestManifestConfigSchemaMatchesProviderFields(t *testing.T) {
	raw, err := os.ReadFile("manifest.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var m struct {
		ConfigInband bool `yaml:"configInband"`
		ConfigSchema struct {
			Required   []string `yaml:"required"`
			Properties map[string]struct {
				Type      string `yaml:"type"`
				UIWidget  string `yaml:"ui:widget"`
				MaxLength int    `yaml:"maxLength"`
			} `yaml:"properties"`
		} `yaml:"configSchema"`
	}
	if err := yaml.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	if !m.ConfigInband {
		t.Error("manifest must keep configInband: true so keys stay out of the container env")
	}
	if len(m.ConfigSchema.Required) != 0 {
		t.Errorf("provider fields must remain optional; manifest requires %v", m.ConfigSchema.Required)
	}
	if len(m.ConfigSchema.Properties) != len(providerKeyFields) {
		t.Errorf("configSchema has %d properties, adapter maps %d fields", len(m.ConfigSchema.Properties), len(providerKeyFields))
	}
	for _, f := range providerKeyFields {
		p, ok := m.ConfigSchema.Properties[f.field]
		if !ok {
			t.Errorf("adapter field %q missing from configSchema", f.field)
			continue
		}
		if p.Type != "string" || p.UIWidget != "password" || p.MaxLength != maxAPIKeyFieldBytes {
			t.Errorf("%s schema = %+v, want password string maxLength %d", f.field, p, maxAPIKeyFieldBytes)
		}
	}
}

func TestDefaultSubfinderSources(t *testing.T) {
	// Pinned to subfinder v2.17.0; update both the list and these assertions
	// together when the Dockerfile's subfinder version changes.
	if len(defaultSubfinderSources) != 40 {
		t.Fatalf("defaultSubfinderSources has %d entries, want 40 for subfinder v2.17.0", len(defaultSubfinderSources))
	}
	if !slices.IsSorted(defaultSubfinderSources) || len(slices.Compact(slices.Clone(defaultSubfinderSources))) != len(defaultSubfinderSources) {
		t.Error("defaultSubfinderSources must be sorted and duplicate-free")
	}
	for _, source := range []string{"securitytrails", "shodan", "virustotal", "fofa", "censys", "submd"} {
		if !slices.Contains(defaultSubfinderSources, source) {
			t.Errorf("%s should be a default source", source)
		}
	}
	for _, source := range []string{"github", "netlas"} {
		if slices.Contains(defaultSubfinderSources, source) {
			t.Errorf("%s is not a default source and must be added via -s when keyed", source)
		}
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

// fakeResolver is a DNS-over-TCP upstream (what the forwarder speaks)
// answering every query with rcode.
func fakeResolver(t *testing.T, rcode byte) string {
	return fakeResolverUntil(t, rcode, math.MaxInt64)
}

// fakeResolverUntil goes silent for good after limit answers.
func fakeResolverUntil(t *testing.T, rcode byte, limit int64) string {
	var answers atomic.Int64
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				var l [2]byte
				for {
					if _, err := io.ReadFull(c, l[:]); err != nil {
						return
					}
					q := make([]byte, binary.BigEndian.Uint16(l[:]))
					if _, err := io.ReadFull(c, q); err != nil || len(q) < 12 || answers.Add(1) > limit {
						return
					}
					q[2], q[3] = 0x81, 0x80|rcode // QR, RD, RA + rcode
					if _, err := c.Write(append(l[:], q...)); err != nil {
						return
					}
				}
			}()
		}
	}()
	return ln.Addr().String()
}

// dnsx prints nothing and exits 0 when no resolver can be reached; that must
// not look like a domain without subdomains.
func TestExecute_NoResolverReachableIsRetryable(t *testing.T) {
	t.Setenv("ALL_PROXY", "")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("OASM_DNS_RESOLVERS", ln.Addr().String())
	_ = ln.Close() // nothing listens there any more
	fs, err := run(t, "query")
	if err == nil || err.Error() != "retryable: subfinder: no DNS resolver answered" || len(fs) != 0 {
		t.Fatalf("want the no-resolver error and no findings, got %d, %v", len(fs), err)
	}
}

// One early answer must not hide that every later lookup was lost.
func TestExecute_ResolverLostPartWayIsRetryable(t *testing.T) {
	t.Setenv("ALL_PROXY", "")
	t.Setenv("OASM_DNS_RESOLVERS", fakeResolverUntil(t, 3, 1))
	if _, err := run(t, "query"); err == nil || err.Error() != "retryable: subfinder: no DNS resolver answered" {
		t.Fatalf("want the no-resolver error, got %v", err)
	}
}

// Any answer proves the resolver is there: a target that does not exist
// (NXDOMAIN) or whose zone is broken (SERVFAIL) is a finished, empty run.
func TestExecute_NegativeDNSAnswersAreSuccess(t *testing.T) {
	t.Setenv("ALL_PROXY", "")
	for name, rcode := range map[string]byte{"NXDOMAIN": 3, "SERVFAIL": 2} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("OASM_DNS_RESOLVERS", fakeResolver(t, rcode))
			fs, err := run(t, "query")
			if err != nil || len(fs) != 0 {
				t.Fatalf("want 0 findings and nil error, got %d, %v", len(fs), err)
			}
		})
	}
}

func TestExecute_ChildEnvironmentIsMinimal(t *testing.T) {
	dir := t.TempDir()
	for _, k := range []string{"WORKER_TOKEN", "OASM_CONFIG", "INPUT_TARGET", "HTTPS_PROXY", "ALL_PROXY", "SOMETHING_ELSE"} {
		t.Setenv(k, "")
	}
	t.Setenv("WORKER_TOKEN", "tok")
	t.Setenv("SOMETHING_ELSE", "x")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	files := map[string]string{"subfinder": filepath.Join(dir, "sub.json"), "dnsx": filepath.Join(dir, "dnsx.json")}
	t.Setenv("FAKE_SUBFINDER_ENV_FILE", files["subfinder"])
	t.Setenv("FAKE_DNSX_ENV_FILE", files["dnsx"])
	if _, err := run(t, "default"); err != nil {
		t.Fatal(err)
	}
	for name, file := range files {
		var keys []string
		for _, kv := range readArgs(t, file) {
			k, _, _ := strings.Cut(kv, "=")
			keys = append(keys, k)
			if !slices.Contains(childEnvKeys, k) {
				t.Errorf("%s inherited %s", name, k)
			}
		}
		if !slices.Contains(keys, "PATH") || !slices.Contains(keys, "HOME") {
			t.Errorf("%s needs PATH and HOME, got %v", name, keys)
		}
	}
}
