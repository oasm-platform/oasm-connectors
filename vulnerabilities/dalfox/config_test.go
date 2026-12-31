package main

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/oasm-platform/oasm-connectors/sdk/connector"
)

func boolPtr(b bool) *bool { return &b }

const testTarget = "https://example.com/search?q=a"

func args(cfg *dalfoxConfig) []string {
	return buildArgs(testTarget, cfg, "/work/config.json", "", "")
}

// assertPair fails unless flag is immediately followed by value somewhere in argv.
func assertPair(t *testing.T, argv []string, flag, value string) {
	t.Helper()
	for i := 0; i+1 < len(argv); i++ {
		if argv[i] == flag && argv[i+1] == value {
			return
		}
	}
	t.Fatalf("argv lacks %s %s: %q", flag, value, argv)
}

func countFlag(argv []string, flag string) int {
	n := 0
	for _, a := range argv {
		if a == flag {
			n++
		}
	}
	return n
}

func TestBuildArgsFixedPrefixAlwaysPresent(t *testing.T) {
	argv := args(&dalfoxConfig{})
	want := []string{"scan", "--input-type", "url", "-f", "jsonl", "--silence", "--no-color", "--config", "/work/config.json"}
	if !slices.Equal(argv[:len(want)], want) {
		t.Fatalf("prefix = %q, want %q", argv[:len(want)], want)
	}
}

func TestBuildArgsTargetIsLastAfterDoubleDash(t *testing.T) {
	argv := args(&dalfoxConfig{Headers: []string{"X-A: 1"}})
	n := len(argv)
	if argv[n-2] != "--" || argv[n-1] != testTarget {
		t.Fatalf("tail = %q, want [-- %s]", argv[n-2:], testTarget)
	}
}

func TestBuildArgsOmitsDefaults(t *testing.T) {
	argv := args(&dalfoxConfig{})
	for _, flag := range []string{"-X", "-d", "-H", "--cookies", "-p", "--timeout", "--workers", "--delay",
		"--rate-limit", "--proxy", "--insecure=false", "-F", "--deep-scan", "--min-confidence", "-b", "--custom-payload"} {
		if slices.Contains(argv, flag) {
			t.Errorf("zero config emitted %s: %q", flag, argv)
		}
	}
	// The finding cap is the one value always passed: it bounds the scan.
	assertPair(t, argv, "--limit", "1000")
}

func TestBuildArgsMapsEachConfigKey(t *testing.T) {
	tests := []struct {
		name  string
		cfg   dalfoxConfig
		flag  string
		value string // "" means a bare switch
	}{
		{"method", dalfoxConfig{Method: "POST"}, "-X", "POST"},
		{"data", dalfoxConfig{Data: "a=b"}, "-d", "a=b"},
		{"headers", dalfoxConfig{Headers: []string{"X-Api-Key: k"}}, "-H", "X-Api-Key: k"},
		{"cookies", dalfoxConfig{Cookies: []string{"sid=1"}}, "--cookies", "sid=1"},
		{"params", dalfoxConfig{Params: []string{"q:query"}}, "-p", "q:query"},
		{"ignoreParams", dalfoxConfig{IgnoreParams: []string{"csrf"}}, "--ignore-param", "csrf"},
		{"userAgent", dalfoxConfig{UserAgent: "UA/1"}, "--user-agent", "UA/1"},
		{"followRedirects", dalfoxConfig{FollowRedirects: true}, "-F", ""},
		{"insecure false", dalfoxConfig{Insecure: boolPtr(false)}, "--insecure=false", ""},
		{"timeout", dalfoxConfig{Timeout: 20}, "--timeout", "20"},
		{"scanTimeout", dalfoxConfig{ScanTimeout: 600}, "--scan-timeout", "600"},
		{"delay", dalfoxConfig{Delay: 100}, "--delay", "100"},
		{"rateLimit", dalfoxConfig{RateLimit: 20}, "--rate-limit", "20"},
		{"retries", dalfoxConfig{Retries: 2}, "--retries", "2"},
		{"workers", dalfoxConfig{Workers: 10}, "--workers", "10"},
		{"encoders", dalfoxConfig{Encoders: []string{"url", "html"}}, "-e", "url,html"},
		{"onlyPoc", dalfoxConfig{OnlyPoc: []string{"v", "a"}}, "--only-poc", "v,a"},
		{"minConfidence", dalfoxConfig{MinConfidence: "high"}, "--min-confidence", "high"},
		{"maxFindings", dalfoxConfig{MaxFindings: 5}, "--limit", "5"},
		{"deepScan", dalfoxConfig{DeepScan: true}, "--deep-scan", ""},
		{"skipDiscovery", dalfoxConfig{SkipDiscovery: true}, "--skip-discovery", ""},
		{"skipMining", dalfoxConfig{SkipMining: true}, "--skip-mining", ""},
		{"skipAstAnalysis", dalfoxConfig{SkipAstAnalysis: true}, "--skip-ast-analysis", ""},
		{"analyzeExternalJs", dalfoxConfig{AnalyzeExternalJs: true}, "--analyze-external-js", ""},
		{"detectOutdatedLibs", dalfoxConfig{DetectOutdatedLibs: true}, "--detect-outdated-libs", ""},
		{"hpp", dalfoxConfig{HPP: true}, "--hpp", ""},
		{"wafEvasion", dalfoxConfig{WafEvasion: true}, "--waf-evasion", ""},
		{"wafBypass", dalfoxConfig{WafBypass: "off"}, "--waf-bypass", "off"},
		{"forceWaf", dalfoxConfig{ForceWaf: "cloudflare"}, "--force-waf", "cloudflare"},
		{"includeUrl", dalfoxConfig{IncludeURL: []string{"/api/"}}, "--include-url", "/api/"},
		{"excludeUrl", dalfoxConfig{ExcludeURL: []string{"/logout"}}, "--exclude-url", "/logout"},
		{"outOfScope", dalfoxConfig{OutOfScope: []string{"*.gov"}}, "--out-of-scope", "*.gov"},
		{"blindCallback", dalfoxConfig{BlindCallback: "https://cb.example.net/x"}, "-b", "https://cb.example.net/x"},
		{"remotePayloads", dalfoxConfig{RemotePayloads: []string{"portswigger"}}, "--remote-payloads", "portswigger"},
		{"sxss", dalfoxConfig{Sxss: true}, "--sxss", ""},
		{"sxssUrls", dalfoxConfig{Sxss: true, SxssURLs: []string{"https://example.com/view"}}, "--sxss-url", "https://example.com/view"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := tt.cfg
			if err := cfg.validate(); err != nil {
				t.Fatalf("validate: %v", err)
			}
			argv := args(&cfg)
			if tt.value == "" {
				if !slices.Contains(argv, tt.flag) {
					t.Fatalf("argv lacks %s: %q", tt.flag, argv)
				}
				return
			}
			assertPair(t, argv, tt.flag, tt.value)
		})
	}
}

func TestBuildArgsRepeatsListFlags(t *testing.T) {
	argv := args(&dalfoxConfig{Headers: []string{"A: 1", "B: 2"}, Cookies: []string{"a=1", "b=2", "c=3"}})
	if countFlag(argv, "-H") != 2 || countFlag(argv, "--cookies") != 3 {
		t.Fatalf("list flags not repeated: %q", argv)
	}
}

func TestBuildArgsCustomPayloadAndProxy(t *testing.T) {
	cfg := &dalfoxConfig{CustomPayloads: []string{"<x>"}, OnlyCustomPayload: true}
	argv := buildArgs(testTarget, cfg, "/work/config.json", "/work/payloads.txt", "http://tok@proxy:8080")
	assertPair(t, argv, "--custom-payload", "/work/payloads.txt")
	assertPair(t, argv, "--proxy", "http://tok@proxy:8080")
	if !slices.Contains(argv, "--only-custom-payload") {
		t.Fatalf("argv lacks --only-custom-payload: %q", argv)
	}
}

func TestBuildArgsOrderIsDeterministic(t *testing.T) {
	cfg := &dalfoxConfig{Headers: []string{"A: 1"}, Workers: 3, Encoders: []string{"url"}, DeepScan: true, Method: "POST"}
	first := args(cfg)
	for range 20 {
		if got := args(cfg); !slices.Equal(got, first) {
			t.Fatalf("argv changed between calls:\n%q\n%q", first, got)
		}
	}
}

// forbiddenFlags read or write arbitrary paths, leak target data to third
// parties, or belong to the adapter. No config value may produce them.
var forbiddenFlags = []string{
	"-o", "--output", "--state-file", "--baseline", "--retest", "-W", "--mining-dict-word",
	"--cookie-from-raw", "--out-of-scope-file", "--custom-blind-xss-payload",
	"--blind-oob", "--blind-oob-secret", "--remote-wordlists", "--debug",
	"--include-request", "--include-response", "--include-all", "--found-action",
}

func fullConfig() *dalfoxConfig {
	return &dalfoxConfig{
		Method: "POST", Data: "a=b", Headers: []string{"A: 1"}, Cookies: []string{"c=1"}, Params: []string{"q"},
		IgnoreParams: []string{"x"}, UserAgent: "ua", FollowRedirects: true, Insecure: boolPtr(false),
		Timeout: 5, ScanTimeout: 5, Delay: 5, RateLimit: 5, Retries: 1, Workers: 5,
		Encoders: []string{"url"}, OnlyPoc: []string{"v"}, MinConfidence: "high", MaxFindings: 5,
		DeepScan: true, SkipDiscovery: true, SkipMining: true, SkipAstAnalysis: true, AnalyzeExternalJs: true,
		DetectOutdatedLibs: true, HPP: true, WafEvasion: true, WafBypass: "auto", ForceWaf: "aws",
		IncludeURL: []string{"a"}, ExcludeURL: []string{"b"}, OutOfScope: []string{"*.gov"},
		BlindCallback: "https://cb.example.net", CustomPayloads: []string{"<x>"}, OnlyCustomPayload: true,
		RemotePayloads: []string{"payloadbox"}, Sxss: true, SxssURLs: []string{"https://example.com/v"},
	}
}

func TestBuildArgsNeverEmitsForbiddenFlags(t *testing.T) {
	cfg := fullConfig()
	if err := cfg.validate(); err != nil {
		t.Fatalf("full config must be valid: %v", err)
	}
	argv := buildArgs(testTarget, cfg, "/work/config.json", "/work/payloads.txt", "http://p:1")
	for _, a := range argv {
		name, _, _ := strings.Cut(a, "=")
		if slices.Contains(forbiddenFlags, name) {
			t.Errorf("forbidden flag %q in argv %q", a, argv)
		}
	}
	// The adapter owns these; they must appear exactly once.
	for _, owned := range []string{"--config", "--input-type", "-f"} {
		if n := countFlag(argv, owned); n != 1 {
			t.Errorf("%s appears %d times", owned, n)
		}
	}
}

func TestValidateRejectsBadConfig(t *testing.T) {
	long := strings.Repeat("a", 5000)
	tests := []struct {
		name string
		cfg  dalfoxConfig
		want string
	}{
		{"header CRLF", dalfoxConfig{Headers: []string{"A: 1\r\nB: 2"}}, "headers"},
		{"header without colon", dalfoxConfig{Headers: []string{"nocolon"}}, "headers"},
		{"header too long", dalfoxConfig{Headers: []string{"A: " + long}}, "headers"},
		{"cookie LF", dalfoxConfig{Cookies: []string{"a=1\nb"}}, "cookies"},
		{"user agent CR", dalfoxConfig{UserAgent: "a\rb"}, "userAgent"},
		{"method", dalfoxConfig{Method: "TRACE"}, "method"},
		{"param syntax", dalfoxConfig{Params: []string{"q:nowhere"}}, "params"},
		{"param leading dash", dalfoxConfig{Params: []string{"-o"}}, "params"},
		{"ignore param dash", dalfoxConfig{IgnoreParams: []string{"--output"}}, "ignoreParams"},
		{"timeout low", dalfoxConfig{Timeout: -1}, "timeout"},
		{"timeout high", dalfoxConfig{Timeout: 3601}, "timeout"},
		{"scan timeout", dalfoxConfig{ScanTimeout: 86401}, "scanTimeout"},
		{"delay", dalfoxConfig{Delay: 60001}, "delay"},
		{"rate", dalfoxConfig{RateLimit: 100001}, "rateLimit"},
		{"retries", dalfoxConfig{Retries: 11}, "retries"},
		{"workers", dalfoxConfig{Workers: 501}, "workers"},
		{"max findings", dalfoxConfig{MaxFindings: 10001}, "maxFindings"},
		{"encoder", dalfoxConfig{Encoders: []string{"rot13"}}, "encoders"},
		{"only poc", dalfoxConfig{OnlyPoc: []string{"x"}}, "onlyPoc"},
		{"min confidence", dalfoxConfig{MinConfidence: "medium"}, "minConfidence"},
		{"waf bypass", dalfoxConfig{WafBypass: "force"}, "wafBypass"},
		{"force waf", dalfoxConfig{ForceWaf: "mywaf"}, "forceWaf"},
		{"include regex", dalfoxConfig{IncludeURL: []string{"("}}, "includeUrl"},
		{"exclude regex", dalfoxConfig{ExcludeURL: []string{"[a"}}, "excludeUrl"},
		{"out of scope dash", dalfoxConfig{OutOfScope: []string{"-x"}}, "outOfScope"},
		{"blind callback scheme", dalfoxConfig{BlindCallback: "javascript:alert(1)"}, "blindCallback"},
		{"only custom without payloads", dalfoxConfig{OnlyCustomPayload: true}, "onlyCustomPayload"},
		{"custom payload newline", dalfoxConfig{CustomPayloads: []string{"a\nb"}}, "customPayloads"},
		{"remote payloads", dalfoxConfig{RemotePayloads: []string{"evil"}}, "remotePayloads"},
		{"sxss url scheme", dalfoxConfig{Sxss: true, SxssURLs: []string{"file:///etc/passwd"}}, "sxssUrls"},
		{"sxss url without sxss", dalfoxConfig{SxssURLs: []string{"https://example.com"}}, "sxssUrls"},
		{"data leading dash", dalfoxConfig{Data: "--output=/tmp/x"}, "data"},
		{"header leading dash", dalfoxConfig{Headers: []string{"-o: /tmp/x"}}, "headers"},
		{"cookie leading dash", dalfoxConfig{Cookies: []string{"--debug"}}, "cookies"},
		{"user agent leading dash", dalfoxConfig{UserAgent: "-S"}, "userAgent"},
		{"data too long", dalfoxConfig{Data: strings.Repeat("a", 64*1024+1)}, "data"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.cfg.validate()
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("validate() = %v, want error naming %q", err, tt.want)
			}
		})
	}
}

func TestValidateAcceptsZeroConfig(t *testing.T) {
	if err := (&dalfoxConfig{}).validate(); err != nil {
		t.Fatalf("zero config: %v", err)
	}
}

func TestProxyIsTheWorkerEgressProxy(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://tok@worker:26277")
	if got := resolveProxy(); got != "http://tok@worker:26277" {
		t.Fatalf("resolveProxy = %q", got)
	}
}

// The worker egress proxy is the connector's only way out of its internal
// network; a profile must not be able to point dalfox anywhere else.
func TestProfileCannotOverrideProxy(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://tok@worker:26277")
	ctx := connector.WithConfig(context.Background(), `{"proxy":"http://10.0.0.5:3128"}`)
	cfg, err := connector.LoadConfig[dalfoxConfig](ctx)
	if err != nil {
		t.Fatal(err)
	}
	argv := buildArgs(testTarget, cfg, "/work/config.json", "", resolveProxy())
	assertPair(t, argv, "--proxy", "http://tok@worker:26277")
	if slices.Contains(argv, "http://10.0.0.5:3128") {
		t.Fatalf("profile proxy reached argv: %q", argv)
	}
}
