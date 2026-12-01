package main

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	httphelper "github.com/oasm-platform/oasm-connectors/sdk/http"
)

// defaultMaxFindings caps a run when the profile sets no maxFindings: dalfox
// stops scanning once it has this many results (--limit), and the adapter
// stops reading at the same count.
const defaultMaxFindings = 1000

// dalfoxConfig is the per-job scan profile (OASM_CONFIG), mirroring the
// manifest's configSchema. Every key is optional; a zero value means "dalfox
// default" and emits no flag.
//
// Flags that read or write files (--output, --state-file, --baseline,
// --mining-dict-word, --cookie-from-raw, --out-of-scope-file,
// --custom-blind-xss-payload), --blind-oob (which registers with the public
// interactsh mesh and sends it target data) and --proxy (the worker egress
// proxy is the only way out; see resolveProxy) have no key here on purpose.
type dalfoxConfig struct {
	Method          string   `json:"method"`
	Data            string   `json:"data"`
	Headers         []string `json:"headers"`
	Cookies         []string `json:"cookies"`
	Params          []string `json:"params"`
	IgnoreParams    []string `json:"ignoreParams"`
	UserAgent       string   `json:"userAgent"`
	FollowRedirects bool     `json:"followRedirects"`
	// Insecure is a pointer because dalfox defaults to true: only an explicit
	// false changes anything.
	Insecure *bool `json:"insecure"`

	Timeout     int `json:"timeout"`
	ScanTimeout int `json:"scanTimeout"`
	Delay       int `json:"delay"`
	RateLimit   int `json:"rateLimit"`
	Retries     int `json:"retries"`
	Workers     int `json:"workers"`

	Encoders      []string `json:"encoders"`
	OnlyPoc       []string `json:"onlyPoc"`
	MinConfidence string   `json:"minConfidence"`
	MaxFindings   int      `json:"maxFindings"`

	DeepScan           bool   `json:"deepScan"`
	SkipDiscovery      bool   `json:"skipDiscovery"`
	SkipMining         bool   `json:"skipMining"`
	SkipAstAnalysis    bool   `json:"skipAstAnalysis"`
	AnalyzeExternalJs  bool   `json:"analyzeExternalJs"`
	DetectOutdatedLibs bool   `json:"detectOutdatedLibs"`
	HPP                bool   `json:"hpp"`
	WafEvasion         bool   `json:"wafEvasion"`
	WafBypass          string `json:"wafBypass"`
	ForceWaf           string `json:"forceWaf"`

	IncludeURL []string `json:"includeUrl"`
	ExcludeURL []string `json:"excludeUrl"`
	OutOfScope []string `json:"outOfScope"`

	BlindCallback     string   `json:"blindCallback"`
	CustomPayloads    []string `json:"customPayloads"`
	OnlyCustomPayload bool     `json:"onlyCustomPayload"`
	RemotePayloads    []string `json:"remotePayloads"`
	Sxss              bool     `json:"sxss"`
	SxssURLs          []string `json:"sxssUrls"`
}

var (
	allowedMethods        = []string{"GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"}
	allowedEncoders       = []string{"none", "url", "2url", "3url", "4url", "html", "htmlpad", "base64", "unicode", "zwsp"}
	allowedPocTypes       = []string{"v", "r", "a", "i"}
	allowedConfidence     = []string{"low", "high"}
	allowedWafBypass      = []string{"auto", "off"}
	allowedRemotePayloads = []string{"portswigger", "payloadbox"}
	allowedWafs           = []string{
		"cloudflare", "aws", "akamai", "imperva", "modsecurity", "owasp-crs", "sucuri", "f5", "barracuda",
		"fortiweb", "azure", "cloudarmor", "fastly", "wordfence", "citrix", "wallarm", "naxsi", "safeline",
		"ddos-guard", "reblaze",
	}
	// paramRe is a parameter name with an optional dalfox location suffix.
	paramRe = regexp.MustCompile(`^[A-Za-z0-9_.\[\]-]+(:(query|body|json|multipart|cookie|header|graphql|xml|path|fragment))?$`)
)

// validate rejects a profile dalfox cannot run, or one whose values could be
// read as extra CLI flags. Errors name the offending key.
func (c *dalfoxConfig) validate() error {
	var errs []error
	add := func(key, format string, args ...any) {
		errs = append(errs, fmt.Errorf("%s: %s", key, fmt.Sprintf(format, args...)))
	}

	if c.Method != "" && !slices.Contains(allowedMethods, c.Method) {
		add("method", "%q not in %v", c.Method, allowedMethods)
	}
	if len(c.Data) > 64*1024 {
		add("data", "longer than 64 KiB")
	} else if err := noLeadingDash(c.Data); err != nil {
		add("data", "%v", err)
	}
	if err := checkList(c.Headers, 50, 4096, func(h string) error {
		if !strings.Contains(h, ":") {
			return errors.New(`must be "Name: Value"`)
		}
		return noLeadingDash(h)
	}); err != nil {
		add("headers", "%v", err)
	}
	if err := checkList(c.Cookies, 50, 4096, noLeadingDash); err != nil {
		add("cookies", "%v", err)
	}
	if err := checkList(c.Params, 100, 256, func(p string) error {
		if !paramRe.MatchString(p) {
			return errors.New("must be name or name:location")
		}
		return noLeadingDash(p)
	}); err != nil {
		add("params", "%v", err)
	}
	if err := checkList(c.IgnoreParams, 100, 256, noLeadingDash); err != nil {
		add("ignoreParams", "%v", err)
	}
	if err := checkLine(c.UserAgent, 512); err != nil {
		add("userAgent", "%v", err)
	} else if err := noLeadingDash(c.UserAgent); err != nil {
		add("userAgent", "%v", err)
	}

	for _, r := range []struct {
		key           string
		value, lo, hi int
	}{
		{"timeout", c.Timeout, 0, 3600},
		{"scanTimeout", c.ScanTimeout, 0, 86400},
		{"delay", c.Delay, 0, 60000},
		{"rateLimit", c.RateLimit, 0, 100000},
		{"retries", c.Retries, 0, 10},
		{"workers", c.Workers, 0, 500},
		{"maxFindings", c.MaxFindings, 0, 10000},
	} {
		if r.value < r.lo || r.value > r.hi {
			add(r.key, "%d out of range %d-%d", r.value, r.lo, r.hi)
		}
	}

	if err := checkEnum(c.Encoders, allowedEncoders); err != nil {
		add("encoders", "%v", err)
	}
	if err := checkEnum(c.OnlyPoc, allowedPocTypes); err != nil {
		add("onlyPoc", "%v", err)
	}
	if c.MinConfidence != "" && !slices.Contains(allowedConfidence, c.MinConfidence) {
		add("minConfidence", "%q not in %v", c.MinConfidence, allowedConfidence)
	}
	if c.WafBypass != "" && !slices.Contains(allowedWafBypass, c.WafBypass) {
		add("wafBypass", "%q not in %v", c.WafBypass, allowedWafBypass)
	}
	if c.ForceWaf != "" && !slices.Contains(allowedWafs, c.ForceWaf) {
		add("forceWaf", "%q is not a known WAF", c.ForceWaf)
	}

	regexCheck := func(p string) error {
		if err := noLeadingDash(p); err != nil {
			return err
		}
		_, err := regexp.Compile(p)
		return err
	}
	if err := checkList(c.IncludeURL, 20, 512, regexCheck); err != nil {
		add("includeUrl", "%v", err)
	}
	if err := checkList(c.ExcludeURL, 20, 512, regexCheck); err != nil {
		add("excludeUrl", "%v", err)
	}
	if err := checkList(c.OutOfScope, 50, 256, noLeadingDash); err != nil {
		add("outOfScope", "%v", err)
	}

	if c.BlindCallback != "" {
		if err := checkHTTPURL(c.BlindCallback); err != nil {
			add("blindCallback", "%v", err)
		}
	}
	if err := checkList(c.CustomPayloads, 500, 2048, nil); err != nil {
		add("customPayloads", "%v", err)
	}
	if c.OnlyCustomPayload && len(c.CustomPayloads) == 0 {
		add("onlyCustomPayload", "requires customPayloads")
	}
	if err := checkEnum(c.RemotePayloads, allowedRemotePayloads); err != nil {
		add("remotePayloads", "%v", err)
	}
	if len(c.SxssURLs) > 0 && !c.Sxss {
		add("sxssUrls", "only used with sxss")
	}
	if err := checkList(c.SxssURLs, 10, 2048, checkHTTPURL); err != nil {
		add("sxssUrls", "%v", err)
	}
	return errors.Join(errs...)
}

// findingCap is the most findings one run reports.
func (c *dalfoxConfig) findingCap() int {
	if c.MaxFindings > 0 {
		return c.MaxFindings
	}
	return defaultMaxFindings
}

// resolveProxy is the proxy dalfox must use: the worker egress proxy the
// Worker injects as HTTP(S)_PROXY, trusted as-is. Dalfox ignores those
// variables for scan traffic, so it has to be passed as --proxy.
//
// The profile cannot choose a proxy. The connector runs on an internal-only
// network whose single way out is the egress proxy; a profile proxy could
// never reach the internet, only point dalfox at internal hosts around the
// egress policy.
func resolveProxy() string { return httphelper.ProxyOrEnv("") }

// buildArgs is the dalfox argv for one scan: a fixed, adapter-owned prefix,
// the profile's flags in a stable order, then "--" and the target.
func buildArgs(target string, c *dalfoxConfig, configPath, payloadPath, proxy string) []string {
	argv := []string{
		"scan",
		// Never "auto": a target that happens to name a file would be read as
		// a target list.
		"--input-type", "url",
		"-f", "jsonl",
		"--silence",
		"--no-color",
		// A per-execution config file keeps warm-pool jobs from sharing the
		// auto-created ~/.config/dalfox/config.toml.
		"--config", configPath,
	}
	str := func(flag, v string) {
		if v != "" {
			argv = append(argv, flag, v)
		}
	}
	num := func(flag string, v int) {
		if v > 0 {
			argv = append(argv, flag, strconv.Itoa(v))
		}
	}
	each := func(flag string, vs []string) {
		for _, v := range vs {
			argv = append(argv, flag, v)
		}
	}
	joined := func(flag string, vs []string) {
		if len(vs) > 0 {
			argv = append(argv, flag, strings.Join(vs, ","))
		}
	}
	sw := func(flag string, on bool) {
		if on {
			argv = append(argv, flag)
		}
	}

	str("-X", c.Method)
	str("-d", c.Data)
	each("-H", c.Headers)
	each("--cookies", c.Cookies)
	each("-p", c.Params)
	each("--ignore-param", c.IgnoreParams)
	str("--user-agent", c.UserAgent)
	sw("-F", c.FollowRedirects)
	sw("--insecure=false", c.Insecure != nil && !*c.Insecure)

	num("--timeout", c.Timeout)
	num("--scan-timeout", c.ScanTimeout)
	num("--delay", c.Delay)
	num("--rate-limit", c.RateLimit)
	num("--retries", c.Retries)
	num("--workers", c.Workers)

	joined("-e", c.Encoders)
	joined("--only-poc", c.OnlyPoc)
	str("--min-confidence", c.MinConfidence)
	argv = append(argv, "--limit", strconv.Itoa(c.findingCap()))

	sw("--deep-scan", c.DeepScan)
	sw("--skip-discovery", c.SkipDiscovery)
	sw("--skip-mining", c.SkipMining)
	sw("--skip-ast-analysis", c.SkipAstAnalysis)
	sw("--analyze-external-js", c.AnalyzeExternalJs)
	sw("--detect-outdated-libs", c.DetectOutdatedLibs)
	sw("--hpp", c.HPP)
	sw("--waf-evasion", c.WafEvasion)
	str("--waf-bypass", c.WafBypass)
	str("--force-waf", c.ForceWaf)

	each("--include-url", c.IncludeURL)
	each("--exclude-url", c.ExcludeURL)
	each("--out-of-scope", c.OutOfScope)

	str("-b", c.BlindCallback)
	str("--custom-payload", payloadPath)
	sw("--only-custom-payload", c.OnlyCustomPayload && payloadPath != "")
	joined("--remote-payloads", c.RemotePayloads)
	sw("--sxss", c.Sxss)
	each("--sxss-url", c.SxssURLs)

	str("--proxy", proxy)

	return append(argv, "--", target)
}

// checkList bounds a string list and applies checkLine plus an optional
// per-item check to every entry.
func checkList(items []string, maxItems, maxLen int, check func(string) error) error {
	if len(items) > maxItems {
		return fmt.Errorf("at most %d entries", maxItems)
	}
	for i, it := range items {
		if strings.TrimSpace(it) == "" {
			return fmt.Errorf("entry %d is empty", i)
		}
		if err := checkLine(it, maxLen); err != nil {
			return fmt.Errorf("entry %d: %w", i, err)
		}
		if check != nil {
			if err := check(it); err != nil {
				return fmt.Errorf("entry %d: %w", i, err)
			}
		}
	}
	return nil
}

// checkLine rejects CR/LF/NUL (header and file-line injection) and overlong values.
func checkLine(s string, maxLen int) error {
	if len(s) > maxLen {
		return fmt.Errorf("longer than %d bytes", maxLen)
	}
	if strings.ContainsAny(s, "\r\n\x00") {
		return errors.New("must not contain line breaks")
	}
	return nil
}

func checkEnum(items, allowed []string) error {
	for _, it := range items {
		if !slices.Contains(allowed, it) {
			return fmt.Errorf("%q not in %v", it, allowed)
		}
	}
	return nil
}

// noLeadingDash keeps a value from being parsed as a flag when dalfox reads it
// as the next argv element.
func noLeadingDash(s string) error {
	if strings.HasPrefix(s, "-") {
		return errors.New("must not start with '-'")
	}
	return nil
}

func checkHTTPURL(s string) error {
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return errors.New("must be an absolute http(s) URL")
	}
	return nil
}
