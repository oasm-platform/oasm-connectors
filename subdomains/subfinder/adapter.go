package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"

	"github.com/oasm-platform/oasm-connectors/sdk/connector"
	"github.com/oasm-platform/oasm-connectors/sdk/dnsforward"
	"gopkg.in/yaml.v3"
)

// hardTimeout bounds the whole pipeline; the manifest's timeoutSeconds (1800s)
// sits above it so the adapter reports a clean error before the container dies.
const hardTimeout = 25 * time.Minute

// maxAPIKeyFieldBytes bounds one API-key field (which may hold several
// comma-separated keys) so a bad profile cannot make the adapter hold or write
// an unbounded document. Keep in sync with configSchema.maxLength.
const maxAPIKeyFieldBytes = 4096

// providerKeyFields maps a config-profile field to its subfinder source name.
// Adding a provider is one schema property plus one entry here. `isDefault`
// mirrors the source's IsDefault() in the pinned subfinder release: non-default
// sources must be selected explicitly with -s alongside the default sources.
// Single-key providers use formatAPIKeys; providers whose subfinder source
// needs a compound credential use a credentialFormat so malformed values fail
// loudly instead of being silently skipped by the source.
type providerKeyField struct {
	field     string
	source    string
	isDefault bool
	format    credentialFormat
}

type credentialFormat uint8

const (
	// formatAPIKeys: comma/newline-separated plain API keys/tokens.
	formatAPIKeys credentialFormat = iota
	// formatFOFA: comma/newline-separated "email:API-key" pairs.
	formatFOFA
	// formatCensys: comma/newline-separated "PAT" or "PAT:ORG_ID".
	formatCensys
)

var providerKeyFields = []providerKeyField{
	// securitytrails, shodan and virustotal are default sources; selecting the
	// default set picks them up when a key is present.
	{field: "securitytrailsApiKey", source: "securitytrails", isDefault: true, format: formatAPIKeys},
	{field: "shodanApiKey", source: "shodan", isDefault: true, format: formatAPIKeys},
	{field: "virustotalApiKey", source: "virustotal", isDefault: true, format: formatAPIKeys},
	// fofa and censys are default sources but need compound credentials:
	// fofa = email:API-key; censys = PAT or PAT:ORG_ID.
	{field: "fofaCredential", source: "fofa", isDefault: true, format: formatFOFA},
	{field: "censysCredential", source: "censys", isDefault: true, format: formatCensys},
	// github and netlas are not in subfinder's default source set.
	{field: "githubApiKey", source: "github", isDefault: false, format: formatAPIKeys},
	{field: "netlasApiKey", source: "netlas", isDefault: false, format: formatAPIKeys},
}

// defaultSubfinderSources is the sorted IsDefault() source set of subfinder
// v2.17.0. Selecting a non-default source with -s replaces the default
// selection, so the adapter passes this whole set plus the non-default source.
// Re-check when the Dockerfile's subfinder version changes.
var defaultSubfinderSources = []string{
	"alienvault", "anubis", "bevigil", "bufferover", "builtwith", "c99", "censys",
	"certspotter", "chaos", "chinaz", "crtname", "crtsh", "digitalyama", "digitorus",
	"dnsdumpster", "dnsrepo", "domainsproject", "driftnet", "fofa", "fullhunt",
	"hackertarget", "intelx", "leakix", "onyphe", "profundis", "quake", "reconeer",
	"redhuntlabs", "robtex", "rsecloud", "scanmalware", "securitytrails", "shodan",
	"shodanct", "subdomaincenter", "submd", "urlscan", "virustotal", "whoisxmlapi",
	"windvane",
}

// forwarderListen is where the DNS forwarder binds (dnsforward's default). A
// var so tests can bind a free port: 5353 is often taken by mDNS on dev hosts.
var forwarderListen = "127.0.0.1:5353"

// Adapter enumerates subdomains with subfinder and resolves them with dnsx.
type Adapter struct{}

func (Adapter) Validate(_ context.Context, inputs map[string]any) error {
	_, err := connector.SingleHost(inputs)
	return err
}

// Execute runs `subfinder | dnsx` (the target itself is fed to dnsx first, so
// it is always resolved) and emits one Finding per name that has records.
// Containers on the internal network have no DNS of their own, so dnsx queries
// a local forwarder that relays through the worker proxy.
func (Adapter) Execute(ctx context.Context, inputs map[string]any, out chan<- connector.Finding) error {
	target, err := connector.SingleHost(inputs)
	if err != nil {
		return err
	}

	providerConfigPath, providerSources, cleanupProviderConfig, err := writeProviderConfig(ctx)
	if err != nil {
		return err
	}
	defer cleanupProviderConfig()

	runCtx, cancel := context.WithTimeout(ctx, hardTimeout)
	defer cancel()

	var dnsStats dnsforward.Stats
	resolver, err := dnsforward.Start(runCtx, dnsforward.Config{Listen: forwarderListen, Stats: &dnsStats})
	if err != nil {
		return fmt.Errorf("retryable: subfinder: start dns forwarder: %w", err)
	}

	subBin := envOr("SUBFINDER_BIN", "subfinder")
	dnsxBin := envOr("DNSX_BIN", "dnsx")

	sub := exec.CommandContext(runCtx, subBin, buildSubfinderArgs(target, os.Getenv("HTTPS_PROXY"), providerConfigPath, providerSources)...)
	sub.Env = childEnv()
	subOut, err := sub.StdoutPipe()
	if err != nil {
		return fmt.Errorf("subfinder: stdout pipe: %w", err)
	}
	subErr := connector.NewTailWriter(2048)
	sub.Stderr = subErr

	dnsx := exec.CommandContext(runCtx, dnsxBin, buildDnsxArgs(resolver)...)
	dnsx.Env = childEnv()
	dnsx.WaitDelay = 2 * time.Second // the stdin copier can block reading a silent subfinder
	dnsx.Stdin = io.MultiReader(strings.NewReader(target+"\n"), subOut)
	dnsxOut, err := dnsx.StdoutPipe()
	if err != nil {
		return fmt.Errorf("dnsx: stdout pipe: %w", err)
	}
	dnsxErr := connector.NewTailWriter(2048)
	dnsx.Stderr = dnsxErr

	if err := sub.Start(); err != nil {
		return fmt.Errorf("subfinder: start: %w", err)
	}
	if err := dnsx.Start(); err != nil {
		_ = sub.Process.Kill()
		_ = sub.Wait()
		return fmt.Errorf("dnsx: start: %w", err)
	}

	seen := map[string]bool{}
	var unreadable string
	scanErr := scanDnsx(dnsxOut, func(name string, records map[string][]string) error {
		if name == "" || len(records) == 0 || seen[name] {
			return nil
		}
		// A name with only a SOA is a dead name: dnsx reports the parent zone's
		// SOA for NXDOMAIN. The input domain is always emitted.
		if name != strings.ToLower(target) && len(records) == 1 && records["SOA"] != nil {
			return nil
		}
		seen[name] = true
		data, err := json.Marshal(subdomainData{Value: name, DNSRecords: records})
		if err != nil {
			return err
		}
		f := connector.Finding{
			Name:      name,
			Severity:  "info",
			Host:      name,
			Tags:      []string{"subdomain"},
			Data:      string(data),
			Timestamp: time.Now(),
		}
		select {
		case <-runCtx.Done():
			return runCtx.Err()
		case out <- f:
			return nil
		}
	}, &unreadable)

	if scanErr != nil {
		_ = dnsx.Process.Kill()
		_ = sub.Process.Kill()
		_ = dnsx.Wait()
		_ = sub.Wait()
		return ctxOrWrap(ctx, runCtx, scanErr)
	}

	// dnsx ends when subfinder's stdout hits EOF; reap dnsx first so the pipe
	// is fully drained before subfinder's Wait closes it.
	dnsxWait := dnsx.Wait()
	if dnsxWait != nil {
		// dnsx died early: subfinder may be blocked writing into a pipe nobody
		// reads, so Wait on it would hang until hardTimeout.
		_ = sub.Process.Kill()
	}
	subWait := sub.Wait()
	if err := ctxOrWrap(ctx, runCtx, nil); err != nil {
		return err
	}
	if dnsxWait != nil {
		return exitError("dnsx", target, dnsxWait, dnsxErr.String())
	}
	if subWait != nil {
		return exitError("subfinder", target, subWait, subErr.String())
	}
	// dnsx prints nothing and exits 0 when every lookup fails.
	if dnsStats.Outage(ctx) {
		return errors.New("retryable: subfinder: no DNS resolver answered")
	}
	if unreadable != "" {
		return fmt.Errorf("retryable: dnsx: unreadable output line %q", unreadable)
	}
	return nil
}

// writeProviderConfig builds the optional provider-config.yaml from the
// per-provider API-key fields, materializes it in a one-off 0600 temp file for
// this execution, and returns the sources argument needed for non-default
// providers. It returns an empty path, nil sources and a no-op cleanup when no
// usable key was supplied, leaving the default argv/env behavior untouched. The
// file lives outside $HOME so warm-pool reuse cannot leak one job's keys into
// another.
func writeProviderConfig(ctx context.Context) (string, []string, func(), error) {
	cfg, err := connector.LoadConfig[map[string]string](ctx)
	if err != nil {
		return "", nil, nil, fmt.Errorf("fatal: subfinder: %v", err)
	}
	providers := map[string][]string{}
	for _, f := range providerKeyFields {
		raw, ok := (*cfg)[f.field]
		if !ok || strings.TrimSpace(raw) == "" {
			continue
		}
		if len(raw) > maxAPIKeyFieldBytes {
			return "", nil, nil, fmt.Errorf("fatal: subfinder: %s exceeds %d bytes", f.field, maxAPIKeyFieldBytes)
		}
		keys, err := parseProviderField(f, raw)
		if err != nil {
			return "", nil, nil, fmt.Errorf("fatal: subfinder: %s: %v", f.field, err)
		}
		if len(keys) > 0 {
			providers[f.source] = keys
		}
	}
	if len(providers) == 0 {
		return "", nil, func() {}, nil
	}

	// -s replaces subfinder's default source selection, so when selecting a
	// non-default keyed source we must pass the default set as well. Default
	// keyed sources (securitytrails, shodan, virustotal) are already selected
	// by the default set, so they need no -s.
	var extraSources []string
	for _, f := range providerKeyFields {
		if !f.isDefault && len(providers[f.source]) > 0 {
			extraSources = append(extraSources, f.source)
		}
	}
	var sources []string
	if len(extraSources) > 0 {
		sources = append(slices.Clone(defaultSubfinderSources), extraSources...)
		slices.Sort(sources)
	}

	body, err := yaml.Marshal(providers)
	if err != nil {
		return "", nil, nil, fmt.Errorf("fatal: subfinder: encode provider config: %w", err)
	}
	f, err := os.CreateTemp("", "subfinder-provider-*.yaml")
	if err != nil {
		return "", nil, nil, fmt.Errorf("fatal: subfinder: create provider config: %w", err)
	}
	path := f.Name()
	cleanup := func() { _ = os.Remove(path) }
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		cleanup()
		return "", nil, nil, fmt.Errorf("fatal: subfinder: write provider config: %w", err)
	}
	if _, err := f.Write(body); err != nil {
		_ = f.Close()
		cleanup()
		return "", nil, nil, fmt.Errorf("fatal: subfinder: write provider config: %w", err)
	}
	if err := f.Close(); err != nil {
		cleanup()
		return "", nil, nil, fmt.Errorf("fatal: subfinder: write provider config: %w", err)
	}
	return path, sources, cleanup, nil
}

// parseProviderField normalizes one config field into provider-config.yaml
// values. Errors never include the supplied value, only the expected format.
func parseProviderField(f providerKeyField, raw string) ([]string, error) {
	// subfinder expands $NAME words when it reads the provider config, so a
	// value with a $ might not reach the source as written. No provider's keys
	// contain one.
	if strings.Contains(raw, "$") {
		return nil, errors.New("must not contain $")
	}
	tokens := splitCredentialTokens(raw)
	switch f.format {
	case formatAPIKeys:
		return dedupe(tokens), nil
	case formatFOFA:
		keys := make([]string, 0, len(tokens))
		for _, token := range tokens {
			parts := strings.Split(token, ":")
			if len(parts) != 2 {
				return nil, errors.New("expected email:API-key")
			}
			email, apiKey := strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])
			if email == "" || apiKey == "" {
				return nil, errors.New("expected non-empty email:API-key")
			}
			keys = append(keys, email+":"+apiKey)
		}
		return dedupe(keys), nil
	case formatCensys:
		keys := make([]string, 0, len(tokens))
		for _, token := range tokens {
			parts := strings.Split(token, ":")
			switch len(parts) {
			case 1:
				pat := strings.TrimSpace(parts[0])
				if pat == "" {
					return nil, errors.New("expected PAT or PAT:ORG_ID")
				}
				keys = append(keys, pat)
			case 2:
				pat, orgID := strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])
				if pat == "" || orgID == "" {
					return nil, errors.New("expected non-empty PAT or PAT:ORG_ID")
				}
				keys = append(keys, pat+":"+orgID)
			default:
				return nil, errors.New("expected PAT or PAT:ORG_ID")
			}
		}
		return dedupe(keys), nil
	default:
		return nil, fmt.Errorf("unsupported credential format %d", f.format)
	}
}

// splitCredentialTokens splits one config field into entries. Commas and
// newlines (the JSON profile editor) separate entries; surrounding whitespace
// is ignored and empty entries are dropped. Duplicate removal is done by the
// caller after any provider-specific normalization.
func splitCredentialTokens(v string) []string {
	var keys []string
	for _, part := range strings.FieldsFunc(v, func(r rune) bool {
		return r == ',' || r == '\n' || r == '\r'
	}) {
		if k := strings.TrimSpace(part); k != "" {
			keys = append(keys, k)
		}
	}
	return keys
}

// scanDnsx reads dnsx -json output and calls emit per record line. Non-JSON
// lines are kept (first one) in unreadable so garbage is an error, not silence.
func scanDnsx(r io.Reader, emit func(name string, records map[string][]string) error, unreadable *string) error {
	sc := bufio.NewScanner(r)
	// TXT-heavy names produce long lines; the default 64KB token limit is too small.
	sc.Buffer(make([]byte, 64*1024), 4<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		name, records, err := parseDnsxLine([]byte(line))
		if err != nil {
			if *unreadable == "" {
				*unreadable = line
			}
			continue
		}
		if err := emit(name, records); err != nil {
			return err
		}
	}
	return sc.Err()
}

func ctxOrWrap(ctx, runCtx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if runCtx.Err() == context.DeadlineExceeded {
		return fmt.Errorf("subfinder: timed out after %s", hardTimeout)
	}
	if err != nil {
		return fmt.Errorf("retryable: subfinder: reading output: %v", err)
	}
	return nil
}

func exitError(tool, target string, err error, tail string) error {
	code := -1
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		code = exitErr.ExitCode()
	}
	msg := fmt.Sprintf("%s: exited %d for %s", tool, code, target)
	if tail != "" {
		msg += ": " + tail
	}
	return fmt.Errorf("retryable: %s", msg)
}

// childEnvKeys are the only variables subfinder and dnsx get. The proxy reaches
// subfinder as -proxy and dnsx only talks to the local forwarder, so neither
// needs the proxy variables (of its sources only chaos reads them, and that
// one stays off without a key). A var so tests can pass the fakes' own switches.
var childEnvKeys = []string{"PATH", "HOME", "XDG_CONFIG_HOME", "TMPDIR", "TZ", "LANG", "SSL_CERT_FILE", "SSL_CERT_DIR"}

func childEnv() []string {
	return slices.DeleteFunc(os.Environ(), func(kv string) bool {
		key, _, _ := strings.Cut(kv, "=")
		return !slices.Contains(childEnvKeys, key)
	})
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
