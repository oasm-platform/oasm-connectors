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
	"strings"
	"time"

	"github.com/oasm-platform/oasm-connectors/sdk/connector"
	"github.com/oasm-platform/oasm-connectors/sdk/dnsforward"
)

// hardTimeout bounds the whole pipeline; the manifest's timeoutSeconds (1800s)
// sits above it so the adapter reports a clean error before the container dies.
const hardTimeout = 25 * time.Minute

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

	runCtx, cancel := context.WithTimeout(ctx, hardTimeout)
	defer cancel()

	resolver, err := dnsforward.Start(runCtx, dnsforward.Config{Listen: forwarderListen})
	if err != nil {
		return fmt.Errorf("retryable: subfinder: start dns forwarder: %w", err)
	}

	subBin := envOr("SUBFINDER_BIN", "subfinder")
	dnsxBin := envOr("DNSX_BIN", "dnsx")

	sub := exec.CommandContext(runCtx, subBin, buildSubfinderArgs(target, os.Getenv("HTTPS_PROXY"))...)
	subOut, err := sub.StdoutPipe()
	if err != nil {
		return fmt.Errorf("subfinder: stdout pipe: %w", err)
	}
	subErr := connector.NewTailWriter(2048)
	sub.Stderr = subErr

	dnsx := exec.CommandContext(runCtx, dnsxBin, buildDnsxArgs(resolver)...)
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
		// A name with only a SOA is a dead name: dnsx before v1.3.0 reported the
		// parent zone's SOA for NXDOMAIN (now it prints no record at all). Kept as
		// a guard; the input domain is exempt.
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
	if unreadable != "" {
		return fmt.Errorf("retryable: dnsx: unreadable output line %q", unreadable)
	}
	return nil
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

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
