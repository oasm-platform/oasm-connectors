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
	"github.com/oasm-platform/oasm-connectors/sdk/env"
)

// hardTimeout bounds one resolution; the manifest's timeoutSeconds (360s) sits
// above it (and above the worker's 300s connect timeout, which every connector
// must exceed) so the adapter reports a clean error before the container dies.
const hardTimeout = 3 * time.Minute

// forwarderListen is where the local DNS forwarder binds (dnsforward's
// default). A var so tests can bind a free port: 5353 is often taken by mDNS
// on dev hosts.
var forwarderListen = "127.0.0.1:5353"

// Adapter resolves one known hostname with dnsx and emits at most one Finding
// carrying the same Data shape subfinder uses for the subdomains category.
type Adapter struct{}

func (Adapter) Validate(_ context.Context, inputs map[string]any) error {
	host, err := connector.SingleHost(inputs)
	if err != nil {
		return err
	}
	if normalizeName(host) == "" {
		return fmt.Errorf("invalid target %q", inputs["target"])
	}
	return nil
}

// Execute runs dnsx in resolve-only mode: the normalized target is the only
// name fed on stdin, and only output for that exact name can become a finding.
// Containers on the internal network have no DNS of their own, so dnsx queries
// a local forwarder that relays through the worker proxy.
func (Adapter) Execute(ctx context.Context, inputs map[string]any, out chan<- connector.Finding) error {
	rawTarget, err := connector.SingleHost(inputs)
	if err != nil {
		return err
	}
	target := normalizeName(rawTarget)
	if target == "" {
		return fmt.Errorf("invalid target %q", inputs["target"])
	}

	runCtx, cancel := context.WithTimeout(ctx, hardTimeout)
	defer cancel()

	resolver, err := dnsforward.Start(runCtx, dnsforward.Config{Listen: forwarderListen})
	if err != nil {
		return fmt.Errorf("retryable: dnsx: start dns forwarder: %w", err)
	}

	bin := os.Getenv("DNSX_BIN")
	if bin == "" {
		bin = "dnsx"
	}

	cmd := exec.CommandContext(runCtx, bin, buildDnsxArgs(resolver)...)
	cmd.Env = env.Child()
	cmd.Stdin = strings.NewReader(target + "\n")
	cmd.WaitDelay = 2 * time.Second
	stderr := connector.NewTailWriter(2048)
	cmd.Stderr = stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("dnsx: stdout pipe: %w", err)
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("dnsx: start: %w", err)
	}

	var targetResult *dnsxResult
	scanErr := scanDnsx(stdout, func(res dnsxResult) error {
		// Only the requested host may produce a finding; dnsx echoes the
		// input, but any unrelated line is ignored. Validation happens once
		// the process has finished so a failed/partial set can never be
		// emitted before its statuses are checked.
		if res.Host == target && targetResult == nil {
			resultCopy := res
			targetResult = &resultCopy
		}
		return nil
	})

	if scanErr != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return ctxOrWrap(ctx, runCtx, scanErr)
	}
	waitErr := cmd.Wait()
	if err := ctxOrWrap(ctx, runCtx, nil); err != nil {
		return err
	}
	if waitErr != nil {
		return exitError(target, waitErr, stderr.String())
	}
	if targetResult == nil {
		return fmt.Errorf("retryable: dnsx: no DNS response for %s", target)
	}
	records, negative, err := evaluateResolution(*targetResult)
	if err != nil {
		return err
	}
	data, err := json.Marshal(hostnameData{
		Value:      target,
		DNSRecords: records,
		Negative:   negative,
	})
	if err != nil {
		return err
	}
	f := connector.Finding{
		Name:      target,
		Severity:  "info",
		Host:      target,
		Tags:      []string{"subdomain"},
		Data:      string(data),
		Timestamp: time.Now(),
	}
	select {
	case <-runCtx.Done():
		return ctxOrWrap(ctx, runCtx, nil)
	case out <- f:
		return nil
	}
}

// scanDnsx reads dnsx -json output and calls emit for every JSON line that
// names a host. Non-JSON or malformed lines are skipped: the process exit
// status is the authoritative failure signal, and a stray diagnostic line must
// not turn into a finding or fail an otherwise valid run.
func scanDnsx(r io.Reader, emit func(dnsxResult) error) error {
	sc := bufio.NewScanner(r)
	// TXT-heavy names produce long lines; the default 64KB token limit is too small.
	sc.Buffer(make([]byte, 64*1024), 4<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		res, err := parseDnsxLine([]byte(line))
		if err != nil || res.Host == "" {
			continue
		}
		if err := emit(res); err != nil {
			return err
		}
	}
	return sc.Err()
}

// ctxOrWrap maps a cancelled parent, the adapter's hard timeout and scanner
// read errors to the connector error convention.
func ctxOrWrap(ctx, runCtx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if runCtx.Err() == context.DeadlineExceeded {
		return fmt.Errorf("retryable: dnsx: timed out after %s", hardTimeout)
	}
	if err != nil {
		return fmt.Errorf("retryable: dnsx: reading output: %v", err)
	}
	return nil
}

func exitError(target string, err error, tail string) error {
	code := -1
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		code = exitErr.ExitCode()
	}
	msg := fmt.Sprintf("dnsx: exited %d for %s", code, target)
	if tail != "" {
		msg += ": " + tail
	}
	return fmt.Errorf("retryable: %s", msg)
}
