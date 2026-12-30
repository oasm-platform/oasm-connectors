package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
	"unicode"

	"github.com/oasm-platform/oasm-connectors/sdk/connector"
	"github.com/oasm-platform/oasm-connectors/sdk/dnsforward"
	"github.com/oasm-platform/oasm-connectors/sdk/env"
)

// hardTimeout bounds the run; the manifest's timeoutSeconds (600s) sits above
// it so the adapter reports a clean error before the container dies. httpx
// itself gives up on a request after 10s (-timeout), so this only catches a
// wedged process.
const hardTimeout = 9 * time.Minute

// forwarderListen is where the DNS forwarder binds (dnsforward's default). A
// var so tests can bind a free port: 5353 is often taken by mDNS on dev hosts.
var forwarderListen = "127.0.0.1:5353"

// Adapter probes one host:port with httpx.
type Adapter struct{}

func (Adapter) Validate(_ context.Context, inputs map[string]any) error {
	_, err := targetOf(inputs)
	return err
}

// targetOf returns the trimmed target as given (host:port or URL, handed to
// httpx verbatim) after the SDK's single-host checks reject CIDRs, ranges,
// lists and wildcards. SingleHost only inspects the part before the first
// / ? #, while httpx -u splits the raw value on commas, so "a.com/x,evil.com"
// would pass it and still probe evil.com: commas, whitespace and control
// characters are rejected on the whole value.
func targetOf(inputs map[string]any) (string, error) {
	if _, err := connector.SingleHost(inputs); err != nil {
		return "", err
	}
	raw, _ := inputs["target"].(string)
	target := strings.TrimSpace(raw)
	if strings.ContainsFunc(target, func(r rune) bool {
		return r == ',' || unicode.IsSpace(r) || unicode.IsControl(r)
	}) {
		return "", fmt.Errorf("invalid target %q (single host only, no lists)", raw)
	}
	return target, nil
}

// Execute runs httpx for the target and emits one Finding per output line.
// Containers on the internal network have no DNS of their own, so httpx
// queries a local forwarder that relays through the worker proxy.
func (Adapter) Execute(ctx context.Context, inputs map[string]any, out chan<- connector.Finding) error {
	target, err := targetOf(inputs)
	if err != nil {
		return err
	}

	proxy, err := socksProxy(os.Getenv("ALL_PROXY"))
	if err != nil {
		return err
	}

	procCtx, cancel := context.WithTimeout(ctx, hardTimeout)
	defer cancel()

	resolver, err := dnsforward.Start(procCtx, dnsforward.Config{Listen: forwarderListen})
	if err != nil {
		return fmt.Errorf("retryable: httpx: start dns forwarder: %w", err)
	}

	cmd := exec.CommandContext(procCtx, envOr("HTTPX_BIN", "httpx"), buildArgs(target, resolver, proxy)...)
	cmd.Env = env.Child()
	cmd.WaitDelay = 2 * time.Second // a grandchild holding stdout must not block Wait
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("httpx: stdout pipe: %w", err)
	}
	stderr := connector.NewTailWriter(2048)
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("httpx: start: %w", err)
	}

	var unreadable string
	sc := bufio.NewScanner(stdout)
	sc.Buffer(make([]byte, 64*1024), maxLineBytes)
	var emitErr error
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		f, err := parseLine([]byte(line), target)
		if err != nil {
			if unreadable == "" {
				unreadable = line
			}
			continue
		}
		select {
		case <-procCtx.Done():
			emitErr = procCtx.Err()
		case out <- f:
		}
		if emitErr != nil {
			break
		}
	}
	scanErr := sc.Err()
	if emitErr != nil || scanErr != nil {
		_ = cmd.Process.Kill()
	}
	waitErr := cmd.Wait()

	if ctx.Err() != nil {
		return ctx.Err()
	}
	if procCtx.Err() == context.DeadlineExceeded {
		return fmt.Errorf("httpx: timed out after %s", hardTimeout)
	}
	if scanErr != nil {
		return fmt.Errorf("retryable: httpx: reading output: %v", scanErr)
	}
	if waitErr != nil {
		return exitError(target, waitErr, stderr.String())
	}
	if unreadable != "" {
		return fmt.Errorf("retryable: httpx: unreadable output line %q", truncateUTF8(unreadable, 200))
	}
	return nil
}

func exitError(target string, err error, tail string) error {
	code := -1
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		code = exitErr.ExitCode()
	}
	msg := fmt.Sprintf("httpx: exited %d for %s", code, target)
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
