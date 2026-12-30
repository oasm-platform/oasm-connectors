package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/oasm-platform/oasm-connectors/sdk/connector"
	"github.com/oasm-platform/oasm-connectors/sdk/dnsforward"
	"github.com/oasm-platform/oasm-connectors/sdk/env"
)

// hardTimeout bounds the run; the manifest's timeoutSeconds (1800s) sits above
// it so the adapter reports a clean error before the container dies.
const hardTimeout = 25 * time.Minute

// forwarderListen is where the DNS forwarder binds (dnsforward's default). A
// var so tests can bind a free port: 5353 is often taken by mDNS on dev hosts.
var forwarderListen = "127.0.0.1:5353"

// Adapter scans one host with naabu.
type Adapter struct{}

func (Adapter) Validate(ctx context.Context, inputs map[string]any) error {
	if _, err := connector.SingleHost(inputs); err != nil {
		return err
	}
	cfg, err := connector.LoadConfig[naabuConfig](ctx)
	if err != nil {
		return err
	}
	return cfg.validate()
}

// Execute runs naabu and emits one Finding per open port. No open port is a
// clean, empty run only if the proxy answers: naabu reads every failed dial
// through it as a closed port and exits 0. Containers on the internal network
// have no DNS of their own, so naabu queries a local forwarder that relays
// through the worker proxy.
func (Adapter) Execute(ctx context.Context, inputs map[string]any, out chan<- connector.Finding) error {
	target, err := connector.SingleHost(inputs)
	if err != nil {
		return err
	}
	cfg, err := connector.LoadConfig[naabuConfig](ctx)
	if err != nil {
		return err
	}
	if err := cfg.validate(); err != nil {
		return err
	}

	// Fail on a bad proxy before anything starts (not retryable).
	if _, _, err := splitProxy(os.Getenv("ALL_PROXY")); err != nil {
		return err
	}

	procCtx, cancel := context.WithTimeout(ctx, hardTimeout)
	defer cancel()

	resolver, err := dnsforward.Start(procCtx, dnsforward.Config{Listen: forwarderListen})
	if err != nil {
		return fmt.Errorf("retryable: naabu: start dns forwarder: %w", err)
	}

	args, err := buildArgs(target, resolver, cfg, os.Getenv("ALL_PROXY"))
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(procCtx, envOr("NAABU_BIN", "naabu"), args...)
	cmd.Env = env.Child()
	cmd.WaitDelay = 2 * time.Second // a grandchild holding stdout must not block Wait
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("naabu: stdout pipe: %w", err)
	}
	stderr := connector.NewTailWriter(2048)
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("naabu: start: %w", err)
	}

	var unreadable string
	sc := bufio.NewScanner(stdout)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	var emitErr error
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var l naabuLine
		if err := json.Unmarshal([]byte(line), &l); err != nil || l.Port <= 0 {
			if unreadable == "" {
				unreadable = line
			}
			continue
		}
		select {
		case <-procCtx.Done():
			emitErr = procCtx.Err()
		case out <- openPortFinding(target, l):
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
		return fmt.Errorf("naabu: timed out after %s", hardTimeout)
	}
	if scanErr != nil {
		return fmt.Errorf("retryable: naabu: reading output: %v", scanErr)
	}
	if waitErr != nil {
		tail := stderr.String()
		if strings.Contains(strings.ToLower(tail), benignNoTarget) {
			return noTargetOutcome(procCtx, target, resolver)
		}
		return exitError(target, waitErr, tail)
	}
	if unreadable != "" {
		return fmt.Errorf("retryable: naabu: unreadable output line %q", truncate(unreadable, 200))
	}
	if strings.Contains(stderr.String(), lossWarning) {
		return errors.New("retryable: naabu: the container ran out of sockets or source ports, open ports may be missing")
	}
	// Confirm the proxy could carry the scan. Also when ports were found: a proxy
	// lost part way turns the rest of the ports into closed ones.
	if proxy := os.Getenv("ALL_PROXY"); proxy != "" {
		return checkProxy(procCtx, proxy)
	}
	return nil
}

// checkProxyTimeout bounds the SOCKS5 handshake with the proxy.
const checkProxyTimeout = 10 * time.Second

// checkProxy performs a SOCKS5 greeting and, when the proxy URL carries
// credentials, the username/password subnegotiation (RFC 1928, RFC 1929),
// offering the same methods as naabu. It returns nil only if the proxy accepts
// the session. Errors never include the credentials.
func checkProxy(ctx context.Context, raw string) error {
	addr, auth, err := splitProxy(raw)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, checkProxyTimeout)
	defer cancel()

	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("retryable: naabu: proxy %s unreachable: %v", addr, err)
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	hasAuth := auth != ""
	greeting := []byte{0x05, 0x01, 0x00} // no authentication
	if hasAuth {
		greeting = []byte{0x05, 0x02, 0x00, 0x02} // or username/password
	}
	if _, err := conn.Write(greeting); err != nil {
		return proxyHandshakeErr(ctx, addr, "greeting", err)
	}
	var sel [2]byte
	if _, err := io.ReadFull(conn, sel[:]); err != nil {
		return proxyHandshakeErr(ctx, addr, "greeting reply", err)
	}
	if sel[0] != 0x05 {
		return fmt.Errorf("retryable: naabu: proxy %s did not answer as SOCKS5", addr)
	}
	if sel[1] == 0x00 {
		return nil
	}
	if !hasAuth {
		return fmt.Errorf("retryable: naabu: proxy %s requires authentication", addr)
	}
	if sel[1] != 0x02 {
		return fmt.Errorf("retryable: naabu: proxy %s rejected username/password authentication", addr)
	}

	user, pass, _ := strings.Cut(auth, ":")
	if len(user) > 255 || len(pass) > 255 {
		return errors.New("fatal: naabu: proxy credentials exceed SOCKS5 length limits")
	}
	sub := []byte{0x01, byte(len(user))}
	sub = append(sub, user...)
	sub = append(sub, byte(len(pass)))
	sub = append(sub, pass...)
	if _, err := conn.Write(sub); err != nil {
		return proxyHandshakeErr(ctx, addr, "authentication", err)
	}
	var status [2]byte
	if _, err := io.ReadFull(conn, status[:]); err != nil {
		return proxyHandshakeErr(ctx, addr, "authentication reply", err)
	}
	if status[1] != 0x00 {
		return fmt.Errorf("retryable: naabu: proxy %s refused the credentials", addr)
	}
	return nil
}

func proxyHandshakeErr(ctx context.Context, addr, step string, err error) error {
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	return fmt.Errorf("retryable: naabu: proxy %s failed SOCKS5 %s: %v", addr, step, err)
}

func exitError(target string, err error, tail string) error {
	code := -1
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		code = exitErr.ExitCode()
	}
	msg := fmt.Sprintf("naabu: exited %d for %s", code, target)
	if i := strings.Index(tail, "\n["); i >= 0 {
		tail = tail[i+1:] // the first log line, past the banner
	}
	if tail != "" {
		msg += ": " + tail
	}
	return fmt.Errorf("retryable: %s", msg)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// noTargetOutcome decides what naabu's "no valid targets" failure means. The
// same message is printed when the resolver is unreachable, so it is benign
// only when the hostname really does not exist: the target is looked up once
// through the same forwarder and only an authoritative not-found counts.
// An IP literal never gets here legitimately (there is nothing to resolve), so
// it is an error rather than a silent empty result.
func noTargetOutcome(ctx context.Context, target, forwarder string) error {
	if _, err := netip.ParseAddr(strings.Trim(target, "[]")); err == nil {
		return fmt.Errorf("naabu: no valid scan target for %s", target)
	}
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, forwarder)
	}}
	lookupCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	_, err := r.LookupHost(lookupCtx, target)
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
		return nil
	}
	if err == nil {
		return fmt.Errorf("retryable: naabu: %s resolves but naabu found no valid target", target)
	}
	return fmt.Errorf("retryable: naabu: DNS resolution unavailable for %s: %v", target, err)
}
