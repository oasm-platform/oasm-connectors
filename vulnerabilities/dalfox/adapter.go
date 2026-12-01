package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/oasm-platform/oasm-connectors/sdk/connector"
)

// maxLine bounds one JSONL line. A finding quotes evidence from the response,
// but nothing dalfox emits comes near this; a longer line is a broken stream.
const maxLine = 4 << 20

// waitDelay is how long dalfox gets to exit after SIGINT (cancel, or the
// finding cap) before it is killed. os/exec arms this timer as soon as the
// context ends, independently of Wait, so draining stdout after stopRun is
// bounded by it too: the kill closes the child's end of the pipe. A var so
// tests can shorten it.
var waitDelay = 10 * time.Second

// DalfoxAdapter runs Dalfox v3 and streams normalised findings.
type DalfoxAdapter struct{}

// Validate is intentionally a no-op: inputs are validated upstream by the
// worker node against the connector's inputsSchema, and Execute re-checks the
// target before anything runs.
func (a DalfoxAdapter) Validate(_ context.Context, _ map[string]any) error { return nil }

// Execute runs `dalfox scan … -f jsonl -- <target>` and streams one Finding
// per result line.
//
// Exit codes: dalfox exits 0 for a clean run, 1 when it found something, and
// 2 for an input/config error or a run that tested nothing (target skipped,
// session lost, too many failed requests). The JSONL meta envelope is the
// source of truth for the last case, so a run that tested nothing is never
// reported as a clean success.
func (a DalfoxAdapter) Execute(ctx context.Context, inputs map[string]any, out chan<- connector.Finding) error {
	raw, _ := inputs["target"].(string)
	target, err := normalizeTarget(raw)
	if err != nil {
		return fmt.Errorf("fatal: dalfox: %w", err)
	}
	cfg, err := connector.LoadConfig[dalfoxConfig](ctx)
	if err != nil {
		return fmt.Errorf("fatal: dalfox: %w", err)
	}
	if err := cfg.validate(); err != nil {
		return fmt.Errorf("fatal: dalfox: invalid config: %s", strings.ReplaceAll(err.Error(), "\n", "; "))
	}

	bin := os.Getenv("DALFOX_BIN")
	if bin == "" {
		bin = "dalfox"
	}

	workDir, err := os.MkdirTemp("", "oasm-dalfox-*")
	if err != nil {
		return fmt.Errorf("retryable: dalfox: create work dir: %w", err)
	}
	// DALFOX_KEEP_WORKDIR=1 keeps the generated files for debugging a failed
	// scan; otherwise the work dir is always removed.
	defer func() {
		if os.Getenv("DALFOX_KEEP_WORKDIR") != "" {
			logf("keeping work dir %s\n", workDir)
			return
		}
		_ = os.RemoveAll(workDir)
	}()

	configPath := filepath.Join(workDir, "config.json")
	if err := os.WriteFile(configPath, []byte("{\"scan\":{}}\n"), 0o600); err != nil {
		return fmt.Errorf("retryable: dalfox: write config: %w", err)
	}
	payloadPath := ""
	if len(cfg.CustomPayloads) > 0 {
		payloadPath = filepath.Join(workDir, "payloads.txt")
		body := strings.Join(cfg.CustomPayloads, "\n") + "\n"
		if err := os.WriteFile(payloadPath, []byte(body), 0o600); err != nil {
			return fmt.Errorf("retryable: dalfox: write custom payloads: %w", err)
		}
	}

	// runCtx also ends the process when the finding cap is reached.
	runCtx, stopRun := context.WithCancel(ctx)
	defer stopRun()

	cmd := exec.CommandContext(runCtx, bin, buildArgs(target, cfg, configPath, payloadPath, resolveProxy())...)
	cmd.Env = childEnv(workDir)
	cmd.Cancel = func() error { return interrupt(cmd.Process) }
	cmd.WaitDelay = waitDelay
	stderr := connector.NewTailWriter(4096)
	cmd.Stderr = stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("retryable: dalfox: stdout pipe: %w", err)
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("fatal: dalfox: start %s: %w", bin, err)
	}

	res := readReport(runCtx, stdout, target, cfg.findingCap(), out)
	if res.capped || res.err != nil {
		// Stop dalfox and drain what it still writes so it is not blocked
		// on a full pipe while it handles SIGINT.
		stopRun()
		_, _ = io.Copy(io.Discard, stdout)
	}
	waitErr := cmd.Wait()

	// Only the caller ends ctx (the Worker's cancel or job timeout); findings
	// already streamed stay delivered.
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if res.capped {
		logf("finding cap %d reached, scan stopped\n", cfg.findingCap())
		return nil
	}
	if res.err != nil {
		return fmt.Errorf("retryable: dalfox: reading output: %w", res.err)
	}
	if res.malformed > 0 {
		logf("skipped %d unparseable output line(s)\n", res.malformed)
	}
	if err := outcome(res, waitErr, stderr.String()); err != nil {
		return errors.New(redact(err.Error()))
	}
	return nil
}

// reportResult is what readReport saw on dalfox's stdout.
type reportResult struct {
	meta      *dalfoxMeta
	emitted   int
	malformed int
	capped    bool
	err       error
}

// readReport decodes dalfox's JSONL stdout, streaming each finding to out
// until the stream ends, limit findings were sent, or ctx is done.
func readReport(ctx context.Context, r io.Reader, target string, limit int, out chan<- connector.Finding) reportResult {
	var res reportResult
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64*1024), maxLine)
	for scanner.Scan() {
		b := scanner.Bytes()
		if len(bytes.TrimSpace(b)) == 0 {
			continue
		}
		line, err := decodeLine(b)
		if err != nil {
			res.malformed++
			logf("unparseable output line (%v): %.200s\n", err, b)
			continue
		}
		if line.Meta != nil {
			res.meta = line.Meta
			continue
		}
		f := toFinding(*line.Finding, target, time.Now())
		select {
		case <-ctx.Done():
			res.err = ctx.Err()
			return res
		case out <- f:
			res.emitted++
		}
		if res.emitted >= limit {
			res.capped = true
			return res
		}
	}
	res.err = scanner.Err()
	return res
}

// outcome decides what a finished run means, once every finding is streamed.
func outcome(res reportResult, waitErr error, stderrTail string) error {
	code := exitCode(waitErr)
	if res.emitted > 0 {
		// Partial results are still results: keep them, and say why the
		// run may not have covered everything.
		if res.meta != nil && res.meta.Incomplete {
			logf("scan incomplete, kept %d finding(s): %s\n", res.emitted, summarize(res.meta))
		} else if waitErr != nil && code != 1 {
			logf("exited with %v after %d finding(s): %s\n", waitErr, res.emitted, stderrTail)
		}
		return nil
	}

	if res.meta == nil {
		switch {
		case code == 2:
			// No report at all: dalfox rejected its arguments or config
			// before scanning. Retrying the same job cannot help.
			return fmt.Errorf("fatal: dalfox: exit 2: %s", orNone(stderrTail))
		case code == 0 || code == 1:
			return fmt.Errorf("retryable: dalfox: no scan report on stdout (exit %d): %s", code, orNone(stderrTail))
		default:
			return fmt.Errorf("retryable: dalfox: %v: %s", waitErr, orNone(stderrTail))
		}
	}

	switch {
	case res.meta.Incomplete:
		return fmt.Errorf("retryable: dalfox: scan incomplete: %s", summarize(res.meta))
	case code == 2:
		return fmt.Errorf("retryable: dalfox: nothing was tested: %s", summarize(res.meta))
	case code > 2 || code < 0:
		return fmt.Errorf("retryable: dalfox: %v: %s", waitErr, orNone(stderrTail))
	case res.meta.FindingsCount > 0:
		return fmt.Errorf("retryable: dalfox: reported %d finding(s) but none could be parsed", res.meta.FindingsCount)
	}
	return nil
}

// summarize renders the meta envelope for an error message.
func summarize(m *dalfoxMeta) string {
	parts := []string{fmt.Sprintf("failed_requests=%d/%d", m.FailedRequests, m.TotalRequests)}
	for _, t := range m.TargetSummary {
		if t.Status == "findings" || t.Status == "clean" {
			continue
		}
		s := t.Target + ": " + t.Status
		if t.ErrorCode != "" {
			s += " " + t.ErrorCode
		}
		if t.ErrorMessage != "" {
			s += " (" + t.ErrorMessage + ")"
		}
		parts = append(parts, s)
	}
	return strings.Join(parts, "; ")
}

// exitCode is the process exit code: 0 on success, -1 when the process did
// not exit normally (killed by a signal, I/O error).
func exitCode(waitErr error) int {
	if waitErr == nil {
		return 0
	}
	var exitErr *exec.ExitError
	if errors.As(waitErr, &exitErr) {
		return exitErr.ExitCode()
	}
	return -1
}

func orNone(s string) string {
	if s == "" {
		return "(no stderr)"
	}
	return s
}

// interrupt asks dalfox to stop the way Ctrl-C does, so it finishes cleanly;
// cmd.WaitDelay kills it if it does not. Windows has no SIGINT for a child
// process, so it is killed outright there.
func interrupt(p *os.Process) error {
	if runtime.GOOS == "windows" {
		return p.Kill()
	}
	return p.Signal(os.Interrupt)
}

var (
	// credentialRe matches a credential-bearing header or parameter name
	// (Cookie, Authorization, X-Auth-Token, api_key, client_secret, …) and
	// its value up to the end of the line or a quote.
	credentialRe = regexp.MustCompile(`(?i)\b([\w-]*(?:cookie|auth|token|secret|passw(?:or)?d|api[-_]?key|session)[\w-]*)(\s*[:=]\s*)[^\r\n'"]+`)
	// userinfoRe matches credentials embedded in a URL (the worker's proxy URL).
	userinfoRe = regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.-]*://)[^/@\s'"]+@`)
)

// redact masks credentials in text the platform persists — returned errors
// and the job log: dalfox echoes rejected header, cookie and proxy values in
// its own messages.
func redact(s string) string {
	s = userinfoRe.ReplaceAllString(s, "${1}<redacted>@")
	return credentialRe.ReplaceAllString(s, "${1}${2}<redacted>")
}

// logOut is the job log (the connector's stderr, which the Worker keeps). A
// var so tests can capture it.
var logOut io.Writer = os.Stderr

// logf writes one redacted line to the job log.
func logf(format string, args ...any) {
	fmt.Fprint(logOut, "dalfox: "+redact(fmt.Sprintf(format, args...)))
}

// childEnvKeys are the only variables dalfox inherits. It needs none of the
// connector's own (WORKER_TOKEN, mTLS paths, OASM_CONFIG) and gets the egress
// proxy as --proxy, so HTTP(S)_PROXY and its credentials stay out of its
// environment.
var childEnvKeys = []string{
	"PATH", "TMPDIR", "TZ", "LANG", "LC_ALL", "SSL_CERT_FILE", "SSL_CERT_DIR",
	// Windows, for running the tests there.
	"SystemRoot", "TEMP", "TMP",
}

// childEnv is dalfox's environment. dalfox creates a config template under
// $XDG_CONFIG_HOME (else $HOME/.config) on first run; both point at this
// job's work dir so warm-pool jobs never share it.
func childEnv(workDir string) []string {
	var env []string
	for _, k := range childEnvKeys {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	return append(env,
		"XDG_CONFIG_HOME="+workDir,
		"HOME="+workDir,
		"NO_COLOR=1",
		"DALFOX_STDIN_WAIT_MS=0",
	)
}
