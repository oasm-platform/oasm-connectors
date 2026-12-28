package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"image/jpeg"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"github.com/oasm-platform/oasm-connectors/sdk/connector"
)

// Same capture as the worker's former built-in Chromium screenshot tool, so
// stored screenshots stay comparable:
// 1920x1080 viewport, JPEG quality 80, 30s navigation timeout.
const (
	viewportWidth  = 1920
	viewportHeight = 1080
	jpegQuality    = 80
	// navLimitMS is obscura's own navigation deadline (OBSCURA_NAV_TIMEOUT_MS,
	// also its default): Page.navigate fails with "navigation exceeded
	// 30000ms deadline" when the page has not loaded by then.
	navLimitMS = "30000"
	// fontDir holds the Noto fonts the image ships; obscura's built-in set has
	// no CJK glyphs.
	fontDir = "/fonts"
)

// Vars so tests can shorten them.
var (
	// execTimeout bounds one run: navigation, settle and capture. The
	// manifest's timeoutSeconds (600) is far larger only because the worker
	// requires it to exceed its 5 min connect timeout; this is what bounds a
	// render.
	execTimeout = 55 * time.Second
	// navTimeout is the client-side cap on navigation and load: obscura's own
	// 30s limit plus grace, for a browser that stops answering altogether.
	navTimeout = 33 * time.Second
	// settleTimeout caps the wait after load for a page that never goes
	// quiet (polling, animations); such a page is captured as it is then.
	settleTimeout = 10 * time.Second
	// startTimeout bounds `obscura serve` writing its ready file (~50ms).
	startTimeout = 10 * time.Second
)

// Adapter screenshots one web URL with obscura.
type Adapter struct{}

func (Adapter) Validate(ctx context.Context, inputs map[string]any) error {
	if err := checkCategory(ctx); err != nil {
		return err
	}
	_, err := targetURL(inputs)
	return err
}

// checkCategory refuses a job of any category but screenshot. The manifest also
// declares `browser`, but only so the catalogue can label the connector (the
// agent browser runs in session mode, not as a job); the platform has no job
// path for it, so such a job is a mistake and must not silently screenshot.
// An empty category (older core) means the default, screenshot.
func checkCategory(ctx context.Context) error {
	if c := connector.Category(ctx); c != "" && c != "screenshot" {
		return fmt.Errorf("unsupported category %q (this connector runs jobs as screenshot only)", c)
	}
	return nil
}

// targetURL returns the target as one absolute http(s) URL. Lists,
// whitespace and control characters are rejected on the whole value, and the
// SDK's single-host check rejects CIDRs, ranges and wildcards in the host.
func targetURL(inputs map[string]any) (string, error) {
	raw, ok := inputs["target"].(string)
	if !ok {
		return "", errors.New("target must be one http(s) URL")
	}
	target := strings.TrimSpace(raw)
	if strings.ContainsFunc(target, func(r rune) bool {
		return r == ',' || unicode.IsSpace(r) || unicode.IsControl(r)
	}) {
		return "", fmt.Errorf("invalid target %q (one URL, no lists)", raw)
	}
	u, err := url.Parse(target)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return "", fmt.Errorf("invalid target %q (must be an absolute http or https URL)", raw)
	}
	if _, err := connector.SingleHost(map[string]any{"target": target}); err != nil {
		return "", err
	}
	return target, nil
}

// Execute renders the target and emits one finding whose data is core's
// ScreenshotPayload. A page that cannot be rendered is the target's
// condition, so it yields an empty screenshot (as the built-in tool does); a
// failure of the egress proxy or of the browser itself is the platform's, so
// it is a retryable error and nothing is emitted. A browser that dies
// mid-page (usually OOM-killed) is a plain error: a retry under the same
// memory limit would die the same way.
//
// The page is captured over CDP from `obscura serve`, not with `obscura
// fetch -s`: only serve takes --font-dir, and without the Noto fonts CJK text
// renders as boxes.
func (Adapter) Execute(ctx context.Context, inputs map[string]any, out chan<- connector.Finding) error {
	gen := runGen.Add(1)
	if err := checkCategory(ctx); err != nil {
		return err
	}
	target, err := targetURL(inputs)
	if err != nil {
		return err
	}
	upstream, err := upstreamProxy(os.Getenv("ALL_PROXY"))
	if err != nil {
		return err
	}

	var rl *relay
	relayAddr := ""
	if upstream != nil {
		if rl, err = startRelay(upstream); err != nil {
			return fmt.Errorf("retryable: screenshot: start proxy relay: %v", err)
		}
		defer rl.close()
		relayAddr = rl.addr()
	}

	dir, err := os.MkdirTemp("", "screenshot-")
	if err != nil {
		return fmt.Errorf("retryable: screenshot: temp dir: %v", err)
	}
	defer os.RemoveAll(dir)
	token, err := cdpToken()
	if err != nil {
		return fmt.Errorf("retryable: screenshot: cdp token: %v", err)
	}

	runCtx, cancel := context.WithTimeout(ctx, execTimeout)
	defer cancel()
	readyFile := filepath.Join(dir, "ready.json")
	cmd := exec.CommandContext(runCtx, envOr("OBSCURA_BIN", "/obscura"), buildArgs(readyFile, relayAddr)...)
	cmd.Env = buildEnv(os.Environ(), token)
	cmd.WaitDelay = 2 * time.Second
	setProcessGroup(cmd)
	cmd.Cancel = func() error { return killGroup(cmd) }
	stderr := connector.NewTailWriter(2048)
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("retryable: screenshot: start obscura: %v", err)
	}
	exited := make(chan struct{})
	go func() { _ = cmd.Wait(); close(exited) }()
	// The group, not just obscura: a descendant must not survive into the
	// next job in this container. Also after obscura itself exited. Then, as
	// PID 1, everything else too (a descendant may have left the group).
	defer func() { _ = killGroup(cmd); <-exited; sweepAfterRun(gen) }()

	shot, pageErr, err := render(runCtx, readyFile, exited, token, target)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		msg := err.Error()
		if tail := stderr.String(); tail != "" {
			msg += ": " + tail
		}
		return fmt.Errorf("retryable: screenshot: browser: %s", msg)
	}
	if pageErr != nil {
		if errors.Is(pageErr, errBrowserGone) {
			return fmt.Errorf("screenshot: %w", errBrowserGone)
		}
		if rl == nil && ssrfRefused(pageErr.Error()) {
			return fmt.Errorf("screenshot: private target refused without the egress proxy: run the worker with the egress proxy and list the range in WORKER_EGRESS_ALLOW (%s)", pageErr)
		}
		if pe := proxyFailure(target, pageErr.Error(), rl); pe != "" {
			return fmt.Errorf("retryable: screenshot: egress proxy failed for %s: %s", target, pe)
		}
		shot = ""
	}
	return emit(ctx, out, target, validJPEG(shot))
}

// render waits for `obscura serve`, connects over CDP and captures the page.
func render(ctx context.Context, readyFile string, exited <-chan struct{}, token, target string) (shot string, pageErr, err error) {
	ready, err := waitReady(ctx, readyFile, exited)
	if err != nil {
		return "", nil, err
	}
	conn, err := dialCDP(ctx, ready.addr(), ready.WebsocketPath, token)
	if err != nil {
		return "", nil, err
	}
	defer conn.close()
	return capture(ctx, conn, target)
}

// errBrowserGone: obscura died or dropped the CDP connection mid-page. At the
// memory limit the kernel OOM-kills it; retrying the same page under the same
// limit fails the same way, so this is a plain error naming the fix.
var errBrowserGone = errors.New("browser exited before the screenshot was taken (it may have run out of memory; raise the connector's memory limit)")

// capture opens a page, navigates and takes the viewport as JPEG. err means
// the browser could not be driven at all (a platform failure); pageErr means
// the page did not load or render (the target's condition, unless the proxy
// caused it) or wraps errBrowserGone.
func capture(ctx context.Context, c *cdpConn, target string) (shot string, pageErr, err error) {
	var created struct {
		TargetID string `json:"targetId"`
	}
	if err := c.call(ctx, "", "Target.createTarget", map[string]any{"url": "about:blank"}, &created); err != nil {
		return "", nil, err
	}
	var attached struct {
		SessionID string `json:"sessionId"`
	}
	if err := c.call(ctx, "", "Target.attachToTarget", map[string]any{"targetId": created.TargetID, "flatten": true}, &attached); err != nil {
		return "", nil, err
	}
	s := attached.SessionID
	if err := c.call(ctx, s, "Page.enable", nil, nil); err != nil {
		return "", nil, err
	}
	if err := c.call(ctx, s, "Emulation.setDeviceMetricsOverride", map[string]any{
		"width": viewportWidth, "height": viewportHeight, "deviceScaleFactor": 1, "mobile": false,
	}, nil); err != nil {
		return "", nil, err
	}
	if err := c.call(ctx, s, "Page.addScriptToEvaluateOnNewDocument", map[string]any{"source": trackRequestsJS}, nil); err != nil {
		return "", nil, err
	}

	// Obscura answers Page.navigate when the document commits, or with an
	// error when it never does; waitLoad then waits for the load event.
	// Without waitUntil raw CDP stops loading at DOMContentLoaded.
	navCtx, cancel := context.WithTimeout(ctx, navTimeout)
	defer cancel()
	var nav struct {
		FrameID   string `json:"frameId"`
		ErrorText string `json:"errorText"`
	}
	if err := c.call(navCtx, s, "Page.navigate", map[string]any{"url": target, "waitUntil": "load"}, &nav); err != nil {
		return "", pageFailure(navCtx, err), nil
	}
	if nav.ErrorText != "" {
		return "", errors.New(nav.ErrorText), nil
	}
	if err := c.waitLoad(navCtx, s, nav.FrameID); err != nil {
		return "", pageFailure(navCtx, err), nil
	}
	if err := settle(ctx, c, s); err != nil {
		if pe := pageFailure(ctx, err); errors.Is(pe, errBrowserGone) {
			return "", pe, nil
		}
		// Otherwise best effort: capture the page as it is.
	}
	var img struct {
		Data string `json:"data"`
	}
	if err := c.call(ctx, s, "Page.captureScreenshot", map[string]any{"format": "jpeg", "quality": jpegQuality}, &img); err != nil {
		return "", pageFailure(ctx, err), nil
	}
	return img.Data, nil, nil
}

// trackRequestsJS runs before the page's own scripts and counts its fetch and
// XHR requests in flight, so settle can tell a client-rendered page still
// waiting for its data from a finished one.
const trackRequestsJS = `(() => {
  let pending = 0;
  const done = () => { pending--; };
  Object.defineProperty(globalThis, '__oasmPendingRequests', { get: () => pending });
  if (typeof globalThis.fetch === 'function') {
    const fetch = globalThis.fetch;
    globalThis.fetch = function (...args) {
      pending++;
      let p;
      try { p = fetch.apply(this, args); } catch (e) { pending--; throw e; }
      Promise.resolve(p).then(done, done);
      return p;
    };
  }
  if (typeof XMLHttpRequest === 'function') {
    const send = XMLHttpRequest.prototype.send;
    // Counted from loadstart, which send fires only when the request really
    // starts (it returns silently after abort() or without open()); the
    // listeners are per call so a reused object is counted per request.
    XMLHttpRequest.prototype.send = function (...args) {
      let started = false;
      const start = () => { started = true; pending++; };
      const end = () => { if (started) { started = false; pending--; } };
      this.addEventListener('loadstart', start, { once: true });
      this.addEventListener('loadend', end, { once: true });
      try { return send.apply(this, args); } finally {
        if (!started) {
          this.removeEventListener('loadstart', start);
          this.removeEventListener('loadend', end);
        }
      }
    };
  }
})()`

// settleJS resolves once no fetch/XHR is in flight and the DOM has not
// changed for %[1]d ms, or after %[2]d ms at most, then waits up to 1 s for
// web fonts. Obscura's own networkidle0 is not used: a page that never goes
// idle would fail navigation at its deadline and get no screenshot at all.
const settleJS = `new Promise(resolve => {
  const quiet = %[1]d, cap = %[2]d, start = Date.now();
  let last = start;
  const obs = new MutationObserver(() => { last = Date.now(); });
  obs.observe(document, { subtree: true, childList: true, attributes: true, characterData: true });
  const tick = () => {
    const now = Date.now();
    if ((globalThis.__oasmPendingRequests || 0) > 0) last = now;
    if (now - last >= quiet || now - start >= cap) { obs.disconnect(); resolve(); return; }
    setTimeout(tick, 50);
  };
  tick();
}).then(() => Promise.race([document.fonts && document.fonts.ready, new Promise(r => setTimeout(r, 1000))])).then(() => true)`

// settleQuiet is how long the page must stay quiet: obscura's (and
// Puppeteer's) network-idle window.
const settleQuiet = 500 * time.Millisecond

// settle waits for a loaded page to finish rendering what it fetches after
// load. The script bounds itself; obscura's evaluate timeout backs it up. Its
// context is the run's: a cancelled websocket read would close the connection.
func settle(ctx context.Context, c *cdpConn, session string) error {
	js := fmt.Sprintf(settleJS, settleQuiet.Milliseconds(), settleTimeout.Milliseconds())
	return c.call(ctx, session, "Runtime.evaluate", map[string]any{
		"expression": js, "awaitPromise": true, "returnByValue": true,
		"timeout": (settleTimeout + 3*time.Second).Milliseconds(),
	}, nil)
}

// pageFailure maps a failed page call. A lost connection while the call's
// context was still live means the browser went away; a CDP error reply or
// the call's own deadline is the page's failure.
func pageFailure(ctx context.Context, err error) error {
	var te *transportError
	if errors.As(err, &te) && ctx.Err() == nil {
		return fmt.Errorf("%w: %v", errBrowserGone, err)
	}
	return err
}

// waitReady polls for the ready file obscura writes once it listens.
func waitReady(ctx context.Context, path string, exited <-chan struct{}) (readyInfo, error) {
	ctx, cancel := context.WithTimeout(ctx, startTimeout)
	defer cancel()
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	for {
		if raw, err := os.ReadFile(path); err == nil {
			if r, err := parseReady(raw); err == nil {
				return r, nil
			}
		}
		select {
		case <-ctx.Done():
			return readyInfo{}, fmt.Errorf("obscura serve not ready: %w", ctx.Err())
		case <-exited:
			return readyInfo{}, errors.New("obscura serve exited before it was ready")
		case <-tick.C:
		}
	}
}

// validJPEG returns the base64 screenshot when it decodes as a JPEG, else "".
func validJPEG(b64 string) string {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(raw) == 0 {
		return ""
	}
	if _, err := jpeg.DecodeConfig(bytes.NewReader(raw)); err != nil {
		return ""
	}
	return b64
}

// cdpToken is the per-run bearer token for obscura's CDP endpoint (it wants
// at least 32 bytes). It travels in the environment, never in argv.
func cdpToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// proxyFailure explains a page failure caused by the egress proxy, or
// returns "". The primary signal is the relay's record of the first CONNECT
// to the target's host:port (the main document). The fallback is obscura's main-document error from
// Page.navigate ("... error connecting to socks proxy: SOCKS error: ..."),
// which also covers a redirect to a refused host. Subresource failures never
// reach it: a page whose image the proxy refused but which then times out is
// a render failure. The worker proxy answers a policy denial and an
// unresolvable or unreachable target with the same SOCKS reply, so all of
// them are retried.
func proxyFailure(target, pageErr string, rl *relay) string {
	if rl != nil {
		if err := rl.failure(targetAddr(target)); err != nil {
			return err.Error()
		}
	}
	if strings.Contains(strings.ToLower(pageErr), "socks") {
		return pageErr
	}
	return ""
}

// ssrfRefused reports obscura's SSRF guard refusing the main document. The
// guard is on only without the egress proxy (no --allow-private-network).
// obscura 0.3.0 words it "Request blocked: Access to private/internal IP
// address ...", "... localhost domain ...", or, for a name resolving to a
// private address, "Request blocked: SSRF blocked: ...".
func ssrfRefused(msg string) bool {
	if !strings.Contains(msg, "Request blocked:") {
		return false
	}
	for _, s := range []string{"SSRF", "private/internal", "localhost domain"} {
		if strings.Contains(msg, s) {
			return true
		}
	}
	return false
}

// targetAddr is the host:port obscura asks the proxy for (it lowercases the
// host).
func targetAddr(target string) string {
	u, err := url.Parse(target)
	if err != nil {
		return ""
	}
	port := u.Port()
	if port == "" {
		port = "80"
		if u.Scheme == "https" {
			port = "443"
		}
	}
	return net.JoinHostPort(strings.ToLower(u.Hostname()), port)
}

func emit(ctx context.Context, out chan<- connector.Finding, target, screenshot string) error {
	data, err := json.Marshal(struct {
		Screenshot string `json:"screenshot"`
		URL        string `json:"url"`
	}{screenshot, target})
	if err != nil {
		return err
	}
	f := connector.Finding{
		Name:      target,
		Severity:  "info",
		Host:      connector.HostOnly(target),
		MatchedAt: target,
		Tags:      []string{"screenshot"},
		Data:      string(data),
		Timestamp: time.Now(),
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case out <- f:
		return nil
	}
}

// buildArgs is the obscura command line. The target goes over CDP, and the
// proxy, when there is one, is the local relay: no credential is on it.
func buildArgs(readyFile, relayAddr string) []string {
	args := []string{
		"serve",
		"--host", "127.0.0.1", "--port", "0",
		"--ready-file", readyFile,
		"--font-dir", fontDir,
		"--quiet",
	}
	if relayAddr != "" {
		// Behind the egress proxy, the proxy is the policy point (it enforces
		// the workspace allowlist) and obscura's SSRF guard would refuse
		// private targets the workspace allows. Without it obscura connects
		// directly, so its guard stays on.
		args = append(args, "--allow-private-network", "--proxy", "socks5h://"+relayAddr)
	}
	return args
}

// passEnv is all of the adapter's environment obscura gets. Everything else
// stays out of the process that renders untrusted pages: the worker token
// (also the proxy password), the worker address, the execution id, the
// proxy variables and the job config. SSL_CERT_FILE/SSL_CERT_DIR point
// TLS at the image's CA bundle (distroless sets SSL_CERT_FILE). A var so
// tests can pass the fake's own switches.
var passEnv = []string{"PATH", "HOME", "XDG_CACHE_HOME", "TZ", "LANG", "SSL_CERT_FILE", "SSL_CERT_DIR"}

// buildEnv is obscura's environment: the allowlisted variables that are set,
// plus the CDP token and the navigation deadline.
func buildEnv(base []string, token string) []string {
	return append(allowedEnv(base), "OBSCURA_CDP_TOKEN="+token, "OBSCURA_NAV_TIMEOUT_MS="+navLimitMS)
}

// allowedEnv keeps the passEnv variables that are set in base, in passEnv
// order; a later duplicate wins, as in exec.Cmd.Env.
func allowedEnv(base []string) []string {
	have := make(map[string]string, len(base))
	for _, kv := range base {
		k, v, _ := strings.Cut(kv, "=")
		have[k] = v
	}
	env := make([]string, 0, len(passEnv)+2)
	for _, k := range passEnv {
		if v, ok := have[k]; ok {
			env = append(env, k+"="+v)
		}
	}
	return env
}

// upstreamProxy parses ALL_PROXY (socks5h://user:pass@host:port from the
// worker). The scheme is normalised to socks5h so names are resolved by the
// proxy: the connector network has no DNS. Empty means no proxy.
func upstreamProxy(raw string) (*url.URL, error) {
	if raw == "" {
		return nil, nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "socks5" && u.Scheme != "socks5h") {
		return nil, errors.New("screenshot: ALL_PROXY must be a socks5 or socks5h proxy URL")
	}
	u.Scheme = "socks5h"
	return u, nil
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
