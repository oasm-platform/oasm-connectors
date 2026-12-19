package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/draw"
	"image/jpeg"
	_ "image/png" // obscura writes PNG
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

// Same capture as the built-in Chromium screenshot (worker screenshot.go):
// 1920x1080 viewport, JPEG quality 80, 30s navigation timeout.
const (
	shotWidth   = "1920"
	shotHeight  = "1080"
	navTimeout  = "30"
	jpegQuality = 80
)

// execTimeout bounds one obscura run: the 30s navigation plus render and
// process start, under the manifest's timeoutSeconds (60) so the adapter
// reports the page as unrenderable before the container is killed. A var so
// tests can shorten it.
var execTimeout = 45 * time.Second

// Adapter screenshots one web URL with obscura.
type Adapter struct{}

func (Adapter) Validate(_ context.Context, inputs map[string]any) error {
	_, err := targetURL(inputs)
	return err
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
// failure of the egress proxy is the platform's, so it is a retryable error
// and nothing is emitted.
func (Adapter) Execute(ctx context.Context, inputs map[string]any, out chan<- connector.Finding) error {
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
	shot := filepath.Join(dir, "shot.png")

	runCtx, cancel := context.WithTimeout(ctx, execTimeout)
	defer cancel()
	cmd := exec.CommandContext(runCtx, envOr("OBSCURA_BIN", "/obscura"), buildArgs(target, shot, relayAddr)...)
	cmd.Env = buildEnv(os.Environ())
	cmd.WaitDelay = 2 * time.Second
	stderr := connector.NewTailWriter(4096)
	cmd.Stderr = stderr
	runErr := cmd.Run()

	if ctx.Err() != nil {
		return ctx.Err()
	}
	if runErr != nil && !errors.Is(runCtx.Err(), context.DeadlineExceeded) {
		if pe := proxyFailure(target, stderr.String(), rl); pe != "" {
			return fmt.Errorf("retryable: screenshot: egress proxy failed for %s: %s", target, pe)
		}
	}

	encoded := ""
	if runErr == nil {
		encoded, _ = toJPEGBase64(shot)
	}
	return emit(ctx, out, target, encoded)
}

// proxyFailure explains a failed run caused by the egress proxy, or returns
// "". Obscura reports a refused or unreachable proxy as "error connecting to
// socks proxy: SOCKS error: ..."; the relay's own record covers wording
// changes. The worker proxy answers a policy denial and an unresolvable or
// unreachable target with the same SOCKS reply, so all of them are retried.
func proxyFailure(target, stderr string, rl *relay) string {
	if rl != nil {
		if err := rl.failure(targetAddr(target)); err != nil {
			return err.Error()
		}
	}
	if i := strings.Index(strings.ToLower(stderr), "socks"); i >= 0 {
		if j := strings.LastIndexByte(stderr[:i], '\n'); j >= 0 {
			return strings.TrimSpace(stderr[j+1:])
		}
		return strings.TrimSpace(stderr)
	}
	return ""
}

// targetAddr is the host:port obscura asks the proxy for.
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
	return net.JoinHostPort(u.Hostname(), port)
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

// toJPEGBase64 re-encodes obscura's PNG as JPEG. The PNG is RGBA and a page
// without a background is transparent, so it is laid on white first, the
// default page background in Chromium.
func toJPEGBase64(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	src, _, err := image.Decode(f)
	if err != nil {
		return "", err
	}
	canvas := image.NewRGBA(src.Bounds())
	draw.Draw(canvas, canvas.Bounds(), image.NewUniform(color.White), image.Point{}, draw.Src)
	draw.Draw(canvas, canvas.Bounds(), src, src.Bounds().Min, draw.Over)
	var buf bytes.Buffer
	if err := jpeg.Encode(&buf, canvas, &jpeg.Options{Quality: jpegQuality}); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(buf.Bytes()), nil
}

// buildArgs is the obscura command line. The proxy, when there is one, is the
// local relay: no credential is ever on it.
func buildArgs(target, shot, relayAddr string) []string {
	// --allow-private-network: the egress proxy is the policy point (it
	// enforces the workspace allowlist), and obscura's own SSRF guard would
	// otherwise refuse private targets the workspace allows.
	args := []string{
		"fetch", target,
		"-s", shot,
		"--wait-until", "load",
		"--timeout", navTimeout,
		"--allow-private-network",
	}
	if relayAddr != "" {
		args = append(args, "--proxy", "socks5h://"+relayAddr)
	}
	return args
}

// proxyEnvKeys carry the worker proxy credential; obscura reaches the proxy
// through the relay and gets none of them.
var proxyEnvKeys = map[string]bool{
	"ALL_PROXY": true, "HTTP_PROXY": true, "HTTPS_PROXY": true, "NO_PROXY": true,
}

// buildEnv is the adapter's environment minus the proxy variables, plus the
// screenshot size (obscura reads it from OBSCURA_SHOT_W/H).
func buildEnv(base []string) []string {
	env := make([]string, 0, len(base)+2)
	for _, kv := range base {
		k, _, _ := strings.Cut(kv, "=")
		if proxyEnvKeys[strings.ToUpper(k)] {
			continue
		}
		env = append(env, kv)
	}
	return append(env, "OBSCURA_SHOT_W="+shotWidth, "OBSCURA_SHOT_H="+shotHeight)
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
