//go:build e2e

// End-to-end tests against a real dalfox binary. Run inside the connector
// image or anywhere dalfox is installed:
//
//	DALFOX_E2E=1 go test -tags e2e -run E2E ./...
package main

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/oasm-platform/oasm-connectors/sdk/connector"
)

func requireRealDalfox(t *testing.T) {
	t.Helper()
	if os.Getenv("DALFOX_E2E") == "" {
		t.Skip("set DALFOX_E2E=1 to run against a real dalfox")
	}
	bin := os.Getenv("DALFOX_BIN")
	if bin == "" {
		bin = "dalfox"
	}
	if _, err := exec.LookPath(bin); err != nil {
		t.Skipf("dalfox not found: %v", err)
	}
	t.Setenv("OASM_CONFIG", "")
	for _, k := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"} {
		t.Setenv(k, "")
	}
}

// reflectingServer echoes q into the HTML body unescaped: a textbook
// reflected XSS.
func reflectingServer(t *testing.T) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, "<html><body><h1>Search</h1><div>%s</div></body></html>", r.URL.Query().Get("q"))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func runReal(t *testing.T, target, config string) ([]connector.Finding, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	if config != "" {
		ctx = connector.WithConfig(ctx, config)
	}
	out := make(chan connector.Finding, 1024)
	err := DalfoxAdapter{}.Execute(ctx, map[string]any{"target": target}, out)
	close(out)
	var got []connector.Finding
	for f := range out {
		got = append(got, f)
	}
	return got, err
}

func TestE2EReflectedXSSIsReported(t *testing.T) {
	requireRealDalfox(t)
	srv := reflectingServer(t)
	findings, err := runReal(t, srv.URL+"/?q=a", `{"skipMining":true}`)
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if len(findings) == 0 {
		t.Fatal("no findings for a reflecting parameter")
	}
	f := findings[0]
	if f.Name != `Cross-Site Scripting in Query parameter "q" at /` || f.Severity != "high" ||
		len(f.CWEID) != 1 || f.CWEID[0] != "CWE-79" {
		t.Fatalf("unexpected finding: %+v", f)
	}
	if !strings.HasPrefix(f.MatchedAt, srv.URL) || f.Host != strings.TrimPrefix(srv.URL, "http://") {
		t.Fatalf("location: matchedAt=%q host=%q", f.MatchedAt, f.Host)
	}
	if err := f.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestE2ECleanPageReturnsNoFindings(t *testing.T) {
	requireRealDalfox(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "<html><body>static</body></html>")
	}))
	t.Cleanup(srv.Close)
	findings, err := runReal(t, srv.URL+"/?q=a", `{"skipMining":true}`)
	if err != nil || len(findings) != 0 {
		t.Fatalf("findings=%d err=%v", len(findings), err)
	}
}

func TestE2EUnreachableTargetIsRetryable(t *testing.T) {
	requireRealDalfox(t)
	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close() // nothing listens there any more
	_, err := runReal(t, url+"/?q=a", `{"timeout":2}`)
	if err == nil || !strings.HasPrefix(err.Error(), "retryable: dalfox:") {
		t.Fatalf("err = %v, want retryable", err)
	}
}

// The worker injects its egress proxy as HTTP(S)_PROXY with a token in the
// userinfo. Dalfox ignores those variables, so the adapter must pass --proxy,
// and dalfox must turn the userinfo into Proxy-Authorization.
func TestE2EWorkerProxyWithTokenIsUsed(t *testing.T) {
	requireRealDalfox(t)
	target := reflectingServer(t)

	var proxied atomic.Int64
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, _, _ := strings.Cut(decodeBasic(r.Header.Get("Proxy-Authorization")), ":")
		if user != "tok" {
			w.WriteHeader(http.StatusProxyAuthRequired)
			return
		}
		proxied.Add(1)
		r.RequestURI = ""
		r.Header.Del("Proxy-Authorization")
		resp, err := http.DefaultTransport.RoundTrip(r)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		for k, v := range resp.Header {
			w.Header()[k] = v
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}))
	t.Cleanup(proxy.Close)
	t.Setenv("HTTP_PROXY", strings.Replace(proxy.URL, "http://", "http://tok@", 1))

	findings, err := runReal(t, target.URL+"/?q=a", `{"skipMining":true}`)
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if proxied.Load() == 0 {
		t.Fatal("no request went through the worker proxy")
	}
	if len(findings) == 0 {
		t.Fatal("no findings through the proxy")
	}
}

func decodeBasic(h string) string {
	b, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(h, "Basic "))
	if err != nil {
		return ""
	}
	return string(b)
}
