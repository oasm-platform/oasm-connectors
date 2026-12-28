package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"image"
	"image/color"
	"image/jpeg"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/coder/websocket"
	"golang.org/x/net/proxy"
)

// fake-obscura mimics `obscura serve`: it writes the ready file and answers
// the CDP calls the adapter makes on /devtools/browser. Error texts are
// copied from obscura 0.3.0 (see the task report for the captured originals).
func main() {
	if os.Getenv("FAKE_IS_CHILD") != "" {
		select {} // a descendant that would outlive obscura
	}
	if f := os.Getenv("FAKE_SPAWN_CHILD"); f != "" {
		child := exec.Command(os.Args[0])
		child.Env = append(os.Environ(), "FAKE_IS_CHILD=1")
		must(child.Start())
		must(os.WriteFile(f, []byte(strconv.Itoa(child.Process.Pid)), 0o644))
	}
	args := os.Args[1:]
	if f := os.Getenv("FAKE_ARGS_FILE"); f != "" {
		raw, _ := json.Marshal(args)
		must(os.WriteFile(f, raw, 0o644))
	}
	if f := os.Getenv("FAKE_ENV_FILE"); f != "" {
		raw, _ := json.Marshal(os.Environ())
		must(os.WriteFile(f, raw, 0o644))
	}
	mode := os.Getenv("FAKE_MODE")
	if mode == "nostart" || mode == "nostart-after-spawn" {
		fmt.Fprintln(os.Stderr, "Error: Font directory does not exist or is not a directory: /fonts")
		os.Exit(1)
	}
	if len(args) > 0 && args[0] == "mcp" {
		// `obscura mcp --http`: the session tests only need a process that
		// stays up, or dies when told to.
		if mode == "mcp-exit" {
			fmt.Fprintln(os.Stderr, "fake-obscura: mcp server failed")
			os.Exit(3)
		}
		select {}
	}
	if len(args) == 0 || args[0] != "serve" {
		fmt.Fprintln(os.Stderr, "fake-obscura: want serve")
		os.Exit(2)
	}
	readyFile, proxyURL := flag(args, "--ready-file"), flag(args, "--proxy")
	if flag(args, "--host") != "127.0.0.1" || flag(args, "--port") != "0" {
		fmt.Fprintln(os.Stderr, "fake-obscura: want --host 127.0.0.1 --port 0")
		os.Exit(2)
	}
	token := os.Getenv("OBSCURA_CDP_TOKEN")

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	must(err)
	srv := &server{mode: mode, proxyURL: proxyURL}
	go func() {
		_ = http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/devtools/browser" || len(token) < 32 || r.Header.Get("Authorization") != "Bearer "+token {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			c, err := websocket.Accept(w, r, nil)
			if err != nil {
				return
			}
			c.SetReadLimit(1 << 20)
			srv.serve(r.Context(), c)
		}))
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	ready, _ := json.Marshal(map[string]any{"pid": os.Getpid(), "host": "127.0.0.1", "port": port, "websocket_path": "/devtools/browser"})
	must(os.WriteFile(readyFile, ready, 0o644))
	select {}
}

type server struct {
	mode, proxyURL       string
	w, h                 int
	preload, settleTried bool
}

type req struct {
	ID        int             `json:"id"`
	Method    string          `json:"method"`
	Params    json.RawMessage `json:"params"`
	SessionID string          `json:"sessionId"`
}

func (s *server) serve(ctx context.Context, c *websocket.Conn) {
	for {
		_, data, err := c.Read(ctx)
		if err != nil {
			return
		}
		var r req
		if json.Unmarshal(data, &r) != nil {
			return
		}
		if r.Method == "Runtime.evaluate" && s.mode == "crash-settle" {
			os.Exit(137)
		}
		if r.Method == "Page.captureScreenshot" {
			switch s.mode {
			case "crash-capture": // OOM-killed while rendering
				os.Exit(137)
			case "drop-capture": // the CDP connection drops, the process stays
				_ = c.CloseNow()
				return
			}
		}
		result, cdpErr := s.handle(r)
		reply := map[string]any{"id": r.ID}
		if r.SessionID != "" {
			reply["sessionId"] = r.SessionID
		}
		if cdpErr != "" {
			reply["error"] = map[string]any{"code": -32000, "message": cdpErr}
		} else {
			reply["result"] = result
		}
		raw, _ := json.Marshal(reply)
		if c.Write(ctx, websocket.MessageText, raw) != nil {
			return
		}
		if r.Method == "Page.navigate" && cdpErr == "" {
			if s.mode == "crash-load" { // OOM-killed while the page loads
				os.Exit(137)
			}
			for _, ev := range s.loadEvents(r.SessionID) {
				raw, _ := json.Marshal(ev)
				if c.Write(ctx, websocket.MessageText, raw) != nil {
					return
				}
			}
		}
	}
}

// loadEvents is what follows the Page.navigate reply. Obscura replies when the
// document commits; the main frame's frameStoppedLoading ends the load, and
// loadEventFired comes before it only when the page did load. A child frame
// has its own frameStoppedLoading, which ends nothing. A page that did not load
// can still be captured, so the client has to notice.
func (s *server) loadEvents(session string) []map[string]any {
	event := func(method string, params map[string]any) map[string]any {
		return map[string]any{"method": method, "sessionId": session, "params": params}
	}
	evs := []map[string]any{event("Page.frameStoppedLoading", map[string]any{"frameId": "page-1-frame-1"})}
	switch s.mode {
	case "never-loads": // no more events: the client's own deadline applies
		return evs
	case "navtimeout-after-commit":
	default:
		evs = append(evs, event("Page.loadEventFired", map[string]any{"timestamp": 1}))
	}
	return append(evs, event("Page.frameStoppedLoading", map[string]any{"frameId": "page-1"}))
}

func (s *server) handle(r req) (any, string) {
	switch r.Method {
	case "Target.createTarget":
		return map[string]any{"targetId": "page-1"}, ""
	case "Target.attachToTarget":
		return map[string]any{"sessionId": "page-1-session-1"}, ""
	case "Page.enable":
		return map[string]any{}, ""
	case "Emulation.setDeviceMetricsOverride":
		var p struct{ Width, Height int }
		_ = json.Unmarshal(r.Params, &p)
		s.w, s.h = p.Width, p.Height
		return map[string]any{}, ""
	case "Page.addScriptToEvaluateOnNewDocument":
		var p struct{ Source string }
		_ = json.Unmarshal(r.Params, &p)
		s.preload = p.Source != ""
		return map[string]any{"identifier": "1"}, ""
	case "Page.navigate":
		var p struct{ URL, WaitUntil string }
		_ = json.Unmarshal(r.Params, &p)
		// Without waitUntil obscura stops at DOMContentLoaded; the request
		// tracker must be in place before the page's scripts run.
		if p.WaitUntil != "load" || !s.preload {
			return nil, fmt.Sprintf("fake: want waitUntil load after the preload, got %q (preload %t)", p.WaitUntil, s.preload)
		}
		return s.navigate(p.URL)
	case "Runtime.evaluate":
		var p struct {
			AwaitPromise, ReturnByValue bool
			Timeout                     int
		}
		_ = json.Unmarshal(r.Params, &p)
		// Without a timeout obscura waits 30 s, past the run's budget. A bad
		// call leaves the page unsettled, so the capture fails visibly.
		if !p.AwaitPromise || !p.ReturnByValue || p.Timeout <= 0 || p.Timeout > 15000 {
			return nil, fmt.Sprintf("fake: want awaitPromise, returnByValue and a timeout up to 15 s, got %+v", p)
		}
		s.settleTried = true
		if s.mode == "settle-error" {
			return nil, "Runtime.evaluate exceeded 13000ms timeout"
		}
		return map[string]any{"result": map[string]any{"type": "boolean", "value": true}}, ""
	case "Page.captureScreenshot":
		var p struct {
			Format  string
			Quality int
		}
		_ = json.Unmarshal(r.Params, &p)
		if !s.settleTried {
			return nil, "fake: captured before settling"
		}
		if p.Format != "jpeg" || p.Quality != 80 {
			return nil, fmt.Sprintf("fake: want jpeg q80, got %s q%d", p.Format, p.Quality)
		}
		switch s.mode {
		case "noshot":
			return map[string]any{"data": ""}, ""
		case "badshot":
			return nil, "Could not capture screenshot"
		case "notjpeg":
			return map[string]any{"data": base64.StdEncoding.EncodeToString([]byte("not a jpeg"))}, ""
		}
		return map[string]any{"data": shot(s.w, s.h)}, ""
	}
	return nil, "Unknown method: " + r.Method
}

func (s *server) navigate(target string) (any, string) {
	ok := map[string]any{"frameId": "page-1", "loaderId": "loader-1"}
	netErr := func(detail string) string {
		return fmt.Sprintf("Network error: Network error: %s: error sending request for url (%s): client error (Connect): %s", target, target, detail)
	}
	switch s.mode {
	case "navtimeout":
		return nil, "Network error: navigation exceeded 30000ms deadline"
	case "socks-warn-navtimeout":
		// A subresource on another host refused by the egress proxy, then the
		// main navigation times out: a render failure, not a proxy failure.
		fmt.Fprintln(os.Stderr, "\x1b[33m WARN\x1b[0m obscura_browser::page: subresource http://cdn.example/a.js failed: client error (Connect): error connecting to socks proxy: SOCKS error: host unreachable")
		return nil, "Network error: navigation exceeded 30000ms deadline"
	case "socks":
		return nil, netErr("error connecting to socks proxy: SOCKS error: credentials not accepted")
	case "ssrf-ip":
		// obscura 0.3.0, no --allow-private-network, private IP target.
		return nil, "Network error: Request blocked: Access to private/internal IP address 10.0.0.1 is not allowed Local/private network access is blocked by the SSRF guard. For your own local services, start Obscura with --allow-private-network or set OBSCURA_ALLOW_PRIVATE_NETWORK=1."
	case "ssrf-name":
		// A name that resolves to a private address.
		return nil, netErr("dns error: Request blocked: SSRF blocked: 'web' resolves to forbidden address 172.28.0.2 Local/private network access is blocked by the SSRF guard. For your own local services, start Obscura with --allow-private-network or set OBSCURA_ALLOW_PRIVATE_NETWORK=1.")
	case "ssrf-metadata":
		// Link-local (cloud metadata): no SSRF-guard hint in the message.
		return nil, "Network error: Request blocked: Access to private/internal IP address 169.254.169.254 is not allowed"
	case "ssrf-localhost":
		return nil, "Network error: Request blocked: Access to localhost domain 'localhost' is not allowed Local/private network access is blocked by the SSRF guard. For your own local services, start Obscura with --allow-private-network or set OBSCURA_ALLOW_PRIVATE_NETWORK=1."
	case "dns":
		return nil, netErr("dns error: failed to lookup address information: Temporary failure in name resolution")
	case "hang":
		select {}
	case "crash":
		os.Exit(3)
	case "via-proxy":
		if err := fetchVia(s.proxyURL, target); err != nil {
			return nil, netErr("error connecting to socks proxy: SOCKS error: " + err.Error())
		}
	case "subresource-refused-navtimeout", "same-origin-refused-navtimeout":
		// The main document loads through the proxy, then a later connection
		// (a script on another host, or a second one to the same origin) is
		// refused, and the page never fires load.
		if err := fetchVia(s.proxyURL, target); err != nil {
			return nil, netErr("error connecting to socks proxy: SOCKS error: " + err.Error())
		}
		later := target
		if s.mode == "subresource-refused-navtimeout" {
			later = "http://cdn.example/a.js"
		}
		_ = fetchVia(s.proxyURL, later)
		return nil, "Network error: navigation exceeded 30000ms deadline"
	case "via-proxy-quiet":
		// A future obscura that words proxy errors differently.
		if err := fetchVia(s.proxyURL, target); err != nil {
			return nil, "Network error: connect failed"
		}
	}
	return ok, ""
}

// shot is a w x h JPEG, as Page.captureScreenshot returns it.
func shot(w, h int) string {
	if w == 0 || h == 0 {
		w, h = 800, 600 // obscura's default viewport
	}
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			img.Set(x, y, color.RGBA{R: 0x22, G: 0xaa, B: 0x66, A: 0xff})
		}
	}
	var buf bytes.Buffer
	must(jpeg.Encode(&buf, img, &jpeg.Options{Quality: 80}))
	return base64.StdEncoding.EncodeToString(buf.Bytes())
}

// fetchVia opens the target through the SOCKS5 proxy obscura was given and
// reads the first response line, like a navigation would.
func fetchVia(proxyURL, target string) error {
	pu, err := url.Parse(proxyURL)
	if err != nil {
		return err
	}
	d, err := proxy.FromURL(pu, proxy.Direct)
	if err != nil {
		return err
	}
	tu, err := url.Parse(target)
	if err != nil {
		return err
	}
	port := tu.Port()
	if port == "" {
		port = "80"
		if tu.Scheme == "https" {
			port = "443"
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	// Like obscura (its URL parser lowercases the host), CONNECT asks for
	// the lowercase name.
	host := strings.ToLower(tu.Hostname())
	c, err := d.(proxy.ContextDialer).DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		return err
	}
	defer c.Close()
	fmt.Fprintf(c, "GET %s HTTP/1.0\r\nHost: %s\r\n\r\n", tu.RequestURI(), tu.Host)
	_, err = bufio.NewReader(c).ReadString('\n')
	return err
}

func flag(args []string, name string) string {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == name {
			return args[i+1]
		}
	}
	return ""
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "fake-obscura:", strings.TrimSpace(err.Error()))
		os.Exit(2)
	}
}
