package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"image/jpeg"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// Each page paints its background red only once it has its data, like an SPA
// that renders after the load event; /data answers after 1.5 s.
var clientRenderedPages = map[string]string{
	"fetch": `setTimeout(() => fetch('/data').then(r => r.json()).then(d => {
  document.body.style.background = d.color;
}), 200);`,
	"xhr": `setTimeout(() => {
  const x = new XMLHttpRequest();
  x.open('GET', '/data');
  x.onload = () => { document.body.style.background = JSON.parse(x.responseText).color; };
  x.send();
}, 200);`,
	// send() after abort() starts no request (Obscura returns silently); it
	// must not hold settle open until the cap.
	"xhr-send-after-abort": `const a = new XMLHttpRequest();
a.open('GET', '/data'); a.abort(); a.send();
setTimeout(() => fetch('/data').then(r => r.json()).then(d => { document.body.style.background = d.color; }), 200);`,
	// Never quiet: the DOM changes every 100 ms, so settle runs to its cap;
	// the data is already painted by then.
	"never-quiet": `fetch('/data').then(r => r.json()).then(d => { document.body.style.background = d.color; });
let n = 0; setInterval(() => { document.getElementById('app').textContent = String(n++); }, 100);`,
}

func pageHTML(script string) string {
	return `<!doctype html><html><head><style>html, body { margin: 0; height: 100%; background: #fff; }</style></head>` +
		`<body><div id="app">loading</div><script>` + script + `</script></body></html>`
}

// TestCaptureClientRenderedIT drives the pinned Obscura over CDP and checks
// that the screenshot shows what the page rendered from data fetched after
// load, not the empty shell.
//
//	OBSCURA_IT=1 go test -run TestCaptureClientRenderedIT -v ./obscura/
func TestCaptureClientRenderedIT(t *testing.T) {
	if os.Getenv("OBSCURA_IT") != "1" {
		t.Skip("set OBSCURA_IT=1 (needs Docker and the pinned Obscura image)")
	}
	image := obscuraBaseImage(t)

	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/data" {
			time.Sleep(1500 * time.Millisecond)
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"color":"rgb(255, 0, 0)"}`)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, pageHTML(clientRenderedPages[strings.TrimPrefix(r.URL.Path, "/")]))
	}))
	defer site.Close()

	token := randHex(t, 32)
	name := "oasm-obscura-capture-it-" + randHex(t, 4)
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", name).Run() })
	// Host networking so obscura reaches the test server on 127.0.0.1.
	port := freePort(t)
	run := exec.Command("docker", "run", "-d", "--name", name, "--network", "host",
		"-e", "OBSCURA_CDP_TOKEN", "-e", "OBSCURA_NAV_TIMEOUT_MS="+navLimitMS,
		image, "serve", "--host", "127.0.0.1", "--port", port, "--allow-private-network", "--quiet")
	run.Env = append(os.Environ(), "OBSCURA_CDP_TOKEN="+token)
	if out, err := run.CombinedOutput(); err != nil {
		t.Fatalf("docker run: %v\n%s", err, out)
	}

	for page := range clientRenderedPages {
		t.Run(page, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), execTimeout)
			defer cancel()
			var conn *cdpConn
			for deadline := time.Now().Add(startTimeout); ; time.Sleep(100 * time.Millisecond) {
				var err error
				if conn, err = dialCDP(ctx, "127.0.0.1:"+port, "/devtools/browser", token); err == nil {
					break
				} else if time.Now().After(deadline) {
					t.Fatalf("dial: %v\n%s", err, logs(name))
				}
			}
			defer conn.close()

			start := time.Now()
			shot, pageErr, err := capture(ctx, conn, site.URL+"/"+page)
			if err != nil || pageErr != nil {
				t.Fatalf("capture: err=%v pageErr=%v\n%s", err, pageErr, logs(name))
			}
			took := time.Since(start)
			t.Logf("captured in %s", took.Round(10*time.Millisecond))
			if page != "never-quiet" && took >= settleTimeout {
				t.Errorf("took %s: settle ran to its cap on a page that went quiet", took)
			}
			raw, err := base64.StdEncoding.DecodeString(shot)
			if err != nil {
				t.Fatal(err)
			}
			img, err := jpeg.Decode(bytes.NewReader(raw))
			if err != nil {
				t.Fatalf("not a JPEG: %v", err)
			}
			r, g, b, _ := img.At(viewportWidth/2, viewportHeight/2).RGBA()
			if r>>8 < 200 || g>>8 > 60 || b>>8 > 60 {
				t.Errorf("centre pixel = rgb(%d, %d, %d), want red: the screenshot was taken before the page rendered its data", r>>8, g>>8, b>>8)
			}
		})
	}
}

func freePort(t *testing.T) string {
	t.Helper()
	_, port, _ := net.SplitHostPort(closedPort(t))
	return port
}
