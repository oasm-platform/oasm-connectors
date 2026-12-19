package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"net"
	"net/url"
	"os"
	"time"

	"golang.org/x/net/proxy"
)

// fake-obscura mimics `obscura fetch <url> -s <file> ...`. Its stderr lines are
// copied from obscura 0.2.9 (see the task report for the captured originals).
func main() {
	args := os.Args[1:]
	if f := os.Getenv("FAKE_ARGS_FILE"); f != "" {
		raw, _ := json.Marshal(args)
		must(os.WriteFile(f, raw, 0o644))
	}
	if f := os.Getenv("FAKE_ENV_FILE"); f != "" {
		raw, _ := json.Marshal(os.Environ())
		must(os.WriteFile(f, raw, 0o644))
	}
	target, shot, proxyURL := parse(args)
	fmt.Fprintf(os.Stderr, "Fetching %s...\n", target)

	switch os.Getenv("FAKE_MODE") {
	case "png":
		writePNG(shot)
	case "navtimeout":
		fail(target, "Network error: navigation exceeded 30000ms deadline")
	case "hang":
		select {}
	case "noshot":
		fmt.Fprintf(os.Stderr, "Page loaded: %s - \"x\"\n", target)
	case "badpng":
		must(os.WriteFile(shot, []byte("not a png"), 0o644))
	case "socks":
		fail(target, fmt.Sprintf("Network error: Network error: %s: error sending request for url (%s): client error (Connect): error connecting to socks proxy: SOCKS error: credentials not accepted", target, target))
	case "dns":
		fail(target, fmt.Sprintf("Network error: Network error: %s: error sending request for url (%s): client error (Connect): dns error: failed to lookup address information: Temporary failure in name resolution", target, target))
	case "via-proxy":
		if err := fetchVia(proxyURL, target); err != nil {
			fail(target, fmt.Sprintf("Network error: Network error: %s: error sending request for url (%s): client error (Connect): error connecting to socks proxy: SOCKS error: %v", target, target, err))
		}
		writePNG(shot)
	case "via-proxy-quiet":
		// A future obscura that words proxy errors differently.
		if err := fetchVia(proxyURL, target); err != nil {
			fail(target, "Network error: connect failed")
		}
		writePNG(shot)
	default:
		fmt.Fprintln(os.Stderr, "fake-obscura: unknown FAKE_MODE")
		os.Exit(2)
	}
}

func parse(args []string) (target, shot, proxyURL string) {
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "fetch":
		case "-s", "--proxy", "--wait-until", "--timeout":
			if i+1 < len(args) {
				if args[i] == "-s" {
					shot = args[i+1]
				}
				if args[i] == "--proxy" {
					proxyURL = args[i+1]
				}
			}
			i++
		default:
			if args[i] != "" && args[i][0] != '-' {
				target = args[i]
			}
		}
	}
	return target, shot, proxyURL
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
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := d.(proxy.ContextDialer).DialContext(ctx, "tcp", net.JoinHostPort(tu.Hostname(), port))
	if err != nil {
		return err
	}
	defer c.Close()
	fmt.Fprintf(c, "GET %s HTTP/1.0\r\nHost: %s\r\n\r\n", tu.RequestURI(), tu.Host)
	_, err = bufio.NewReader(c).ReadString('\n')
	return err
}

// writePNG writes a 1920x1080 RGBA page whose top-left 32x32 block is transparent,
// the shape obscura produces for a page without a background.
func writePNG(path string) {
	img := image.NewNRGBA(image.Rect(0, 0, 1920, 1080))
	for y := 0; y < 1080; y++ {
		for x := 0; x < 1920; x++ {
			if x >= 32 || y >= 32 {
				img.Set(x, y, color.NRGBA{R: 0x22, G: 0xaa, B: 0x66, A: 0xff})
			}
		}
	}
	f, err := os.Create(path)
	must(err)
	must(png.Encode(f, img))
	must(f.Close())
	fmt.Fprintf(os.Stderr, "Screenshot written: %s\n", path)
}

func fail(target, msg string) {
	fmt.Fprintf(os.Stderr, "Error: Failed to navigate to %s: %s\n", target, msg)
	os.Exit(1)
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "fake-obscura:", err)
		os.Exit(2)
	}
}
