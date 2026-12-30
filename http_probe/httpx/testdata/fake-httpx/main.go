package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

// fake-httpx mimics `httpx -json -silent`: one JSON object per line on stdout.
// Field names mirror real httpx v1.13.1 -json output.
func main() {
	if f := os.Getenv("FAKE_HTTPX_ENV_FILE"); f != "" {
		raw, _ := json.Marshal(os.Environ())
		if err := os.WriteFile(f, raw, 0o644); err != nil {
			fmt.Fprintln(os.Stderr, "write env:", err)
			os.Exit(1)
		}
	}
	if f := os.Getenv("FAKE_HTTPX_ARGS_FILE"); f != "" {
		raw, _ := json.Marshal(os.Args[1:])
		if err := os.WriteFile(f, raw, 0o644); err != nil {
			fmt.Fprintln(os.Stderr, "write args:", err)
			os.Exit(1)
		}
	}
	switch os.Getenv("FAKE_MODE") {
	case "empty":
		os.Exit(0)
	case "fail":
		fmt.Fprintln(os.Stderr, "httpx: boom")
		os.Exit(2)
	case "garbage":
		fmt.Println("not json at all")
		os.Exit(0)
	case "multi":
		fmt.Println(`{"url":"https://example.com:443","input":"example.com:443","host":"example.com","host_ip":"93.184.216.34","status_code":200,"failed":false}`)
		fmt.Println(`{"url":"https://example.com:443/login","input":"example.com:443","host":"example.com","a":["93.184.216.34"],"status_code":302,"failed":false}`)
		os.Exit(0)
	case "failed":
		fmt.Println(`{"url":"https://example.com:8443","input":"example.com:8443","error":"connection refused","status_code":0,"failed":true}`)
		os.Exit(0)
	case "nourl":
		fmt.Println(`{"input":"example.com:8443","failed":true}`)
		os.Exit(0)
	case "huge":
		big := strings.Repeat("é", 400<<10) // 800 KiB, multi-byte so a cut must land on a rune boundary
		line, _ := json.Marshal(map[string]any{
			"url": "https://example.com:443", "input": "example.com:443", "host": "example.com",
			"status_code": 200, "failed": false, "body": big, "raw_header": "HTTP/1.1 200 OK\r\n\r\n",
			"content_length": 12345678901234567,
		})
		fmt.Println(string(line))
		os.Exit(0)
	case "hang":
		fmt.Println(`{"url":"https://example.com:443","input":"example.com:443","failed":false}`)
		select {}
	}
	fmt.Println(`{"timestamp":"2026-12-15T15:36:22+09:00","port":"443","url":"https://example.com:443","input":"example.com:443","title":"Example Domain","scheme":"https","webserver":"ECS","content_type":"text/html","method":"GET","host":"example.com","host_ip":"93.184.216.34","path":"/","a":["93.184.216.34"],"tech":["Python:3.15.2","SimpleHTTP"],"status_code":200,"content_length":1256,"failed":false}`)
}
