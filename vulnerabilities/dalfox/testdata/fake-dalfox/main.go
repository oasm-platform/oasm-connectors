// Command fake-dalfox is a test double for dalfox: it records the argv and
// environment the adapter passed and prints canned JSONL per FAKE_MODE, so
// adapter tests need neither dalfox nor a network.
//
// Fixtures in fixtures/ are real dalfox 3.3.0 output (the R line is built from
// the documented shape: dalfox only grades a reflection R when it cannot place
// it, which a small local target rarely reproduces).
package main

import (
	"embed"
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"time"
)

//go:embed fixtures/*.jsonl
var fixtures embed.FS

func fixture(name string) string {
	b, err := fixtures.ReadFile("fixtures/" + name + ".jsonl")
	if err != nil {
		fmt.Fprintln(os.Stderr, "fixture:", err)
		os.Exit(3)
	}
	return string(b)
}

func main() {
	args := os.Args[1:]
	record(args)

	switch os.Getenv("FAKE_MODE") {
	case "vulnerable":
		fmt.Print(fixture("vulnerable"))
		os.Exit(1)
	case "clean":
		fmt.Print(fixture("clean"))
	case "skipped":
		fmt.Fprintln(os.Stderr, "WRN target skipped: connection failed")
		fmt.Print(fixture("skipped"))
		os.Exit(2)
	case "incomplete":
		fmt.Print(fixture("incomplete"))
		os.Exit(2)
	case "incomplete-exit0":
		fmt.Print(fixture("incomplete"))
	case "incomplete-with-findings":
		// A run cut short after it already found something.
		lines := strings.SplitAfter(fixture("vulnerable"), "\n")
		meta := strings.Replace(lines[0], `"incomplete":false`, `"incomplete":true`, 1)
		fmt.Print(meta + lines[1])
		os.Exit(2)
	case "startup-error":
		fmt.Fprintln(os.Stderr, "error: invalid value 'Cookie: session=SECRET1' for '--cookies'")
		fmt.Fprintln(os.Stderr, "Authorization: Bearer SECRET2")
		fmt.Fprintln(os.Stderr, "proxy http://tok:SECRET3@worker:26277 refused")
		os.Exit(2)
	case "no-meta-exit0":
		// stdout that is not a dalfox report at all.
	case "malformed-line":
		lines := strings.SplitAfter(fixture("vulnerable"), "\n")
		fmt.Print(lines[0])
		fmt.Println(`{"type":"V", "evidence":"Authorization: Bearer SECRET5`)
		fmt.Println(`["not","an","object"]`)
		fmt.Print(lines[1])
		os.Exit(1)
	case "malformed-meta":
		fmt.Println(`{"meta": nope}`)
		os.Exit(1)
	case "hang":
		time.Sleep(60 * time.Second)
	case "many":
		lines := strings.SplitAfter(fixture("vulnerable"), "\n")
		fmt.Print(lines[0])
		for i := 0; ; i++ {
			fmt.Print(strings.ReplaceAll(lines[1], `"param":"q"`, fmt.Sprintf(`"param":"p%d"`, i)))
			time.Sleep(time.Millisecond)
		}
	case "stubborn-many":
		// Ignores SIGINT and keeps writing: only the kill after WaitDelay
		// stops it. Proves the post-cap drain cannot hang the adapter.
		signal.Ignore(os.Interrupt)
		lines := strings.SplitAfter(fixture("vulnerable"), "\n")
		fmt.Print(lines[0])
		for i := 0; ; i++ {
			fmt.Print(strings.ReplaceAll(lines[1], `"param":"q"`, fmt.Sprintf(`"param":"p%d"`, i)))
			time.Sleep(time.Millisecond)
		}
	case "huge-line":
		lines := strings.SplitAfter(fixture("vulnerable"), "\n")
		fmt.Print(lines[0])
		fmt.Println(`{"type":"V","evidence":"` + strings.Repeat("a", 5<<20) + `"}`)
		os.Exit(1)
	case "crash":
		fmt.Fprintln(os.Stderr, "thread 'main' panicked at src/main.rs:1:1")
		os.Exit(101)
	case "crash-after-findings":
		lines := strings.SplitAfter(fixture("vulnerable"), "\n")
		fmt.Print(lines[0] + lines[1])
		fmt.Fprintln(os.Stderr, "request failed: Cookie: session=SECRET4 via http://SECRET6@worker:26277")
		os.Exit(101)
	default:
		fmt.Fprintln(os.Stderr, "fake-dalfox: unknown FAKE_MODE", os.Getenv("FAKE_MODE"))
		os.Exit(3)
	}
}

// record writes the argv, selected environment and the custom payload file
// content to the paths the test named, for assertions.
func record(args []string) {
	if p := os.Getenv("FAKE_ARGS_FILE"); p != "" {
		raw, _ := json.Marshal(args)
		_ = os.WriteFile(p, raw, 0o644)
	}
	if p := os.Getenv("FAKE_ENV_FILE"); p != "" {
		env := map[string]string{
			"XDG_CONFIG_HOME": os.Getenv("XDG_CONFIG_HOME"),
			"HOME":            os.Getenv("HOME"),
			"NO_COLOR":        os.Getenv("NO_COLOR"),
			"WORKER_TOKEN":    os.Getenv("WORKER_TOKEN"),
			"HTTP_PROXY":      os.Getenv("HTTP_PROXY"),
			"HTTPS_PROXY":     os.Getenv("HTTPS_PROXY"),
			"PATH":            os.Getenv("PATH"),
		}
		for i, a := range args {
			if a == "--config" && i+1 < len(args) {
				b, _ := os.ReadFile(args[i+1])
				env["CONFIG_BODY"] = string(b)
			}
		}
		raw, _ := json.Marshal(env)
		_ = os.WriteFile(p, raw, 0o644)
	}
	if p := os.Getenv("FAKE_PAYLOAD_COPY"); p != "" {
		for i, a := range args {
			if a == "--custom-payload" && i+1 < len(args) {
				if b, err := os.ReadFile(args[i+1]); err == nil {
					_ = os.WriteFile(p, b, 0o644)
				}
			}
		}
	}
}
