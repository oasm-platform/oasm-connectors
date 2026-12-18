package main

import (
	"encoding/json"
	"fmt"
	"os"
)

// fake-naabu mimics `naabu -json -silent`: one JSON object per open port.
// Field names mirror real naabu v2.8.0 -json output.
func main() {
	if f := os.Getenv("FAKE_NAABU_ARGS_FILE"); f != "" {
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
		fmt.Fprintln(os.Stderr, "naabu: boom")
		os.Exit(2)
	case "unresolvable":
		fmt.Fprintln(os.Stderr, "[FTL] Could not run enumeration: no valid ipv4 or ipv6 targets were found")
		os.Exit(1)
	case "garbage":
		fmt.Println("not json at all")
		os.Exit(0)
	case "hang":
		fmt.Println(`{"host":"example.com","ip":"93.184.216.34","timestamp":"2026-12-15T15:36:22.1+09:00","port":80,"protocol":"tcp","tls":false}`)
		select {}
	}
	fmt.Println(`{"host":"example.com","ip":"93.184.216.34","timestamp":"2026-12-15T15:36:22.1+09:00","port":443,"protocol":"tcp","tls":false}`)
	fmt.Println(`{"host":"example.com","ip":"93.184.216.34","timestamp":"2026-12-15T15:36:22.2+09:00","port":80,"protocol":"tcp","tls":false}`)
}
