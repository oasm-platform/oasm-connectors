package main

import (
	"encoding/json"
	"fmt"
	"os"
)

// fake-subfinder mimics `subfinder -silent`: one name per line on stdout.
func main() {
	if f := os.Getenv("FAKE_SUBFINDER_ENV_FILE"); f != "" {
		raw, _ := json.Marshal(os.Environ())
		if err := os.WriteFile(f, raw, 0o644); err != nil {
			fmt.Fprintln(os.Stderr, "write env:", err)
			os.Exit(1)
		}
	}
	if f := os.Getenv("FAKE_SUBFINDER_ARGS_FILE"); f != "" {
		raw, _ := json.Marshal(os.Args[1:])
		if err := os.WriteFile(f, raw, 0o644); err != nil {
			fmt.Fprintln(os.Stderr, "write args:", err)
			os.Exit(1)
		}
	}
	if f := os.Getenv("FAKE_SUBFINDER_PC_DUMP"); f != "" {
		dump := map[string]any{"found": false}
		for i := 1; i+1 < len(os.Args); i++ {
			if os.Args[i] != "-pc" {
				continue
			}
			path := os.Args[i+1]
			st, statErr := os.Stat(path)
			data, readErr := os.ReadFile(path)
			dump = map[string]any{"found": true, "path": path, "content": string(data), "mode": 0}
			if statErr != nil {
				dump["error"] = statErr.Error()
			} else {
				dump["mode"] = int(st.Mode().Perm())
			}
			if readErr != nil {
				dump["error"] = readErr.Error()
			}
		}
		raw, _ := json.Marshal(dump)
		if err := os.WriteFile(f, raw, 0o644); err != nil {
			fmt.Fprintln(os.Stderr, "write pc dump:", err)
			os.Exit(1)
		}
	}
	switch os.Getenv("FAKE_MODE") {
	case "empty":
		os.Exit(0)
	case "subfail":
		fmt.Fprintln(os.Stderr, "subfinder: all sources failed")
		os.Exit(1)
	case "dnsxdie":
		// Far more than a pipe buffer, so a reader-less pipe blocks us.
		for i := 0; i < 20000; i++ {
			fmt.Printf("host-%d.example.com\n", i)
		}
		os.Exit(0)
	case "soaonly":
		fmt.Println("www.example.com")
		fmt.Println("dead.example.com")
		os.Exit(0)
	}
	fmt.Println("www.example.com")
	fmt.Println("mail.example.com")
	fmt.Println("example.com") // subfinder may echo the apex; must not duplicate
}
