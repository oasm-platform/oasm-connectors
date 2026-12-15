package main

import (
	"encoding/json"
	"fmt"
	"os"
)

// fake-subfinder mimics `subfinder -silent`: one name per line on stdout.
func main() {
	if f := os.Getenv("FAKE_SUBFINDER_ARGS_FILE"); f != "" {
		raw, _ := json.Marshal(os.Args[1:])
		if err := os.WriteFile(f, raw, 0o644); err != nil {
			fmt.Fprintln(os.Stderr, "write args:", err)
			os.Exit(1)
		}
	}
	switch os.Getenv("FAKE_MODE") {
	case "empty":
		os.Exit(0)
	case "subfail":
		fmt.Fprintln(os.Stderr, "subfinder: all sources failed")
		os.Exit(1)
	}
	fmt.Println("www.example.com")
	fmt.Println("mail.example.com")
	fmt.Println("example.com") // subfinder may echo the apex; must not duplicate
}
