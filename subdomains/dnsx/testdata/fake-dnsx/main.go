package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

// fake-dnsx mimics `dnsx -json`: it reads names from stdin and prints one JSON
// record per resolvable name. Shapes follow dnsx v1.2.3 output. FAKE_MODE
// selects the scenario the adapter tests exercise.
func main() {
	if f := os.Getenv("FAKE_DNSX_ARGS_FILE"); f != "" {
		raw, _ := json.Marshal(os.Args[1:])
		if err := os.WriteFile(f, raw, 0o644); err != nil {
			fmt.Fprintln(os.Stderr, "write args:", err)
			os.Exit(1)
		}
	}

	var names []string
	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
		if n := strings.TrimSpace(sc.Text()); n != "" {
			names = append(names, n)
		}
	}
	if f := os.Getenv("FAKE_DNSX_STDIN_FILE"); f != "" {
		_ = os.WriteFile(f, []byte(strings.Join(names, "\n")+"\n"), 0o644)
	}

	switch os.Getenv("FAKE_MODE") {
	case "fail":
		fmt.Fprintln(os.Stderr, "dnsx: boom")
		os.Exit(1)
	case "empty":
		os.Exit(0)
	case "garbage":
		fmt.Println("not json at all")
		fmt.Println("{")
		os.Exit(0)
	case "nxdomain":
		// dnsx reports the parent zone's SOA on NXDOMAIN; it is not the host's
		// record set, so the adapter must not emit a finding.
		fmt.Println(`{"host":"app.example.com","soa":[{"name":"example.com","ns":"ns1.example.com","mailbox":"hostmaster.example.com","serial":1}],"status_code":"NXDOMAIN"}`)
		os.Exit(0)
	}

	target := "app.example.com"
	if len(names) > 0 {
		target = names[0]
	}

	// Noise around the answer that must never become findings: unrelated and
	// lookalike hosts, a malformed line, and a JSON object without a host.
	fmt.Println(`{"host":"other.example.com","a":["198.51.100.7"],"status_code":"NOERROR"}`)
	fmt.Println(`{"host":"app.example.com.evil.test","a":["198.51.100.8"],"status_code":"NOERROR"}`)
	fmt.Println("not json at all")
	fmt.Println(`{}`)

	for _, n := range names {
		if n != target {
			continue
		}
		// Echo the queried name with different case and a root dot: the
		// adapter must still emit the lowercase target without the dot.
		// "a" is duplicated to prove record values are de-duplicated.
		fmt.Printf(`{"host":%q,"ttl":300,"resolver":["127.0.0.1:5353"],"a":["93.184.216.34","93.184.216.34"],"aaaa":["2606:2800:21f:cb07:6820:80da:af6b:8b2c"],"cname":["example.com"],"mx":["mail.example.com"],"soa":[{"name":%q,"ns":"ns1.example.com","mailbox":"hostmaster.example.com","serial":1},{"name":%q,"ns":"ns2.example.com","mailbox":"hostmaster.example.com","serial":2}],"ns":["ns1.example.com","ns2.example.com"],"txt":["v=spf1 -all"],"status_code":"NOERROR","timestamp":"2026-12-15T15:21:35+09:00"}`+"\n", strings.ToUpper(n)+".", target, target)
	}
	fmt.Println(`{"host":"another.example.net","aaaa":["2001:db8::1"],"status_code":"NOERROR"}`)
}
