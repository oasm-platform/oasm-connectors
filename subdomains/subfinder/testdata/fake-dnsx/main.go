package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"strings"
)

// fake-dnsx mimics `dnsx -json`: reads names from stdin and prints one JSON
// record per resolvable name. Shapes copied from real dnsx v1.2.3 output.
func main() {
	if f := os.Getenv("FAKE_DNSX_ENV_FILE"); f != "" {
		raw, _ := json.Marshal(os.Environ())
		if err := os.WriteFile(f, raw, 0o644); err != nil {
			fmt.Fprintln(os.Stderr, "write env:", err)
			os.Exit(1)
		}
	}
	if f := os.Getenv("FAKE_DNSX_ARGS_FILE"); f != "" {
		raw, _ := json.Marshal(os.Args[1:])
		if err := os.WriteFile(f, raw, 0o644); err != nil {
			fmt.Fprintln(os.Stderr, "write args:", err)
			os.Exit(1)
		}
	}
	if os.Getenv("FAKE_MODE") == "dnsxdie" {
		fmt.Fprintln(os.Stderr, "dnsx: died")
		os.Exit(1)
	}
	var names []string
	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
		if n := strings.TrimSpace(sc.Text()); n != "" {
			names = append(names, n)
		}
	}
	if f := os.Getenv("FAKE_DNSX_STDIN_FILE"); f != "" {
		_ = os.WriteFile(f, []byte(strings.Join(names, "\n")), 0o644)
	}
	switch os.Getenv("FAKE_MODE") {
	case "empty", "subfail":
		os.Exit(0)
	case "dnsxfail":
		fmt.Fprintln(os.Stderr, "dnsx: boom")
		os.Exit(1)
	case "garbage":
		fmt.Println("not json at all")
		os.Exit(0)
	case "query":
		queryNames(names)
		os.Exit(0)
	}
	soaOnly := os.Getenv("FAKE_MODE") == "soaonly"
	for _, n := range names {
		if soaOnly && n != "www.example.com" {
			fmt.Printf(`{"host":%q,"soa":[{"name":"example.com","ns":"ns1.example.com","mailbox":"h.example.com"}],"status_code":"NOERROR"}`+"\n", n)
			continue
		}
		switch n {
		case "example.com":
			fmt.Println(`{"host":"example.com","ttl":300,"resolver":["127.0.0.1:5353"],"a":["93.184.216.34"],"aaaa":["2606:2800:21f:cb07:6820:80da:af6b:8b2c"],"mx":["mail.example.com"],"soa":[{"name":"example.com","ns":"ns1.example.com","mailbox":"hostmaster.example.com","serial":1,"refresh":7200,"retry":900,"expire":1209600,"minttl":86400},{"name":"example.com","ns":"ns2.example.com","mailbox":"hostmaster.example.com","serial":1,"refresh":7200,"retry":900,"expire":1209600,"minttl":86400}],"ns":["ns1.example.com","ns2.example.com"],"txt":["v=spf1 -all"],"status_code":"NOERROR","timestamp":"2026-12-15T15:21:35+09:00"}`)
		case "www.example.com":
			fmt.Println(`{"host":"www.example.com","ttl":3555,"resolver":["127.0.0.1:5353"],"a":["93.184.216.34"],"cname":["example.com"],"status_code":"NOERROR","timestamp":"2026-12-15T15:21:36+09:00"}`)
		default:
			// Unresolvable name: dnsx -json still prints a record, with no data.
			fmt.Printf(`{"host":%q,"resolver":["127.0.0.1:5353"],"status_code":"NXDOMAIN","timestamp":"2026-12-15T15:21:37+09:00"}`+"\n", n)
		}
	}
}

// queryNames really asks the -r resolver. Like dnsx, it prints a record for a
// name that does not exist and nothing at all when the lookup fails.
func queryNames(names []string) {
	server := os.Args[slices.Index(os.Args, "-r")+1]
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, server)
	}}
	for _, n := range names {
		_, err := r.LookupHost(context.Background(), n+".")
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			fmt.Printf(`{"host":%q,"status_code":"NXDOMAIN"}`+"\n", n)
		}
	}
}
