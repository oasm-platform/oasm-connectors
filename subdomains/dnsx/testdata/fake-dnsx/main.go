package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"
)

// fake-dnsx mimics `dnsx -json -raw`: it reads names from stdin and prints one
// JSON record per resolved name. Shapes follow dnsx v1.3.1 output. FAKE_MODE
// selects the scenario the adapter tests exercise.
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
	case "hang":
		time.Sleep(30 * time.Second)
		os.Exit(0)
	case "empty":
		os.Exit(0)
	case "garbage":
		fmt.Println("not json at all")
		fmt.Println("{")
		os.Exit(0)
	}

	target := "app.example.com"
	if len(names) > 0 {
		target = names[0]
	}
	mode := os.Getenv("FAKE_MODE")
	parent := "example.com"
	if i := strings.Index(target, "."); i >= 0 {
		parent = target[i+1:]
	}

	type soa struct {
		Name    string `json:"name,omitempty"`
		NS      string `json:"ns,omitempty"`
		Mailbox string `json:"mailbox,omitempty"`
		Serial  int    `json:"serial,omitempty"`
	}
	type line struct {
		Host       string   `json:"host"`
		TTL        int      `json:"ttl,omitempty"`
		Resolver   []string `json:"resolver,omitempty"`
		A          []string `json:"a,omitempty"`
		AAAA       []string `json:"aaaa,omitempty"`
		CNAME      []string `json:"cname,omitempty"`
		MX         []string `json:"mx,omitempty"`
		NS         []string `json:"ns,omitempty"`
		TXT        []string `json:"txt,omitempty"`
		SOA        []soa    `json:"soa,omitempty"`
		Raw        string   `json:"raw,omitempty"`
		StatusCode string   `json:"status_code,omitempty"`
	}
	printLine := func(v line) {
		// Since v1.3.0 dnsx drops a name without any selected record, unless
		// -recon is set.
		empty := len(v.A)+len(v.AAAA)+len(v.CNAME)+len(v.MX)+len(v.NS)+len(v.TXT)+len(v.SOA) == 0
		if empty && !slices.Contains(os.Args, "-recon") {
			return
		}
		raw, _ := json.Marshal(v)
		fmt.Println(string(raw))
	}

	// rawBlock mirrors the first two lines of miekg/dns Msg.String() that
	// dnsx -raw concatenates once per response: the status line and the
	// question section (with dnsx's leading space before the qtype).
	rawBlock := func(status, qtype string) string {
		return fmt.Sprintf(";; opcode: QUERY, status: %s, id: 1\n;; flags: qr rd ra; QUERY: 1, ANSWER: 0, AUTHORITY: 0, ADDITIONAL: 0\n\n;; QUESTION SECTION:\n;%s.\tIN\t %s\n", status, target, qtype)
	}
	rawWith := func(statusFor func(qtype string) string) string {
		var b strings.Builder
		for _, qtype := range []string{"A", "AAAA", "CNAME", "MX", "NS", "SOA", "TXT"} {
			b.WriteString(rawBlock(statusFor(qtype), qtype))
		}
		return b.String()
	}

	if mode == "nxdomain" {
		printLine(line{
			Host:       target,
			Raw:        rawWith(func(string) string { return "NXDOMAIN" }),
			StatusCode: "NXDOMAIN",
		})
		return
	}
	if mode == "servfail" {
		printLine(line{
			Host:       target,
			Raw:        rawWith(func(string) string { return "SERVFAIL" }),
			StatusCode: "SERVFAIL",
		})
		return
	}
	if mode == "partial" {
		// A succeeds, NS fails; the overall status_code is only the last one.
		printLine(line{
			Host: target,
			A:    []string{"93.184.216.34"},
			Raw: rawWith(func(qtype string) string {
				if qtype == "NS" {
					return "SERVFAIL"
				}
				return "NOERROR"
			}),
			StatusCode: "SERVFAIL",
		})
		return
	}
	if mode == "partial-a" {
		// Only A fails; every other type answers, so there are no A records.
		printLine(line{
			Host: target,
			Raw: rawWith(func(qtype string) string {
				if qtype == "A" {
					return "SERVFAIL"
				}
				return "NOERROR"
			}),
			StatusCode: "NOERROR",
		})
		return
	}
	if mode == "nodata" {
		// A host that exists (NOERROR) but has no record of any type.
		printLine(line{
			Host:       target,
			Raw:        rawWith(func(string) string { return "NOERROR" }),
			StatusCode: "NOERROR",
		})
		return
	}
	if mode == "soaonly" {
		// The same, with only an SOA that belongs to another name.
		printLine(line{
			Host: target,
			SOA: []soa{{
				Name: parent, NS: "ns1.example.com", Mailbox: "hostmaster.example.com", Serial: 1,
			}},
			Raw:        rawWith(func(string) string { return "NOERROR" }),
			StatusCode: "NOERROR",
		})
		return
	}
	if mode == "inconsistent" {
		// One type says the name does not exist while the others answer.
		printLine(line{
			Host: target,
			A:    []string{"93.184.216.34"},
			Raw: rawWith(func(qtype string) string {
				if qtype == "A" {
					return "NXDOMAIN"
				}
				return "NOERROR"
			}),
			StatusCode: "NOERROR",
		})
		return
	}

	if mode == "dangling-cname" || mode == "dangling-cname-nxdomain" {
		// The host is a CNAME to a name that does not exist. Following the
		// alias yields NXDOMAIN; asking for the CNAME itself yields NOERROR,
		// though some resolvers answer NXDOMAIN there too.
		printLine(line{
			Host:  target,
			CNAME: []string{"gone.example.invalid"},
			// Must not be reported: only the CNAME chain is kept.
			NS: []string{"ns1.example.com"},
			Raw: rawWith(func(qtype string) string {
				if qtype == "CNAME" && mode == "dangling-cname" {
					return "NOERROR"
				}
				return "NXDOMAIN"
			}),
			StatusCode: "NXDOMAIN",
		})
		return
	}

	// Default: all seven types answer NOERROR with the full record set.
	// Noise around the answer must never become findings: unrelated and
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
		printLine(line{
			Host:     strings.ToUpper(n) + ".",
			TTL:      300,
			Resolver: []string{"127.0.0.1:5353"},
			A:        []string{"93.184.216.34", "93.184.216.34"},
			AAAA:     []string{"2606:2800:21f:cb07:6820:80da:af6b:8b2c"},
			CNAME:    []string{"example.com"},
			MX:       []string{"mail.example.com"},
			SOA: []soa{
				{Name: target, NS: "ns1.example.com", Mailbox: "hostmaster.example.com", Serial: 1},
				{Name: target, NS: "ns2.example.com", Mailbox: "hostmaster.example.com", Serial: 2},
			},
			NS:         []string{"ns1.example.com", "ns2.example.com"},
			TXT:        []string{"v=spf1 -all"},
			Raw:        rawWith(func(string) string { return "NOERROR" }),
			StatusCode: "NOERROR",
		})
	}
	fmt.Println(`{"host":"another.example.net","aaaa":["2001:db8::1"],"status_code":"NOERROR"}`)
}
