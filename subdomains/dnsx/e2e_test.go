//go:build e2e

// End-to-end tests against a real dnsx binary and a local DNS server. The fake
// cannot tell whether dnsx still prints names without records, so run these on
// every dnsx bump:
//
//	DNSX_E2E=1 go test -tags e2e -run E2E ./...
package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"os"
	"os/exec"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/oasm-platform/oasm-connectors/sdk/connector"
	"golang.org/x/net/dns/dnsmessage"
)

const (
	noError  = dnsmessage.RCodeSuccess
	nxDomain = dnsmessage.RCodeNameError
	servFail = dnsmessage.RCodeServerFailure
)

func dnsName(s string) dnsmessage.Name { return dnsmessage.MustNewName(s) }

// dnsZone answers like a recursive resolver: a CNAME comes with every type, and
// a negative answer carries the parent's SOA in the authority section.
func dnsZone(name string, qtype dnsmessage.Type) (dnsmessage.RCode, []dnsmessage.Resource) {
	rr := func(owner string, body dnsmessage.ResourceBody) dnsmessage.Resource {
		return dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: dnsName(owner), Class: dnsmessage.ClassINET, TTL: 60}, Body: body}
	}
	full := func(owner string) []dnsmessage.Resource {
		switch qtype {
		case dnsmessage.TypeA:
			return []dnsmessage.Resource{rr(owner, &dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}})}
		case dnsmessage.TypeMX:
			return []dnsmessage.Resource{rr(owner, &dnsmessage.MXResource{Pref: 1, MX: dnsName("mx.zone.test.")})}
		case dnsmessage.TypeNS:
			return []dnsmessage.Resource{rr(owner, &dnsmessage.NSResource{NS: dnsName("ns.zone.test.")})}
		case dnsmessage.TypeTXT:
			return []dnsmessage.Resource{rr(owner, &dnsmessage.TXTResource{TXT: []string{"v=spf1 -all"}})}
		case dnsmessage.TypeSOA:
			return []dnsmessage.Resource{rr(owner, &dnsmessage.SOAResource{NS: dnsName("ns.zone.test."), MBox: dnsName("host.zone.test.")})}
		}
		return nil
	}
	switch name {
	case "zone.test.":
		return noError, full(name)
	case "alias.zone.test.":
		cname := rr(name, &dnsmessage.CNAMEResource{CNAME: dnsName("zone.test.")})
		if qtype == dnsmessage.TypeCNAME {
			return noError, []dnsmessage.Resource{cname}
		}
		return noError, append([]dnsmessage.Resource{cname}, full("zone.test.")...)
	case "dangling.zone.test.":
		cname := []dnsmessage.Resource{rr(name, &dnsmessage.CNAMEResource{CNAME: dnsName("gone.zone.test.")})}
		if qtype == dnsmessage.TypeCNAME {
			return noError, cname
		}
		return nxDomain, cname
	case "nodata.zone.test.":
		return noError, nil
	case "servfail.zone.test.":
		return servFail, nil
	case "partial.zone.test.":
		if qtype == dnsmessage.TypeMX {
			return servFail, nil
		}
		return noError, full(name)
	}
	return nxDomain, nil
}

// startDNS serves dnsZone over TCP, as the forwarder asks its resolvers, and
// returns the question types it was asked.
func startDNS(t *testing.T) (addr string, asked func() []string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var mu sync.Mutex
	var types []string
	serve := func(c net.Conn) {
		defer c.Close()
		for {
			var size [2]byte
			if _, err := io.ReadFull(c, size[:]); err != nil {
				return
			}
			query := make([]byte, binary.BigEndian.Uint16(size[:]))
			if _, err := io.ReadFull(c, query); err != nil {
				return
			}
			var m dnsmessage.Message
			if err := m.Unpack(query); err != nil || len(m.Questions) != 1 {
				t.Errorf("bad query: %v", err)
				return
			}
			q := m.Questions[0]
			mu.Lock()
			types = append(types, strings.TrimPrefix(q.Type.String(), "Type"))
			mu.Unlock()
			m.Response, m.RecursionAvailable, m.Additionals = true, true, nil
			m.RCode, m.Answers = dnsZone(strings.ToLower(q.Name.String()), q.Type)
			if len(m.Answers) == 0 && m.RCode != servFail {
				m.Authorities = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: dnsName("zone.test."), Class: dnsmessage.ClassINET, TTL: 60},
					Body:   &dnsmessage.SOAResource{NS: dnsName("ns.zone.test."), MBox: dnsName("host.zone.test.")},
				}}
			}
			resp, err := m.Pack()
			if err != nil {
				t.Errorf("pack: %v", err)
				return
			}
			if _, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(resp))), resp...)); err != nil {
				return
			}
		}
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serve(c)
		}
	}()
	return ln.Addr().String(), func() []string {
		mu.Lock()
		defer mu.Unlock()
		out := slices.Clone(types)
		slices.Sort(out)
		return slices.Compact(out)
	}
}

func TestE2ERealDnsx(t *testing.T) {
	if os.Getenv("DNSX_E2E") == "" {
		t.Skip("set DNSX_E2E=1 to run against a real dnsx")
	}
	bin := os.Getenv("DNSX_BIN")
	if bin == "" {
		bin = "dnsx"
	}
	if _, err := exec.LookPath(bin); err != nil {
		t.Fatalf("dnsx not found: %v", err)
	}
	apex := map[string][]string{
		"A": {"192.0.2.1"}, "MX": {"mx.zone.test"}, "NS": {"ns.zone.test"},
		"SOA": {"ns.zone.test", "host.zone.test"}, "TXT": {"v=spf1 -all"},
	}
	alias := map[string][]string{
		"A": {"192.0.2.1"}, "CNAME": {"zone.test"}, "MX": {"mx.zone.test"},
		"NS": {"ns.zone.test"}, "TXT": {"v=spf1 -all"},
	}
	cases := []struct {
		target  string
		want    item
		wantErr string
	}{
		{target: "zone.test", want: item{DNSRecords: apex}},
		{target: "alias.zone.test", want: item{DNSRecords: alias}},
		{target: "gone.zone.test", want: item{DNSRecords: map[string][]string{}, Negative: true}},
		{target: "dangling.zone.test", want: item{DNSRecords: map[string][]string{"CNAME": {"gone.zone.test"}}}},
		{target: "nodata.zone.test", wantErr: "no usable DNS records"},
		{target: "servfail.zone.test", wantErr: "DNS lookup failed"},
		{target: "partial.zone.test", wantErr: "MX (SERVFAIL"},
	}
	for _, tc := range cases {
		t.Run(tc.target, func(t *testing.T) {
			addr, asked := startDNS(t)
			t.Setenv("OASM_DNS_RESOLVERS", addr)
			t.Setenv("ALL_PROXY", "")
			forwarderListen = "127.0.0.1:0"
			t.Cleanup(func() { forwarderListen = "127.0.0.1:5353" })
			out := make(chan connector.Finding, 8)
			err := Adapter{}.Execute(context.Background(), map[string]any{"target": tc.target}, out)
			close(out)

			want := slices.Clone(queriedTypes)
			slices.Sort(want)
			if got := asked(); !slices.Equal(got, want) {
				t.Errorf("dnsx asked for %v, want %v", got, want)
			}
			if tc.wantErr != "" {
				if err == nil || !strings.HasPrefix(err.Error(), "retryable:") || !strings.Contains(err.Error(), tc.wantErr) || len(out) != 0 {
					t.Fatalf("err = %v with %d finding(s), want only a retryable %q", err, len(out), tc.wantErr)
				}
				return
			}
			if err != nil || len(out) != 1 {
				t.Fatalf("err = %v with %d finding(s), want one finding", err, len(out))
			}
			var got item
			if err := json.Unmarshal([]byte((<-out).Data), &got); err != nil {
				t.Fatal(err)
			}
			tc.want.Value = tc.target
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("item:\n got %+v\nwant %+v", got, tc.want)
			}
		})
	}
}
