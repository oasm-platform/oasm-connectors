package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"sync"

	"github.com/oasm-platform/oasm-connectors/sdk/connector"
	"github.com/oasm-platform/oasm-connectors/sdk/dnsforward"
	httphelper "github.com/oasm-platform/oasm-connectors/sdk/http"
	"github.com/oasm-platform/oasm-connectors/sdk/socks5"
	"github.com/projectdiscovery/fastdialer/fastdialer"
	netproxy "golang.org/x/net/proxy"
)

// egressProxy returns the worker proxy to hand to nuclei: ALL_PROXY (SOCKS5),
// else the HTTP one. nuclei tunnels network, ssl, dns, javascript and websocket
// templates only over SOCKS; an HTTP proxy carries just the http ones.
// nuclei rejects the socks5h scheme.
func egressProxy() (proxy string, socks bool, err error) {
	raw := os.Getenv("ALL_PROXY")
	if raw == "" {
		return httphelper.ProxyOrEnv(""), false, nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "socks5" && u.Scheme != "socks5h") {
		return "", false, errors.New("fatal: nuclei: ALL_PROXY must be a socks5 or socks5h proxy URL")
	}
	u.Scheme = "socks5"
	return u.String(), true, nil
}

// viaSOCKS dials everything through the SOCKS proxy but the proxy itself:
// nuclei uses one dialer for both.
type viaSOCKS struct {
	proxyAddr string // ip:port
	socks     netproxy.ContextDialer
}

func (d viaSOCKS) Dial(network, addr string) (net.Conn, error) {
	if addr == d.proxyAddr {
		return net.DialTimeout(network, addr, fastdialer.DefaultOptions.DialerTimeout)
	}
	// fastdialer gives up after the same time but leaves the dial running.
	ctx, cancel := context.WithTimeout(context.Background(), fastdialer.DefaultOptions.DialerTimeout)
	defer cancel()
	return d.socks.DialContext(ctx, network, addr)
}

// socksDialer checks that the proxy accepts a session and returns the dialer and the
// proxy URL with its host resolved: nuclei would ask the DNS forwarder, which
// does not know internal names.
func socksDialer(ctx context.Context, proxy string) (netproxy.Dialer, string, error) {
	u, err := url.Parse(proxy)
	if err != nil {
		return nil, "", errors.New("fatal: nuclei: ALL_PROXY must be a socks5 or socks5h proxy URL")
	}
	if u.Host, err = socks5.Check(ctx, proxy); err != nil {
		return nil, "", fmt.Errorf("retryable: nuclei: worker proxy: %w", err)
	}
	dialer, err := netproxy.FromURL(u, &net.Dialer{Timeout: fastdialer.DefaultOptions.DialerTimeout})
	if err != nil {
		return nil, "", fmt.Errorf("fatal: nuclei: worker proxy: %w", err)
	}
	socks, ok := dialer.(netproxy.ContextDialer)
	if !ok {
		return nil, "", errors.New("fatal: nuclei: the worker proxy's dialer has no DialContext")
	}
	return viaSOCKS{proxyAddr: u.Host, socks: socks}, u.String(), nil
}

// dnsForwarder is started once and kept for the life of the process: nuclei
// caches a DNS client with its address across the executions of a warm container.
var dnsForwarder struct {
	sync.Mutex
	addr  string
	stats dnsforward.Stats
}

// localResolver returns the address of the DNS forwarder. nuclei resolves names
// itself even behind a SOCKS proxy, and the container has no DNS of its own.
// The stats cover the lookups from this call on.
func localResolver() (string, error) {
	dnsForwarder.Lock()
	defer dnsForwarder.Unlock()
	if dnsForwarder.addr == "" {
		addr, err := dnsforward.Start(context.Background(), dnsforward.Config{Listen: "127.0.0.1:0", Stats: &dnsForwarder.stats})
		if err != nil {
			return "", fmt.Errorf("retryable: nuclei: start dns forwarder: %w", err)
		}
		dnsForwarder.addr = addr
	}
	dnsForwarder.stats.Reset()
	return dnsForwarder.addr, nil
}

// dnsTemplateResolvers returns the resolvers for dns templates, which nuclei
// queries over TCP through the SOCKS proxy, so the local forwarder is out of
// reach for them. Nil keeps nuclei's public defaults (1.1.1.1, 8.8.8.8, ...).
func dnsTemplateResolvers() []string {
	return strings.FieldsFunc(os.Getenv("OASM_DNS_RESOLVERS"), func(r rune) bool { return r == ',' || r == ' ' })
}

// targetIP returns the address the dialer used for host, "" if unknown.
func targetIP(d *fastdialer.Dialer, host string) string {
	data, err := d.GetDNSData(connector.HostOnly(host))
	if err != nil {
		return ""
	}
	if ips := append(data.A[:len(data.A):len(data.A)], data.AAAA...); len(ips) > 0 {
		return ips[0]
	}
	return ""
}
