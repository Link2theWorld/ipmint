// SPDX-License-Identifier: GPL-3.0-or-later

// Package netutil builds the dialers and HTTP clients used by every probe:
// address-family forcing, interface binding, and HTTP/HTTPS/SOCKS5 proxying.
package netutil

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"golang.org/x/net/proxy"
)

// Address families.
const (
	FamilyAny = 0
	FamilyV4  = 4
	FamilyV6  = 6
)

// ErrRawTCPViaHTTPProxy is returned when a raw TCP connection is requested
// while an HTTP(S) proxy is configured; only SOCKS5 can carry arbitrary TCP.
var ErrRawTCPViaHTTPProxy = errors.New("raw TCP needs a socks5 proxy")

// NoAddressError reports that a host has no address of the forced family.
type NoAddressError struct {
	Host   string
	Family int
}

func (e *NoAddressError) Error() string {
	return fmt.Sprintf("no IPv%d address for %s", e.Family, e.Host)
}

// Options configures a Net.
type Options struct {
	Family    int           // FamilyAny, FamilyV4 or FamilyV6
	Proxy     *url.URL      // nil = direct
	Interface string        // "" = OS default
	Timeout   time.Duration // connect / handshake timeout
}

// Net is a configured outbound network path.
type Net struct {
	opts   Options
	iface  *net.Interface
	src4   net.IP
	src6   net.IP
	socks  proxy.ContextDialer
	client *http.Client
}

// ParseProxy validates a proxy URL given on the command line.
func ParseProxy(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	if !strings.Contains(raw, "://") {
		return nil, fmt.Errorf("proxy %q: missing scheme (http://, https:// or socks5://)", raw)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("proxy: %w", err)
	}
	switch u.Scheme {
	case "http", "https", "socks5", "socks5h":
	default:
		return nil, fmt.Errorf("proxy: unsupported scheme %q (use http, https or socks5)", u.Scheme)
	}
	if u.Hostname() == "" {
		return nil, errors.New("proxy: missing host")
	}
	if u.Port() == "" {
		port := map[string]string{"http": "80", "https": "443", "socks5": "1080", "socks5h": "1080"}[u.Scheme]
		u.Host = net.JoinHostPort(u.Hostname(), port)
	}
	return u, nil
}

// New builds a Net from opts.
func New(opts Options) (*Net, error) {
	if opts.Timeout <= 0 {
		opts.Timeout = 8 * time.Second
	}
	n := &Net{opts: opts}

	if opts.Interface != "" {
		ifi, err := net.InterfaceByName(opts.Interface)
		if err != nil {
			return nil, fmt.Errorf("interface %q: %w", opts.Interface, err)
		}
		n.iface = ifi
		n.src4, n.src6 = interfaceAddrs(ifi)
		if n.src4 == nil && n.src6 == nil {
			return nil, fmt.Errorf("interface %q has no usable IP address", opts.Interface)
		}
	}

	tr := &http.Transport{
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   opts.Timeout,
		ResponseHeaderTimeout: opts.Timeout,
		ExpectContinueTimeout: time.Second,
		MaxIdleConnsPerHost:   4,
		IdleConnTimeout:       30 * time.Second,
	}

	switch {
	case opts.Proxy == nil:
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			return n.dialDirect(ctx, network, addr, opts.Family)
		}
	case strings.HasPrefix(opts.Proxy.Scheme, "socks5"):
		var auth *proxy.Auth
		if u := opts.Proxy.User; u != nil {
			pw, _ := u.Password()
			auth = &proxy.Auth{User: u.Username(), Password: pw}
		}
		d, err := proxy.SOCKS5("tcp", opts.Proxy.Host, auth, forwardDialer{n})
		if err != nil {
			return nil, fmt.Errorf("proxy: %w", err)
		}
		cd, ok := d.(proxy.ContextDialer)
		if !ok {
			return nil, errors.New("proxy: socks5 dialer lacks context support")
		}
		n.socks = cd
		// Host names are handed to the proxy unresolved (remote DNS).
		tr.DialContext = cd.DialContext
	default: // http, https
		tr.Proxy = http.ProxyURL(opts.Proxy)
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			return n.dialDirect(ctx, network, addr, FamilyAny)
		}
	}

	n.client = &http.Client{
		Transport: tr,
		CheckRedirect: func(_ *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("too many redirects")
			}
			return nil
		},
	}
	return n, nil
}

// Options returns the options the Net was built with.
func (n *Net) Options() Options { return n.opts }

// HTTPClient returns the shared HTTP client. Deadlines come from the request
// context, so the client itself carries no global timeout.
func (n *Net) HTTPClient() *http.Client { return n.client }

// CanDialRaw reports whether DialContext can open arbitrary TCP connections.
func (n *Net) CanDialRaw() bool {
	return n.opts.Proxy == nil || n.socks != nil
}

// DialContext opens a raw TCP connection, directly or through SOCKS5.
func (n *Net) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if n.opts.Proxy == nil {
		return n.dialDirect(ctx, network, addr, n.opts.Family)
	}
	if n.socks != nil {
		return n.socks.DialContext(ctx, network, addr)
	}
	return nil, ErrRawTCPViaHTTPProxy
}

// forwardDialer carries the connection to the proxy itself. The address
// family of the final destination is decided by the proxy, so no family is
// forced here.
type forwardDialer struct{ n *Net }

func (f forwardDialer) Dial(network, addr string) (net.Conn, error) {
	return f.DialContext(context.Background(), network, addr)
}

func (f forwardDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return f.n.dialDirect(ctx, network, addr, FamilyAny)
}

func (n *Net) dialDirect(ctx context.Context, network, address string, family int) (net.Conn, error) {
	if family == FamilyAny && n.iface == nil {
		d := &net.Dialer{Timeout: n.opts.Timeout}
		return d.DialContext(ctx, network, address)
	}

	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	var addrs []netip.Addr
	if ip, perr := netip.ParseAddr(host); perr == nil {
		addrs = []netip.Addr{ip}
	} else {
		lookup := "ip"
		switch family {
		case FamilyV4:
			lookup = "ip4"
		case FamilyV6:
			lookup = "ip6"
		}
		addrs, err = net.DefaultResolver.LookupNetIP(ctx, lookup, host)
		if err != nil {
			var de *net.DNSError
			if family != FamilyAny && errors.As(err, &de) && de.IsNotFound {
				return nil, &NoAddressError{Host: host, Family: family}
			}
			return nil, err
		}
	}

	var lastErr error
	tried := 0
	for _, a := range addrs {
		a = a.Unmap()
		if (family == FamilyV4 && !a.Is4()) || (family == FamilyV6 && !a.Is6()) {
			continue
		}
		if tried >= 3 {
			break
		}
		tried++

		d := &net.Dialer{Timeout: n.opts.Timeout}
		netw := "tcp4"
		if a.Is6() {
			netw = "tcp6"
		}
		if n.iface != nil {
			src := n.src4
			if a.Is6() {
				src = n.src6
			}
			if src == nil {
				lastErr = fmt.Errorf("interface %s has no IPv%d address", n.iface.Name, map[bool]int{false: 4, true: 6}[a.Is6()])
				continue
			}
			d.LocalAddr = &net.TCPAddr{IP: src}
			d.Control = bindControl(n.iface, a.Is6())
		}
		conn, derr := d.DialContext(ctx, netw, net.JoinHostPort(a.String(), port))
		if derr == nil {
			return conn, nil
		}
		lastErr = derr
		if ctx.Err() != nil {
			break
		}
	}
	if lastErr == nil {
		fam := family
		if fam == FamilyAny {
			fam = 4
		}
		return nil, &NoAddressError{Host: host, Family: fam}
	}
	return nil, lastErr
}

// interfaceAddrs picks one source address per family, preferring global
// unicast addresses over link-local ones.
func interfaceAddrs(ifi *net.Interface) (v4, v6 net.IP) {
	addrs, err := ifi.Addrs()
	if err != nil {
		return nil, nil
	}
	var ll6 net.IP
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip := ipn.IP
		if ip4 := ip.To4(); ip4 != nil {
			if v4 == nil && !ip4.IsLoopback() {
				v4 = ip4
			}
			continue
		}
		if ip.IsLinkLocalUnicast() {
			if ll6 == nil {
				ll6 = ip
			}
			continue
		}
		if v6 == nil && ip.IsGlobalUnicast() {
			v6 = ip
		}
	}
	_ = ll6 // link-local sources cannot reach the internet; deliberately unused
	return v4, v6
}
