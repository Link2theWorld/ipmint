// SPDX-License-Identifier: GPL-3.0-or-later

package netutil

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestParseProxy(t *testing.T) {
	good := map[string]string{
		"http://10.0.0.1:3128":          "10.0.0.1:3128",
		"https://proxy.example":         "proxy.example:443",
		"socks5://user:pw@127.0.0.1":    "127.0.0.1:1080",
		"socks5h://[2001:db8::1]:9050":  "[2001:db8::1]:9050",
		"  http://proxy.example:8080  ": "proxy.example:8080",
	}
	for raw, host := range good {
		u, err := ParseProxy(raw)
		if err != nil || u.Host != host {
			t.Errorf("ParseProxy(%q) = %v, %v; want host %q", raw, u, err, host)
		}
	}
	for _, raw := range []string{"127.0.0.1:1080", "ftp://x:21", "socks4://x:1080", "http://"} {
		if _, err := ParseProxy(raw); err == nil {
			t.Errorf("ParseProxy(%q) should fail", raw)
		}
	}
	if u, err := ParseProxy(""); u != nil || err != nil {
		t.Errorf("empty proxy = %v, %v", u, err)
	}
}

func TestReasonNeverLeaksURLs(t *testing.T) {
	leaky := &url.Error{Op: "Get", URL: "https://api.example/?auth_key=SECRET", Err: errors.New("connection reset by peer")}
	if got := Reason(leaky); strings.Contains(got, "SECRET") || strings.Contains(got, "api.example") {
		t.Errorf("Reason leaked the URL: %q", got)
	}
	cases := map[error]string{
		context.DeadlineExceeded:                             "timeout",
		&HTTPError{Status: 429}:                              "rate limited",
		&HTTPError{Status: 502}:                              "HTTP 502",
		&NoAddressError{Host: "x", Family: 6}:                "no IPv6 address",
		fmt.Errorf("wrapped: %w", ErrRawTCPViaHTTPProxy):     "raw TCP needs a socks5 proxy",
		&net.DNSError{Err: "no such host", IsNotFound: true}: "dns: no such host",
	}
	for err, want := range cases {
		if got := Reason(err); got != want {
			t.Errorf("Reason(%v) = %q, want %q", err, got, want)
		}
	}
}

func TestFamilyForcing(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer srv.Close() // listens on 127.0.0.1

	v4, err := New(Options{Family: FamilyV4, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := Fetch(context.Background(), v4.HTTPClient(), http.MethodGet, srv.URL, nil, 0)
	if err != nil || string(resp.Body) != "ok" {
		t.Fatalf("IPv4 client: %v", err)
	}

	v6, err := New(Options{Family: FamilyV6, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	_, err = Fetch(context.Background(), v6.HTTPClient(), http.MethodGet, srv.URL, nil, 0)
	var na *NoAddressError
	if !errors.As(err, &na) {
		t.Fatalf("IPv6 client reached an IPv4 literal: %v", err)
	}
	if Reason(err) != "no IPv6 address" {
		t.Errorf("Reason = %q", Reason(err))
	}
}

func TestHTTPProxyIsUsed(t *testing.T) {
	var hits atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if user, pass, ok := parseBasic(r.Header.Get("Proxy-Authorization")); !ok || user != "u" || pass != "p" {
			t.Errorf("proxy credentials not forwarded")
		}
		_, _ = io.WriteString(w, "via proxy: "+r.URL.String())
	}))
	defer proxy.Close()

	pu, err := ParseProxy(strings.Replace(proxy.URL, "http://", "http://u:p@", 1))
	if err != nil {
		t.Fatal(err)
	}
	n, err := New(Options{Proxy: pu, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := Fetch(context.Background(), n.HTTPClient(), http.MethodGet, "http://origin.invalid/path", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 1 || string(resp.Body) != "via proxy: http://origin.invalid/path" {
		t.Errorf("hits = %d body = %q", hits.Load(), resp.Body)
	}
	if n.CanDialRaw() {
		t.Error("an HTTP proxy must not claim raw TCP support")
	}
	if _, err := n.DialContext(context.Background(), "tcp", "192.0.2.1:25"); !errors.Is(err, ErrRawTCPViaHTTPProxy) {
		t.Errorf("raw dial error = %v", err)
	}
}

func parseBasic(h string) (string, string, bool) {
	r := &http.Request{Header: http.Header{"Authorization": {h}}}
	return r.BasicAuth()
}

func TestUnknownInterface(t *testing.T) {
	if _, err := New(Options{Interface: "ipmint-no-such-if0"}); err == nil {
		t.Error("expected an error for a missing interface")
	}
}

func TestGetJSONStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/limited" {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		_, _ = io.WriteString(w, "<html>not json</html>")
	}))
	defer srv.Close()
	var out map[string]any
	if _, err := GetJSON(context.Background(), srv.Client(), srv.URL+"/limited", nil, &out); Reason(err) != "rate limited" {
		t.Errorf("limited: %v", err)
	}
	if _, err := GetJSON(context.Background(), srv.Client(), srv.URL+"/html", nil, &out); err == nil || !strings.Contains(err.Error(), "invalid JSON") {
		t.Errorf("html: %v", err)
	}
}
