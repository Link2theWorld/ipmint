// SPDX-License-Identifier: GPL-3.0-or-later

package probe

import (
	"context"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/ipmint/internal/model"
	"github.com/Link2theWorld/ipmint/internal/netutil"
)

type fakeResolver struct {
	hosts map[string][]string
	ptr   map[string][]string
}

func (f fakeResolver) LookupHost(_ context.Context, host string) ([]string, error) {
	if v, ok := f.hosts[host]; ok {
		return v, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

func (f fakeResolver) LookupAddr(_ context.Context, addr string) ([]string, error) {
	if v, ok := f.ptr[addr]; ok {
		return v, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: addr, IsNotFound: true}
}

func TestReverseName(t *testing.T) {
	if got := ReverseName(netip.MustParseAddr("192.0.2.99")); got != "99.2.0.192" {
		t.Errorf("v4 = %q", got)
	}
	want := "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2"
	if got := ReverseName(netip.MustParseAddr("2001:db8::1")); got != want {
		t.Errorf("v6 = %q", got)
	}
}

func TestDNSBL(t *testing.T) {
	res := fakeResolver{hosts: map[string][]string{
		"99.2.0.192.zen.spamhaus.org":       {"127.0.0.4", "127.0.0.2"},
		"99.2.0.192.bl.spamcop.net":         {"127.0.0.2"},
		"99.2.0.192.dnsbl-1.uceprotect.net": {"203.0.113.80"}, // hijacking resolver
		"10.2.0.192.zen.spamhaus.org":       {"127.255.255.254"},
		"11.2.0.192.zen.spamhaus.org":       {"127.0.0.10"},
	}}
	p := &DNSBL{Resolver: res, Timeout: time.Second}
	byZone := func(ip string) map[string]model.DNSBLResult {
		rep := &model.IPReport{}
		p.Probe(context.Background(), netip.MustParseAddr(ip), rep)
		out := map[string]model.DNSBLResult{}
		for _, r := range rep.Mail.DNSBL {
			out[r.Zone] = r
		}
		if len(out) != len(DefaultZones) {
			t.Fatalf("%s: %d results for %d zones", ip, len(out), len(DefaultZones))
		}
		return out
	}

	r := byZone("192.0.2.99")
	if z := r["zen.spamhaus.org"]; z.Status != model.BLListed || z.Meaning != "SBL, XBL" {
		t.Errorf("spamhaus listed: %+v", z)
	}
	if z := r["bl.spamcop.net"]; z.Status != model.BLListed {
		t.Errorf("spamcop: %+v", z)
	}
	if z := r["b.barracudacentral.org"]; z.Status != model.BLClean {
		t.Errorf("barracuda: %+v", z)
	}
	if z := r["dnsbl-1.uceprotect.net"]; z.Status != "N/A (unexpected answer 203.0.113.80)" {
		t.Errorf("hijacked answer: %+v", z)
	}

	// Spamhaus refusing a public resolver must not count as a listing.
	if z := byZone("192.0.2.10")["zen.spamhaus.org"]; z.Status != model.BLRefused {
		t.Errorf("refused: %+v", z)
	}
	// A PBL-only answer is a policy listing, not abuse.
	if z := byZone("192.0.2.11")["zen.spamhaus.org"]; z.Status != model.BLPolicy {
		t.Errorf("policy: %+v", z)
	}
	// IPv4-only zones are not queried for IPv6.
	if z := byZone("2001:db8::1")["bl.spamcop.net"]; z.Status != "N/A (IPv4 only)" {
		t.Errorf("v6 on v4-only zone: %+v", z)
	}
}

func TestClassifyPTR(t *testing.T) {
	cases := []struct {
		name string
		want string
	}{
		{"c-73-162-11-5.hsd1.ca.comcast.net", model.PTRResidential},
		{"pool-96-232-1-2.nycmny.fios.verizon.net", model.PTRResidential},
		{"cpe-172-100-1-2.twcny.res.rr.com", model.PTRResidential},
		{"dynamic-ip-adsl.viettel.vn", model.PTRResidential},
		{"ec2-3-80-1-2.compute-1.amazonaws.com", model.PTRHosting},
		{"vps-1a2b3c4d.vps.ovh.net", model.PTRHosting},
		{"static.9.8.7.6.clients.your-server.de", model.PTRHosting},
		{"2.1.168.192.bc.googleusercontent.com", model.PTRHosting},
		{"mail.example.org", model.PTRUnknown},
	}
	for _, c := range cases {
		if got, _ := ClassifyPTR([]string{c.name}); got != c.want {
			t.Errorf("%s = %s, want %s", c.name, got, c.want)
		}
	}
	if got, _ := ClassifyPTR(nil); got != model.PTRNone {
		t.Errorf("empty = %s", got)
	}
}

func TestRDNSProber(t *testing.T) {
	res := fakeResolver{ptr: map[string][]string{"198.51.100.4": {"host-4.cable.example.net."}}}
	p := &RDNS{Resolver: res, Timeout: time.Second}

	rep := &model.IPReport{}
	p.Probe(context.Background(), netip.MustParseAddr("198.51.100.4"), rep)
	if rep.RDNS.Status != model.StatusOK || rep.RDNS.Names[0] != "host-4.cable.example.net" {
		t.Errorf("unexpected: %+v", rep.RDNS)
	}

	rep = &model.IPReport{}
	p.Probe(context.Background(), netip.MustParseAddr("198.51.100.5"), rep)
	if rep.RDNS.Status != model.StatusOK || rep.RDNS.Class != model.PTRNone {
		t.Errorf("missing PTR: %+v", rep.RDNS)
	}
}

func TestTorDNSEL(t *testing.T) {
	res := fakeResolver{hosts: map[string][]string{"7.113.0.203.dnsel.torproject.org": {"127.0.0.2"}}}
	p := &TorDNSEL{Resolver: res, Timeout: time.Second}

	rep := &model.IPReport{}
	p.Probe(context.Background(), netip.MustParseAddr("203.0.113.7"), rep)
	if len(rep.Signals) != 1 || !rep.Signals[0].Value {
		t.Errorf("exit: %+v", rep.Signals)
	}
	rep = &model.IPReport{}
	p.Probe(context.Background(), netip.MustParseAddr("203.0.113.8"), rep)
	if len(rep.Signals) != 1 || rep.Signals[0].Value {
		t.Errorf("non-exit: %+v", rep.Signals)
	}
}

func TestPort25(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = conn.Write([]byte("220 mx.test ESMTP ready\r\n"))
			conn.Close()
		}
	}()
	closed, _ := net.Listen("tcp", "127.0.0.1:0")
	closedAddr := closed.Addr().String()
	closed.Close()

	run := func(dial DialFunc, targets ...string) model.Port25 {
		rep := &model.IPReport{}
		(&Port25{Dial: dial, Targets: targets, Timeout: time.Second}).Probe(context.Background(), netip.Addr{}, rep)
		return rep.Mail.Port25
	}
	if got := run(dialer(), ln.Addr().String()); got.Status != "open" || got.Targets[0].Banner != "220 mx.test ESMTP ready" {
		t.Errorf("open: %+v", got)
	}
	if got := run(dialer(), closedAddr); got.Status != "blocked" {
		t.Errorf("blocked: %+v", got)
	}
	if got := run(dialer(), ln.Addr().String(), closedAddr); got.Status != "partial" {
		t.Errorf("partial: %+v", got)
	}

	// A listener that accepts but never greets (transparent proxy) is not "open".
	mute, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer mute.Close()
	go func() {
		for {
			conn, err := mute.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
		}
	}()
	if got := run(dialer(), mute.Addr().String()); !strings.HasPrefix(got.Status, "N/A (TCP connects but no SMTP greeting") {
		t.Errorf("mute: %+v", got)
	}

	// An HTTP proxy cannot carry SMTP: the check degrades to N/A.
	n, err := netutil.New(netutil.Options{Proxy: &url.URL{Scheme: "http", Host: "127.0.0.1:9"}, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if got := run(n.DialContext, ln.Addr().String()); got.Status != "N/A (raw TCP needs a socks5 proxy)" {
		t.Errorf("http proxy: %+v", got)
	}
}
