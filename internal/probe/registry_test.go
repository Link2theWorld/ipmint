// SPDX-License-Identifier: GPL-3.0-or-later

package probe

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/ipmint/internal/model"
)

const rdapARIN = `{
  "handle": "NET-8-8-8-0-2", "name": "GOGL", "type": "DIRECT ALLOCATION",
  "startAddress": "8.8.8.0", "endAddress": "8.8.8.255",
  "cidr0_cidrs": [{"v4prefix": "8.8.8.0", "length": 24}],
  "events": [
    {"eventAction": "last changed", "eventDate": "2023-12-28T17:24:56-05:00"},
    {"eventAction": "registration", "eventDate": "2023-12-28T17:24:33-05:00"}
  ],
  "entities": [{
    "handle": "GOGL", "roles": ["registrant"],
    "vcardArray": ["vcard", [
      ["version", {}, "text", "4.0"],
      ["fn", {}, "text", "Google LLC"],
      ["adr", {"label": "1600 Amphitheatre Parkway\nMountain View\nCA\n94043\nUnited States"}, "text", ["", "", "", "", "", "", ""]],
      ["kind", {}, "text", "org"]
    ]],
    "entities": [{
      "handle": "ABUSE5250-ARIN", "roles": ["abuse"],
      "vcardArray": ["vcard", [
        ["fn", {}, "text", "Abuse"],
        ["email", {}, "text", "network-abuse@google.com"]
      ]]
    }]
  }]
}`

const rdapRIPEIncomplete = `{
  "handle": "193.0.0.0 - 193.0.7.255", "name": "RIPE-NCC", "country": "NL",
  "type": "ASSIGNED PA", "startAddress": "193.0.0.0", "endAddress": "193.0.7.255",
  "remarks": [{"description": ["RIPE Network Coordination Centre"]}],
  "entities": [{"handle": "AB1-RIPE", "roles": ["technical"]}]
}`

func rdapServer(t *testing.T, body string, status int) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/ip/") {
			t.Errorf("unexpected RDAP path %q", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/rdap+json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// whoisServer plays both IANA (referring to itself) and a registry.
func whoisServer(t *testing.T, registryAnswer string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		first := true
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = bufio.NewReader(conn).ReadString('\n')
			if first {
				first = false
				_, _ = io.WriteString(conn, "% IANA WHOIS server\n\nrefer:        "+ln.Addr().String()+"\n\ninetnum:      193.0.0.0 - 193.255.255.255\n")
			} else {
				_, _ = io.WriteString(conn, registryAnswer)
			}
			conn.Close()
		}
	}()
	return ln.Addr().String()
}

func dialer() DialFunc {
	d := &net.Dialer{Timeout: 2 * time.Second}
	return d.DialContext
}

func TestRegistryRDAPComplete(t *testing.T) {
	srv := rdapServer(t, rdapARIN, http.StatusOK)
	rep := &model.IPReport{}
	p := &Registry{HTTP: srv.Client(), BaseURL: srv.URL, Timeout: 2 * time.Second}
	p.Probe(context.Background(), netip.MustParseAddr("8.8.8.8"), rep)

	g := rep.Registry
	if g.Status != model.StatusOK || g.Source != "rdap" {
		t.Fatalf("status/source = %q/%q", g.Status, g.Source)
	}
	checks := map[string][2]string{
		"handle":  {g.Handle, "NET-8-8-8-0-2"},
		"name":    {g.Name, "GOGL"},
		"org":     {g.Org, "Google LLC"},
		"country": {g.Country, "US"},
		"type":    {g.Type, "DIRECT ALLOCATION"},
		"abuse":   {g.AbuseEmail, "network-abuse@google.com"},
		"cidr":    {g.CIDR, "8.8.8.0/24"},
		"reg":     {g.Registered, "2023-12-28"},
		"changed": {g.LastChanged, "2023-12-28"},
	}
	for name, c := range checks {
		if c[0] != c[1] {
			t.Errorf("%s = %q, want %q", name, c[0], c[1])
		}
	}
}

const whoisRIPE = `% This is the RIPE Database query service.
% Abuse contact for '193.0.0.0 - 193.0.7.255' is 'abuse@ripe.net'

inetnum:        193.0.0.0 - 193.0.7.255
netname:        RIPE-NCC
descr:          RIPE Network Coordination Centre
country:        NL
org:            ORG-RIEN1-RIPE
status:         ASSIGNED PA
created:        2003-03-17T12:15:57Z
last-modified:  2017-12-04T14:42:31Z

organisation:   ORG-RIEN1-RIPE
org-name:       Reseaux IP Europeens Network Coordination Centre (RIPE NCC)
country:        NL
`

func TestRegistryWhoisFillsIncompleteRDAP(t *testing.T) {
	srv := rdapServer(t, rdapRIPEIncomplete, http.StatusOK)
	iana := whoisServer(t, whoisRIPE)
	rep := &model.IPReport{}
	p := &Registry{
		HTTP: srv.Client(), BaseURL: srv.URL, Timeout: 2 * time.Second,
		Whois: &WhoisClient{Dial: dialer(), IANA: iana, Timeout: 2 * time.Second},
	}
	p.Probe(context.Background(), netip.MustParseAddr("193.0.0.1"), rep)

	g := rep.Registry
	if g.Source != "rdap+whois" {
		t.Fatalf("source = %q (status %q, note %q)", g.Source, g.Status, g.Note)
	}
	if g.Org != "RIPE Network Coordination Centre" { // RDAP remark wins, WHOIS only fills gaps
		t.Errorf("org = %q", g.Org)
	}
	if g.AbuseEmail != "abuse@ripe.net" {
		t.Errorf("abuse = %q", g.AbuseEmail)
	}
	if g.Registered != "2003-03-17" {
		t.Errorf("registered = %q", g.Registered)
	}
}

func TestRegistryWhoisFallbackWhenRDAPFails(t *testing.T) {
	srv := rdapServer(t, `{"errorCode":500}`, http.StatusInternalServerError)
	iana := whoisServer(t, whoisRIPE)
	rep := &model.IPReport{}
	p := &Registry{
		HTTP: srv.Client(), BaseURL: srv.URL, Timeout: 2 * time.Second,
		Whois: &WhoisClient{Dial: dialer(), IANA: iana, Timeout: 2 * time.Second},
	}
	p.Probe(context.Background(), netip.MustParseAddr("193.0.0.1"), rep)

	g := rep.Registry
	if g.Status != model.StatusOK || g.Source != "whois" {
		t.Fatalf("status/source = %q/%q", g.Status, g.Source)
	}
	if g.Name != "RIPE-NCC" || g.Country != "NL" || g.Type != "ASSIGNED PA" {
		t.Errorf("unexpected record: %+v", g)
	}
	if !strings.HasPrefix(g.Org, "Reseaux IP Europeens") {
		t.Errorf("org = %q", g.Org)
	}
}

func TestRegistryBothFail(t *testing.T) {
	srv := rdapServer(t, "nope", http.StatusTooManyRequests)
	rep := &model.IPReport{}
	p := &Registry{HTTP: srv.Client(), BaseURL: srv.URL, Timeout: time.Second}
	p.Probe(context.Background(), netip.MustParseAddr("193.0.0.1"), rep)
	if !strings.HasPrefix(rep.Registry.Status, "N/A (rdap: rate limited") {
		t.Errorf("status = %q", rep.Registry.Status)
	}
}

func TestParseWhoisARIN(t *testing.T) {
	raw := `#
# ARIN WHOIS data and services are subject to the Terms of Use
#

NetRange:       8.0.0.0 - 8.127.255.255
CIDR:           8.0.0.0/9
NetName:        LVLT-ORG-8-8
NetHandle:      NET-8-0-0-0-1
NetType:        Direct Allocation
Organization:   Level 3 Parent, LLC (LPL-141)
RegDate:        1992-12-01
Updated:        2018-04-23

NetRange:       8.8.8.0 - 8.8.8.255
CIDR:           8.8.8.0/24
NetName:        GOGL
NetHandle:      NET-8-8-8-0-2
NetType:        Direct Allocation
Organization:   Google LLC (GOGL)
RegDate:        2023-12-28
Updated:        2023-12-28

OrgName:        Google LLC
OrgId:          GOGL
Country:        US

OrgAbuseHandle: ABUSE5250-ARIN
OrgAbuseEmail:  network-abuse@google.com
`
	g := ParseWhois(raw)
	if g.Name != "GOGL" || g.Handle != "NET-8-8-8-0-2" || g.CIDR != "8.8.8.0/24" {
		t.Errorf("most specific network not selected: %+v", g)
	}
	if g.Org != "Google LLC" || g.Country != "US" || g.AbuseEmail != "network-abuse@google.com" {
		t.Errorf("org/country/abuse wrong: %+v", g)
	}
}
