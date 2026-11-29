// SPDX-License-Identifier: GPL-3.0-or-later

package probe

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/ipmint/internal/model"
	"github.com/Link2theWorld/ipmint/internal/netutil"
)

// routes serves canned bodies keyed by a substring of the request URL.
func routes(t *testing.T, m map[string]string) *httptest.Server {
	t.Helper()
	// Longest key first, so "/v2/8.8.8.8" is never shadowed by "/8.8.8.8".
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		if len(keys[i]) != len(keys[j]) {
			return len(keys[i]) > len(keys[j])
		}
		return keys[i] < keys[j]
	})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		full := r.URL.String()
		for _, key := range keys {
			if strings.Contains(full, key) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, m[key])
				return
			}
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestRIPEstat(t *testing.T) {
	srv := routes(t, map[string]string{
		"/network-info/":                         `{"data":{"asns":["3333"],"prefix":"193.0.0.0/21"}}`,
		"/as-overview/data.json?resource=AS3333": `{"data":{"holder":"RIPE-NCC-AS - Reseaux IP Europeens Network Coordination Centre (RIPE NCC)"}}`,
		"/as-overview/data.json?resource=AS1103": `{"data":{"holder":"SURFNET-NL"}}`,
		"/as-overview/data.json?resource=AS1299": `{"data":{"holder":"TWELVE99"}}`,
		"/rir-stats-country/":                    `{"data":{"located_resources":[{"resource":"AS3333","location":"NL"}]}}`,
		"/asn-neighbours/": `{"data":{"neighbours":[
			{"asn":1103,"type":"left","power":30},
			{"asn":1299,"type":"left","power":90},
			{"asn":64500,"type":"right","power":500},
			{"asn":"6939","type":"uncertain","power":5}]}}`,
	})
	rep := &model.IPReport{}
	p := &RIPEstat{HTTP: srv.Client(), BaseURL: srv.URL, Timeout: 2 * time.Second}
	p.Probe(context.Background(), netip.MustParseAddr("193.0.0.1"), rep)

	b := rep.BGP
	if b.Status != model.StatusOK || !b.Announced {
		t.Fatalf("status = %q announced = %v", b.Status, b.Announced)
	}
	if b.Prefix != "193.0.0.0/21" || len(b.OriginASNs) != 1 || b.OriginASNs[0] != 3333 {
		t.Errorf("prefix/origin = %q %v", b.Prefix, b.OriginASNs)
	}
	if !strings.HasPrefix(b.Holder, "RIPE-NCC-AS") || b.ASNCountry != "NL" {
		t.Errorf("holder/country = %q %q", b.Holder, b.ASNCountry)
	}
	if len(b.Upstreams) != 2 || b.Upstreams[0].ASN != 1299 || b.Upstreams[0].Name != "TWELVE99" || b.Upstreams[1].ASN != 1103 {
		t.Errorf("upstreams = %+v", b.Upstreams)
	}
	if rep.BestASN() != 3333 {
		t.Errorf("BestASN = %d", rep.BestASN())
	}
}

func TestRIPEstatUnannouncedAndFailure(t *testing.T) {
	srv := routes(t, map[string]string{"/network-info/": `{"data":{"asns":[],"prefix":null}}`})
	rep := &model.IPReport{}
	(&RIPEstat{HTTP: srv.Client(), BaseURL: srv.URL, Timeout: time.Second}).
		Probe(context.Background(), netip.MustParseAddr("192.0.2.1"), rep)
	if rep.BGP.Status != model.StatusOK || rep.BGP.Announced {
		t.Errorf("unannounced: %+v", rep.BGP)
	}

	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer down.Close()
	rep = &model.IPReport{}
	(&RIPEstat{HTTP: down.Client(), BaseURL: down.URL, Timeout: time.Second}).
		Probe(context.Background(), netip.MustParseAddr("192.0.2.1"), rep)
	if rep.BGP.Status != "N/A (HTTP 503)" {
		t.Errorf("status = %q", rep.BGP.Status)
	}
}

func TestPeeringDB(t *testing.T) {
	srv := routes(t, map[string]string{
		"/net?asn=7922": `{"data":[{"name":"Comcast","aka":"","info_type":"Cable/DSL/ISP","info_types":["Cable/DSL/ISP"],
			"info_scope":"North America","ix_count":38,"fac_count":77,"website":"https://corporate.comcast.com"}],"meta":{}}`,
		"/net?asn=64500": `{"data":[],"meta":{}}`,
		"/net?asn=64501": `{"data":[{"name":"NewStyle","info_type":"","info_types":["Content"],"ix_count":"2","fac_count":1}]}`,
	})
	p := &PeeringDB{HTTP: srv.Client(), BaseURL: srv.URL, Timeout: 2 * time.Second}
	ip := netip.MustParseAddr("192.0.2.1")

	rep := &model.IPReport{BGP: model.BGP{OriginASNs: []int{7922}}}
	p.Probe(context.Background(), ip, rep)
	d := rep.PeeringDB
	if d.Status != model.StatusOK || d.Name != "Comcast" || d.InfoType != "Cable/DSL/ISP" ||
		d.InfoScope != "North America" || d.IXCount != 38 || d.FacCount != 77 {
		t.Errorf("unexpected record: %+v", d)
	}

	rep = &model.IPReport{BGP: model.BGP{OriginASNs: []int{64500}}}
	p.Probe(context.Background(), ip, rep)
	if rep.PeeringDB.Status != "N/A (AS64500 has no PeeringDB record)" {
		t.Errorf("status = %q", rep.PeeringDB.Status)
	}

	// info_type empty, info_types populated; ASN taken from geolocation.
	rep = &model.IPReport{Geo: []model.GeoRecord{{ASN: 64501}, {ASN: 64501}, {ASN: 1}}}
	p.Probe(context.Background(), ip, rep)
	if rep.PeeringDB.InfoType != "Content" || rep.PeeringDB.IXCount != 2 {
		t.Errorf("unexpected record: %+v", rep.PeeringDB)
	}

	rep = &model.IPReport{}
	p.Probe(context.Background(), ip, rep)
	if rep.PeeringDB.Status != "N/A (origin ASN unknown)" {
		t.Errorf("status = %q", rep.PeeringDB.Status)
	}
}

func TestAbuseIPDB(t *testing.T) {
	const key = "test-key-not-real"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Key") != key {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"errors":[{"detail":"Authentication failed.","status":401}]}`)
			return
		}
		q := r.URL.Query()
		if r.URL.Path != "/check" || q.Get("ipAddress") != "198.51.100.39" || q.Get("maxAgeInDays") != "90" || !q.Has("verbose") {
			t.Errorf("unexpected request %s", r.URL)
		}
		_, _ = io.WriteString(w, `{"data":{"ipAddress":"198.51.100.39","isWhitelisted":false,"abuseConfidenceScore":100,
			"countryCode":"CN","usageType":"Data Center/Web Hosting/Transit","isp":"Tencent Cloud Computing","domain":"tencent.com",
			"isTor":false,"totalReports":3,"numDistinctUsers":2,"lastReportedAt":"2026-11-20T02:04:39+00:00",
			"reports":[{"categories":[18,22]},{"categories":[18]},{"categories":[14,18,99]}]}}`)
	}))
	defer srv.Close()
	ip := netip.MustParseAddr("198.51.100.39")

	rep := &model.IPReport{}
	(&AbuseIPDB{HTTP: srv.Client(), BaseURL: srv.URL, Key: key, Timeout: 2 * time.Second}).Probe(context.Background(), ip, rep)
	a := rep.AbuseIPDB
	if a.Status != model.StatusOK || a.Score != 100 || a.TotalReports != 3 || a.DistinctUsers != 2 ||
		a.UsageType != "Data Center/Web Hosting/Transit" || a.ISP != "Tencent Cloud Computing" || a.Domain != "tencent.com" || a.IsTor {
		t.Errorf("unexpected record: %+v", a)
	}
	if len(a.TopCategories) != 4 || a.TopCategories[0].Name != "Brute-Force" || a.TopCategories[0].Count != 3 {
		t.Errorf("top categories = %+v", a.TopCategories)
	}
	if len(rep.Usage.Votes) != 1 || len(rep.Signals) != 2 {
		t.Errorf("votes/signals = %+v / %+v", rep.Usage.Votes, rep.Signals)
	}

	rep = &model.IPReport{}
	(&AbuseIPDB{HTTP: srv.Client(), BaseURL: srv.URL, Key: "wrong", Timeout: 2 * time.Second}).Probe(context.Background(), ip, rep)
	if rep.AbuseIPDB.Status != "N/A (HTTP 401 unauthorized)" {
		t.Errorf("bad key status = %q", rep.AbuseIPDB.Status)
	}

	rep = &model.IPReport{}
	(&AbuseIPDB{HTTP: srv.Client(), BaseURL: srv.URL}).Probe(context.Background(), ip, rep)
	if rep.AbuseIPDB.Status != "Skipped (set ABUSEIPDB_API_KEY)" || rep.AbuseIPDB.Link != "https://www.abuseipdb.com/check/198.51.100.39" {
		t.Errorf("keyless = %+v", rep.AbuseIPDB)
	}
}

func TestCleanTalk(t *testing.T) {
	const key = "ct-test-key"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("method_name") != "spam_check" {
			t.Errorf("method_name = %q", q.Get("method_name"))
		}
		if q.Get("auth_key") != key {
			_, _ = io.WriteString(w, `{"error_message":"Access key unset.","error_no":11}`)
			return
		}
		_, _ = io.WriteString(w, `{"data":{"`+q.Get("ip")+`":{"appears":1,"in_security":0,"in_antispam":1,
			"frequency":"152","spam_rate":"0.97","updated":"2026-11-27 10:12:44","network_type":"hosting","country":"US"}}}`)
	}))
	defer srv.Close()
	ip := netip.MustParseAddr("203.0.113.9")

	rep := &model.IPReport{}
	(&CleanTalk{HTTP: srv.Client(), BaseURL: srv.URL, Key: key, Timeout: 2 * time.Second}).Probe(context.Background(), ip, rep)
	k := rep.CleanTalk
	if k.Status != model.StatusOK || !k.Appears || k.InSecurity || k.Frequency != 152 || k.SpamRate != 0.97 || k.Updated != "2026-11-27 10:12:44" {
		t.Errorf("unexpected record: %+v", k)
	}

	rep = &model.IPReport{}
	(&CleanTalk{HTTP: srv.Client(), BaseURL: srv.URL, Key: "bad", Timeout: 2 * time.Second}).Probe(context.Background(), ip, rep)
	if rep.CleanTalk.Status != "N/A (Access key unset.)" {
		t.Errorf("bad key status = %q", rep.CleanTalk.Status)
	}

	rep = &model.IPReport{}
	(&CleanTalk{HTTP: srv.Client(), BaseURL: srv.URL}).Probe(context.Background(), ip, rep)
	if rep.CleanTalk.Status != "Skipped (set CLEANTALK_API_KEY)" || rep.CleanTalk.Link != "https://cleantalk.org/blacklists/203.0.113.9" {
		t.Errorf("keyless = %+v", rep.CleanTalk)
	}
}

func TestGeoSources(t *testing.T) {
	srv := routes(t, map[string]string{
		"/8.8.8.8/json": `{"ip":"8.8.8.8","city":"Mountain View","region":"California","country":"US",
			"loc":"37.4056,-122.0775","org":"AS15169 Google LLC","timezone":"America/Los_Angeles"}`,
		"/json/8.8.8.8": `{"status":"success","country":"United States","countryCode":"US","regionName":"Virginia",
			"city":"Ashburn","lat":39.03,"lon":-77.5,"timezone":"America/New_York","isp":"Google LLC","org":"Google Public DNS",
			"as":"AS15169 Google LLC","mobile":false,"proxy":false,"hosting":true}`,
		"/?q=8.8.8.8": `{"ip":"8.8.8.8","is_datacenter":true,"is_vpn":false,"is_tor":false,"is_proxy":false,"is_abuser":true,
			"company":{"name":"Google LLC","type":"hosting"},"asn":{"asn":15169,"org":"Google LLC","type":"hosting"},
			"location":{"country":"United States","country_code":"US","state":"California","city":"Mountain View",
			"latitude":37.42,"longitude":-122.08,"timezone":"America/Los_Angeles"}}`,
	})
	srv2 := routes(t, map[string]string{
		"/v2/8.8.8.8": `{"status":"ok","8.8.8.8":{"asn":"AS15169","provider":"Google LLC","country":"United States",
			"isocode":"US","region":"California","city":"Mountain View","timezone":"America/Los_Angeles",
			"latitude":37.422,"longitude":-122.085,"proxy":"yes","type":"VPN"}}`,
		"/8.8.8.8": `{"ip":"8.8.8.8","isp":{"asn":"AS15169","org":"Google LLC","isp":"Google LLC"},
			"location":{"country":"United States","country_code":"US","city":"Mountain View","state":"California",
			"latitude":37.41,"longitude":-122.08,"timezone":"America/Los_Angeles"},
			"risk":{"is_mobile":false,"is_vpn":false,"is_tor":false,"is_proxy":false,"is_datacenter":true,"risk_score":0}}`,
	})
	ip := netip.MustParseAddr("8.8.8.8")
	rep := &model.IPReport{}
	for _, p := range []Prober{
		&ProxyCheck{HTTP: srv2.Client(), BaseURL: srv2.URL, Timeout: 2 * time.Second},
		&IPInfo{HTTP: srv.Client(), BaseURL: srv.URL, Timeout: 2 * time.Second},
		&IPAPICom{HTTP: srv.Client(), BaseURL: srv.URL, Timeout: 2 * time.Second},
		&IPAPIIs{HTTP: srv.Client(), BaseURL: srv.URL, Timeout: 2 * time.Second},
	} {
		p.Probe(context.Background(), ip, rep)
	}
	if len(rep.Geo) != 4 {
		t.Fatalf("geo records = %d", len(rep.Geo))
	}
	vpn := false
	for _, s := range rep.Signals {
		if s.Source == "proxycheck.io" && s.Flag == "vpn" && s.Value {
			vpn = true
		}
	}
	if !vpn {
		t.Errorf("proxycheck VPN type must raise the vpn signal: %+v", rep.Signals)
	}
	for _, g := range rep.Geo {
		if g.Status != model.StatusOK || g.ASN != 15169 || g.CountryCode != "US" || g.Latitude == nil {
			t.Errorf("%s: unexpected record %+v", g.Source, g)
		}
	}
	if rep.Geo[1].ASOrg != "Google LLC" || rep.Geo[1].City != "Mountain View" {
		t.Errorf("ipinfo parse: %+v", rep.Geo[1])
	}

	// ipquery.io, and the reduced flat shape of keyless ipapi.is.
	flat := routes(t, map[string]string{
		"/?q=8.8.8.8": `{"ip":"8.8.8.8","is_bogon":false,"company":"Google LLC","asn":"AS15169 Google LLC",
			"city":"Mountain View","region":"California","country":"United States","lat":37.38,"lon":-122.08,
			"timezone":"America/Los_Angeles"}`,
	})
	rep = &model.IPReport{}
	(&IPQuery{HTTP: srv2.Client(), BaseURL: srv2.URL, Timeout: 2 * time.Second}).Probe(context.Background(), ip, rep)
	(&IPAPIIs{HTTP: flat.Client(), BaseURL: flat.URL, Timeout: 2 * time.Second}).Probe(context.Background(), ip, rep)
	for _, g := range rep.Geo {
		if g.Status != model.StatusOK || g.ASN != 15169 || g.CountryCode != "US" || g.City != "Mountain View" {
			t.Errorf("%s: unexpected record %+v", g.Source, g)
		}
	}
	if len(rep.Usage.Votes) != 1 || rep.Usage.Votes[0].Raw != "hosting" {
		t.Errorf("flat ipapi.is must not vote, ipquery must: %+v", rep.Usage.Votes)
	}

	// A dead source degrades to N/A instead of failing the run.
	dead := &IPInfo{HTTP: srv.Client(), BaseURL: "http://127.0.0.1:1", Timeout: time.Second}
	rep = &model.IPReport{}
	dead.Probe(context.Background(), ip, rep)
	if len(rep.Geo) != 1 || !strings.HasPrefix(rep.Geo[0].Status, "N/A (") {
		t.Errorf("dead source: %+v", rep.Geo)
	}
}

func TestDetectEgress(t *testing.T) {
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "203.0.113.7\n")
	}))
	defer good.Close()
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "<html>captive portal</html>")
	}))
	defer bad.Close()

	addr, err := DetectEgress(context.Background(), good.Client(), netutil.FamilyV4, time.Second, []string{bad.URL, good.URL})
	if err != nil || addr.String() != "203.0.113.7" {
		t.Errorf("addr = %v, err = %v", addr, err)
	}
	if _, err := DetectEgress(context.Background(), good.Client(), netutil.FamilyV6, time.Second, []string{good.URL}); err == nil {
		t.Error("an IPv4 answer must not satisfy an IPv6 lookup")
	}
}
