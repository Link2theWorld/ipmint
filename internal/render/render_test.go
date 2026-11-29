// SPDX-License-Identifier: GPL-3.0-or-later

package render

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/ipmint/internal/model"
)

func sample() *model.Report {
	yes := true
	lat, lon := 37.4056, -122.0775
	r := &model.IPReport{
		IP: "203.0.113.10", Family: 4,
		Geo: []model.GeoRecord{
			{Source: "ipinfo.io", Status: model.StatusOK, ASN: 64500, ASOrg: "Example Broadband", CountryCode: "US",
				Region: "California", City: "Mountain View", Timezone: "America/Los_Angeles", Latitude: &lat, Longitude: &lon},
			{Source: "ip-api.com", Status: model.NA("rate limited")},
		},
		Registry:  model.Registry{Status: model.StatusOK, Source: "rdap", Server: "rdap.arin.net", Name: "EXAMPLE-NET", Org: "Example Broadband", Country: "US"},
		BGP:       model.BGP{Status: model.StatusOK, Announced: true, Prefix: "203.0.113.0/24", OriginASNs: []int{64500}, Holder: "EXAMPLE-AS"},
		PeeringDB: model.PeeringDB{Status: model.NA("timeout")},
		RDNS:      model.RDNS{Status: model.StatusOK, Names: []string{"cpe-203-0-113-10.example.net"}, Class: model.PTRResidential, Tokens: []string{"cpe"}},
		Verdict: model.Verdict{
			Code: "native_residential", Label: "Native Residential ISP", Class: "residential", Native: &yes, Confidence: "high",
			Layers:   []model.LayerVote{{Layer: "rDNS", Observed: "cpe-203-0-113-10.example.net [cpe]", Reads: "access"}},
			Evidence: []model.Evidence{{Kind: "support", Text: "Commercial databases label the address ISP"}, {Kind: "conflict", Text: "something disagrees"}},
		},
		Usage:          model.Usage{Consensus: "isp", Votes: []model.UsageVote{{Source: "ipapi.is", Raw: "isp", Type: "isp", Weight: 1}}},
		Risk:           []model.RiskFlag{{Name: "vpn", Detected: &yes, Sources: map[string]bool{"ipapi.is": true}}, {Name: "relay"}},
		AbuseIPDB:      model.AbuseIPDB{Status: model.Skipped("set ABUSEIPDB_API_KEY"), Link: "https://www.abuseipdb.com/check/203.0.113.10"},
		CleanTalk:      model.CleanTalk{Status: model.StatusOK, Appears: true, Frequency: 3, SpamRate: 0.5, Updated: "2026-11-01"},
		ServicesStatus: model.StatusOK,
		Services: []model.Service{
			{Name: "OpenAI / ChatGPT", Category: "ai", Status: model.SvcAvailable, Region: "US"},
			{Name: "Netflix", Category: "streaming", Status: model.SvcOriginals, Region: "US", Detail: "licensed catalogue hidden"},
			{Name: "TikTok", Category: "streaming", Status: model.SvcNA, Detail: "timeout"},
		},
		Mail: model.Mail{
			Port25: model.Port25{Status: "blocked", Targets: []model.PortTarget{{Host: "mx1.qq.com:25", Error: "timeout"}}},
			DNSBL: []model.DNSBLResult{
				{Zone: "zen.spamhaus.org", Status: model.BLPolicy, Codes: []string{"127.0.0.10"}, Meaning: "PBL (ISP)"},
				{Zone: "bl.spamcop.net", Status: model.BLListed, Codes: []string{"127.0.0.2"}},
			},
		},
	}
	return &model.Report{
		Tool: "ipmint", Version: "test", GeneratedAt: time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC),
		Mode: "local", DurationMS: 4200, Warnings: []string{"IPv6 egress not detected: no IPv6 address"},
		Results: []*model.IPReport{r},
	}
}

func TestTextPlain(t *testing.T) {
	for _, w := range []int{60, 100, 140} {
		var buf bytes.Buffer
		Text(&buf, sample(), Options{Color: false, Width: w})
		out := buf.String()
		if strings.Contains(out, "\x1b[") {
			t.Fatalf("width %d: ANSI escapes present without colour", w)
		}
		for _, want := range []string{
			"CARRIER REALITY VERDICT", "Native Residential ISP", "confidence: high",
			"N/A (rate limited)", "EXAMPLE-NET", "203.0.113.0/24", "AS64500",
			"N/A (timeout)", "Skipped (set ABUSEIPDB_API_KEY)", "https://www.abuseipdb.com/check/203.0.113.10",
			"LISTED", "Originals only", "blocked", "policy listing", "IPv6 egress not detected",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("width %d: output lacks %q", w, want)
			}
		}
		for i, line := range strings.Split(out, "\n") {
			if width(line) > w && !strings.Contains(line, "://") { // links may overflow, never break
				t.Errorf("width %d: line %d is %d columns wide: %q", w, i+1, width(line), line)
			}
		}
	}
}

func TestTextColor(t *testing.T) {
	var buf bytes.Buffer
	Text(&buf, sample(), Options{Color: true, Width: 100})
	if !strings.Contains(buf.String(), "\x1b[1;30;42m Native Residential ISP \x1b[0m") {
		t.Error("verdict badge is not colour-coded")
	}
}

// A report where nothing answered must still render.
func TestTextEmptyReport(t *testing.T) {
	var buf bytes.Buffer
	rep := &model.Report{Tool: "ipmint", Mode: "target", Results: []*model.IPReport{{IP: "2001:db8::1", Family: 6}}}
	Text(&buf, rep, Options{Width: 80})
	if !strings.Contains(buf.String(), "2001:db8::1") {
		t.Error("address missing")
	}
}

func TestJSONRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	if err := JSON(&buf, sample()); err != nil {
		t.Fatal(err)
	}
	var back struct {
		Tool    string `json:"tool"`
		Results []struct {
			IP      string `json:"ip"`
			Verdict struct {
				Code   string `json:"code"`
				Native *bool  `json:"native"`
			} `json:"carrier_verdict"`
			AbuseIPDB struct {
				Status string `json:"status"`
			} `json:"abuseipdb"`
			Risk []struct {
				Name     string `json:"name"`
				Detected *bool  `json:"detected"`
			} `json:"risk_flags"`
		} `json:"results"`
	}
	if err := json.Unmarshal(buf.Bytes(), &back); err != nil {
		t.Fatal(err)
	}
	r := back.Results[0]
	if back.Tool != "ipmint" || r.IP != "203.0.113.10" || r.Verdict.Code != "native_residential" || r.Verdict.Native == nil || !*r.Verdict.Native {
		t.Errorf("unexpected JSON: %+v", back)
	}
	if r.AbuseIPDB.Status != "Skipped (set ABUSEIPDB_API_KEY)" {
		t.Errorf("abuseipdb status = %q", r.AbuseIPDB.Status)
	}
	if r.Risk[1].Name != "relay" || r.Risk[1].Detected != nil {
		t.Errorf("an undetermined flag must serialise as null: %+v", r.Risk[1])
	}
	if strings.Contains(buf.String(), `>`) {
		t.Error("HTML escaping should be off")
	}
}

func TestTableLayoutShrinks(t *testing.T) {
	tb := &table{head: []string{"A", "B"}}
	tb.add(plain("short"), plain(strings.Repeat("x", 200)))
	w := tb.layout(40)
	if w[0]+w[1]+2 > 40 {
		t.Errorf("layout %v exceeds 40 columns", w)
	}
	if truncate("abcdef", 4) != "abc…" || truncate("abc", 4) != "abc" {
		t.Error("truncate")
	}
	if got := wrap("one two three four", 9); len(got) != 2 || got[0] != "one two" {
		t.Errorf("wrap = %q", got)
	}
}
