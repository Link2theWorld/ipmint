// SPDX-License-Identifier: GPL-3.0-or-later

package audit

import (
	"strings"
	"testing"

	"github.com/Link2theWorld/ipmint/internal/model"
)

// fixture describes one address across all verification layers.
type fixture struct {
	rdapCC, rdapOrg string
	asn             int
	asnCC           string
	announced       bool
	bgpStatus       string
	pdbType         string // "" = no PeeringDB record
	ptr             string // "" = no PTR
	usage           []string
	geoCC           []string
	pbl             bool
}

func build(f fixture) *model.IPReport {
	r := &model.IPReport{IP: "203.0.113.10", Family: 4}
	r.Registry = model.Registry{Status: model.NA("timeout")}
	if f.rdapCC != "" {
		r.Registry = model.Registry{Status: model.StatusOK, Name: "TEST-NET", Org: f.rdapOrg, Country: f.rdapCC}
	}
	r.BGP = model.BGP{Status: f.bgpStatus}
	if f.bgpStatus == "" {
		r.BGP.Status = model.StatusOK
	}
	if f.announced {
		r.BGP.Announced, r.BGP.Prefix, r.BGP.OriginASNs = true, "203.0.113.0/24", []int{f.asn}
		r.BGP.Holder, r.BGP.ASNCountry = "TEST-AS", f.asnCC
	}
	r.PeeringDB = model.PeeringDB{Status: model.NA("AS has no PeeringDB record"), ASN: f.asn}
	if f.pdbType != "" {
		r.PeeringDB = model.PeeringDB{Status: model.StatusOK, ASN: f.asn, Name: "Test Net", InfoType: f.pdbType}
	}
	r.RDNS = model.RDNS{Status: model.StatusOK, Class: model.PTRNone}
	if f.ptr != "" {
		r.RDNS.Names = []string{f.ptr}
		// Mirror probe.ClassifyPTR for the names used in these fixtures.
		switch {
		case strings.Contains(f.ptr, "vps"), strings.Contains(f.ptr, "cloud"):
			r.RDNS.Class = model.PTRHosting
		case strings.Contains(f.ptr, "cpe"), strings.Contains(f.ptr, "dyn"):
			r.RDNS.Class = model.PTRResidential
		default:
			r.RDNS.Class = model.PTRUnknown
		}
	}
	for i, u := range f.usage {
		r.Usage.Votes = append(r.Usage.Votes, model.UsageVote{Source: "db" + string(rune('a'+i)), Raw: u, Weight: 1})
	}
	for i, cc := range f.geoCC {
		r.Geo = append(r.Geo, model.GeoRecord{Source: "geo" + string(rune('a'+i)), Status: model.StatusOK, CountryCode: cc})
	}
	if f.pbl {
		r.Mail.DNSBL = []model.DNSBLResult{{Zone: "zen.spamhaus.org", Status: model.BLPolicy, Meaning: "PBL (ISP)"}}
	}
	Aggregate(r)
	return r
}

func hasEvidence(v model.Verdict, kind, substr string) bool {
	for _, e := range v.Evidence {
		if e.Kind == kind && strings.Contains(e.Text, substr) {
			return true
		}
	}
	return false
}

func TestVerdicts(t *testing.T) {
	yes, no := true, false
	cases := []struct {
		name       string
		f          fixture
		code       string
		label      string
		class      string
		native     *bool
		confidence string
		evidence   [2]string // kind, substring ("" = skip)
	}{
		{
			name: "native residential",
			f: fixture{rdapCC: "US", rdapOrg: "Comcast Cable", asn: 7922, asnCC: "US", announced: true,
				pdbType: "Cable/DSL/ISP", ptr: "c-73-1-2-3.cpe.example.net", usage: []string{"isp", "Fixed Line ISP"},
				geoCC: []string{"US", "US", "US"}, pbl: true},
			code: "native_residential", label: "Native Residential ISP", class: "residential",
			native: &yes, confidence: "high", evidence: [2]string{"support", "Cable/DSL/ISP"},
		},
		{
			name: "native datacenter",
			f: fixture{rdapCC: "DE", rdapOrg: "Hetzner Online", asn: 24940, asnCC: "DE", announced: true,
				pdbType: "NSP", ptr: "static.vps.example.de", usage: []string{"hosting", "Data Center/Web Hosting/Transit"},
				geoCC: []string{"DE", "DE"}},
			code: "native_hosting", label: "Native Datacenter / Hosting", class: "hosting",
			native: &yes, confidence: "high", evidence: [2]string{"support", "hosting naming"},
		},
		{
			name: "broadcast ip",
			f: fixture{rdapCC: "HK", rdapOrg: "Example HK Ltd", asn: 64500, asnCC: "US", announced: true,
				pdbType: "Content", usage: []string{"hosting"}, geoCC: []string{"US", "US", "HK"}},
			code: CodeBroadcast, label: "Broadcast / Swapped IP (RDAP ≠ BGP)", class: "hosting",
			native: &no, confidence: "high", evidence: [2]string{"conflict", "Registered in HK"},
		},
		{
			name: "geofeed-washed hosting",
			f: fixture{rdapCC: "US", rdapOrg: "Totally An ISP LLC", asn: 64501, asnCC: "US", announced: true,
				pdbType: "Content", ptr: "node7.cloud.example.com", usage: []string{"isp", "isp"},
				geoCC: []string{"US", "US"}},
			code: CodeWashed, label: "Suspected Geofeed-Washed Hosting (Commercial=ISP, PeeringDB/PTR=Datacenter)",
			class: "hosting", native: &yes, confidence: "high", evidence: [2]string{"conflict", "label the address ISP"},
		},
		{
			name: "washed by PTR alone is medium confidence",
			f: fixture{rdapCC: "US", asn: 64502, asnCC: "US", announced: true,
				ptr: "vps-12.example.com", usage: []string{"isp"}, geoCC: []string{"US"}},
			code: CodeWashed, label: "Suspected Geofeed-Washed Hosting (Commercial=ISP, PeeringDB/PTR=Datacenter)",
			class: "hosting", native: &yes, confidence: "medium",
		},
		{
			name: "isp label with no independent confirmation",
			f: fixture{rdapCC: "JP", asn: 64503, asnCC: "JP", announced: true,
				pdbType: "NSP", usage: []string{"isp"}, geoCC: []string{"JP"}},
			code: "native_residential", label: "Native Residential ISP", class: "residential",
			native: &yes, confidence: "medium", evidence: [2]string{"info", "neutral between access and hosting"},
		},
		{
			name: "mobile carrier",
			f: fixture{rdapCC: "KR", asn: 64504, asnCC: "KR", announced: true,
				pdbType: "Cable/DSL/ISP", usage: []string{"Mobile ISP", "mobile"}, geoCC: []string{"KR"}},
			code: "native_mobile", label: "Native Mobile Carrier", class: "mobile", native: &yes, confidence: "high",
		},
		{
			name: "hosting label disputed by access infrastructure",
			f: fixture{rdapCC: "FR", asn: 64505, asnCC: "FR", announced: true,
				pdbType: "Cable/DSL/ISP", ptr: "dyn-1-2-3-4.example.fr", usage: []string{"hosting"}, geoCC: []string{"FR"}},
			code: CodeDisputed, label: "Likely Residential ISP (commercial Hosting label disputed)",
			class: "residential", native: &yes, confidence: "low",
		},
		{
			name: "unannounced",
			f:    fixture{rdapCC: "US", usage: []string{"isp"}, geoCC: []string{"US"}},
			code: CodeUnannounced, label: "Not Announced in BGP (unrouted address)", class: "unknown",
			native: &yes, confidence: "high",
		},
		{
			name: "everything failed",
			f:    fixture{bgpStatus: model.NA("timeout")},
			code: CodeInconclusive, label: "Inconclusive (insufficient independent evidence)", class: "unknown",
			confidence: "low",
		},
		{
			name: "no registry country leaves nativity open",
			f: fixture{asn: 64506, announced: true, pdbType: "Content", usage: []string{"hosting"},
				geoCC: []string{"SG"}},
			code: "hosting", label: "Datacenter / Hosting (nativity unverified)", class: "hosting", confidence: "high",
		},
		{
			name: "education network",
			f: fixture{rdapCC: "US", asn: 64507, asnCC: "US", announced: true,
				pdbType: "Educational/Research", usage: []string{"education"}, geoCC: []string{"US"}},
			code: "native_education", label: "Native Education / Research Network", class: "education",
			native: &yes, confidence: "high",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			v := Evaluate(build(c.f))
			if v.Code != c.code {
				t.Errorf("code = %q, want %q", v.Code, c.code)
			}
			if v.Label != c.label {
				t.Errorf("label = %q, want %q", v.Label, c.label)
			}
			if v.Class != c.class {
				t.Errorf("class = %q, want %q", v.Class, c.class)
			}
			if v.Confidence != c.confidence {
				t.Errorf("confidence = %q, want %q", v.Confidence, c.confidence)
			}
			switch {
			case c.native == nil && v.Native != nil:
				t.Errorf("native = %v, want undetermined", *v.Native)
			case c.native != nil && (v.Native == nil || *v.Native != *c.native):
				t.Errorf("native = %v, want %v", v.Native, *c.native)
			}
			if c.evidence[1] != "" && !hasEvidence(v, c.evidence[0], c.evidence[1]) {
				t.Errorf("missing %s evidence containing %q in %+v", c.evidence[0], c.evidence[1], v.Evidence)
			}
			if len(v.Layers) != 6 {
				t.Errorf("layers = %d, want 6", len(v.Layers))
			}
		})
	}
}

func TestPBLIsSupportingContext(t *testing.T) {
	v := Evaluate(build(fixture{rdapCC: "US", asn: 7922, asnCC: "US", announced: true,
		pdbType: "Cable/DSL/ISP", usage: []string{"isp"}, geoCC: []string{"US"}, pbl: true}))
	if !hasEvidence(v, "info", "Spamhaus PBL") {
		t.Errorf("PBL note missing: %+v", v.Evidence)
	}
}

func TestAggregate(t *testing.T) {
	r := &model.IPReport{}
	r.AddUsage("a", "Data Center/Web Hosting/Transit", 1)
	r.AddUsage("b", "isp (weak: no other flag)", 0.5)
	r.AddUsage("c", "isp", 0.5)
	r.AddUsage("d", "gibberish", 5)
	r.AddSignal("x", "vpn", false)
	r.AddSignal("y", "vpn", true)
	r.AddSignal("x", "tor", false)
	Aggregate(r)

	if r.Usage.Consensus != UsageHosting { // 1.0 vs 1.0: the tie goes to hosting
		t.Errorf("consensus = %q", r.Usage.Consensus)
	}
	flags := map[string]*bool{}
	for _, f := range r.Risk {
		flags[f.Name] = f.Detected
	}
	if len(r.Risk) != len(RiskFlags) {
		t.Fatalf("risk flags = %d", len(r.Risk))
	}
	if flags["vpn"] == nil || !*flags["vpn"] {
		t.Error("vpn must be detected when any source says so")
	}
	if flags["tor"] == nil || *flags["tor"] {
		t.Error("tor must be a definite no")
	}
	if flags["relay"] != nil {
		t.Error("relay has no source and must stay undetermined")
	}
}

func TestNormalizeUsage(t *testing.T) {
	cases := map[string]string{
		"Data Center/Web Hosting/Transit": UsageHosting,
		"Content Delivery Network":        UsageHosting,
		"Fixed Line ISP":                  UsageISP,
		"Mobile ISP":                      UsageMobile,
		"University/College/School":       UsageEducation,
		"Commercial":                      UsageBusiness,
		"government":                      UsageBusiness,
		"isp":                             UsageISP,
		"":                                "",
	}
	for raw, want := range cases {
		if got := NormalizeUsage(raw); got != want {
			t.Errorf("NormalizeUsage(%q) = %q, want %q", raw, got, want)
		}
	}
}
