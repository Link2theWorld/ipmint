// SPDX-License-Identifier: GPL-3.0-or-later

package probe

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"time"

	"github.com/Link2theWorld/ipmint/internal/model"
	"github.com/Link2theWorld/ipmint/internal/netutil"
)

// AbuseIPDB queries the AbuseIPDB v2 "check" endpoint. Without a key it only
// records the manual lookup link.
type AbuseIPDB struct {
	HTTP    *http.Client
	BaseURL string // default https://api.abuseipdb.com/api/v2
	Key     string
	Timeout time.Duration
}

func (p *AbuseIPDB) Name() string { return "abuseipdb" }

// abuseCategories names the AbuseIPDB report category IDs.
var abuseCategories = map[int]string{
	1: "DNS Compromise", 2: "DNS Poisoning", 3: "Fraud Orders", 4: "DDoS Attack",
	5: "FTP Brute-Force", 6: "Ping of Death", 7: "Phishing", 8: "Fraud VoIP",
	9: "Open Proxy", 10: "Web Spam", 11: "Email Spam", 12: "Blog Spam",
	13: "VPN IP", 14: "Port Scan", 15: "Hacking", 16: "SQL Injection",
	17: "Spoofing", 18: "Brute-Force", 19: "Bad Web Bot", 20: "Exploited Host",
	21: "Web App Attack", 22: "SSH", 23: "IoT Targeted",
}

func (p *AbuseIPDB) Probe(ctx context.Context, ip netip.Addr, rep *model.IPReport) {
	res := model.AbuseIPDB{Link: "https://www.abuseipdb.com/check/" + ip.String()}
	defer func() { rep.Update(func(r *model.IPReport) { r.AbuseIPDB = res }) }()
	if p.Key == "" {
		res.Status = model.Skipped("set ABUSEIPDB_API_KEY")
		return
	}

	ctx, cancel := context.WithTimeout(ctx, orTimeout(p.Timeout))
	defer cancel()
	var out struct {
		Data struct {
			Score         flexInt `json:"abuseConfidenceScore"`
			CountryCode   string  `json:"countryCode"`
			UsageType     string  `json:"usageType"`
			ISP           string  `json:"isp"`
			Domain        string  `json:"domain"`
			IsTor         bool    `json:"isTor"`
			IsWhitelisted bool    `json:"isWhitelisted"`
			TotalReports  flexInt `json:"totalReports"`
			DistinctUsers flexInt `json:"numDistinctUsers"`
			LastReported  string  `json:"lastReportedAt"`
			Reports       []struct {
				Categories []int `json:"categories"`
			} `json:"reports"`
		} `json:"data"`
		Errors []struct {
			Detail string `json:"detail"`
		} `json:"errors"`
	}
	q := url.Values{"ipAddress": {ip.String()}, "maxAgeInDays": {"90"}}
	u := orString(p.BaseURL, "https://api.abuseipdb.com/api/v2") + "/check?" + q.Encode() + "&verbose"
	_, err := netutil.GetJSON(ctx, p.HTTP, u, map[string]string{"Key": p.Key}, &out)
	if err == nil && len(out.Errors) > 0 {
		err = errors.New(out.Errors[0].Detail)
	}
	if err != nil {
		res.Status = model.NA(netutil.Reason(err))
		return
	}
	d := out.Data
	res.Status = model.StatusOK
	res.Score = int(d.Score)
	res.TotalReports = int(d.TotalReports)
	res.DistinctUsers = int(d.DistinctUsers)
	res.UsageType, res.ISP, res.Domain = d.UsageType, d.ISP, d.Domain
	res.CountryCode = d.CountryCode
	res.IsTor, res.IsWhitelisted = d.IsTor, d.IsWhitelisted
	res.LastReported = shortDate(d.LastReported)

	counts := map[int]int{}
	for _, r := range d.Reports {
		for _, c := range r.Categories {
			counts[c]++
		}
	}
	for id, n := range counts {
		name := abuseCategories[id]
		if name == "" {
			name = fmt.Sprintf("Category %d", id)
		}
		res.TopCategories = append(res.TopCategories, model.CategoryCount{ID: id, Name: name, Count: n})
	}
	sort.Slice(res.TopCategories, func(i, j int) bool {
		a, b := res.TopCategories[i], res.TopCategories[j]
		if a.Count != b.Count {
			return a.Count > b.Count
		}
		return a.ID < b.ID
	})
	if len(res.TopCategories) > 5 {
		res.TopCategories = res.TopCategories[:5]
	}

	if d.UsageType != "" {
		rep.AddUsage(p.Name(), d.UsageType, 1)
	}
	rep.AddSignal(p.Name(), "tor", d.IsTor)
	rep.AddSignal(p.Name(), "abuser", res.Score >= 25)
}
