// SPDX-License-Identifier: GPL-3.0-or-later

// Package audit turns raw probe results into conclusions: the aggregated
// usage type and risk flags, and the carrier reality verdict.
package audit

import (
	"sort"
	"strings"

	"github.com/Link2theWorld/ipmint/internal/model"
)

// Normalised usage types.
const (
	UsageISP       = "isp"
	UsageHosting   = "hosting"
	UsageBusiness  = "business"
	UsageEducation = "education"
	UsageMobile    = "mobile"
)

// RiskFlags is the fixed display order of the aggregated risk factors.
var RiskFlags = []string{"proxy", "vpn", "tor", "relay", "datacenter", "abuser"}

// usagePriority breaks ties conservatively: hosting wins over access labels.
var usagePriority = []string{UsageHosting, UsageMobile, UsageISP, UsageBusiness, UsageEducation}

// NormalizeUsage maps a source-specific usage label to a normalised type, or
// "" when the label carries no usable meaning.
func NormalizeUsage(raw string) string {
	s := strings.ToLower(raw)
	has := func(subs ...string) bool {
		for _, sub := range subs {
			if strings.Contains(s, sub) {
				return true
			}
		}
		return false
	}
	switch {
	case has("hosting", "data center", "datacenter", "cdn", "content delivery", "cloud", "vpn"):
		return UsageHosting
	case has("mobile", "cellular", "wireless"):
		return UsageMobile
	case has("isp", "fixed line", "residential", "broadband"):
		return UsageISP
	case has("edu", "university", "school", "college", "library"):
		return UsageEducation
	case has("business", "commercial", "enterprise", "organization", "government", "banking", "military"):
		return UsageBusiness
	}
	return ""
}

// Aggregate fills rep.Usage.Consensus and rep.Risk from the per-source votes
// and signals the probers recorded. It must run after all probers finished.
func Aggregate(rep *model.IPReport) {
	rep.Update(func(r *model.IPReport) {
		weights := map[string]float64{}
		for i := range r.Usage.Votes {
			v := &r.Usage.Votes[i]
			v.Type = NormalizeUsage(v.Raw)
			if v.Type != "" {
				weights[v.Type] += v.Weight
			}
		}
		sort.SliceStable(r.Usage.Votes, func(i, j int) bool { return r.Usage.Votes[i].Source < r.Usage.Votes[j].Source })
		best, bestW := "", 0.0
		for _, t := range usagePriority {
			if weights[t] > bestW {
				best, bestW = t, weights[t]
			}
		}
		r.Usage.Consensus = best

		sort.SliceStable(r.Signals, func(i, j int) bool {
			if r.Signals[i].Flag != r.Signals[j].Flag {
				return r.Signals[i].Flag < r.Signals[j].Flag
			}
			return r.Signals[i].Source < r.Signals[j].Source
		})
		r.Risk = r.Risk[:0]
		for _, name := range RiskFlags {
			flag := model.RiskFlag{Name: name}
			for _, s := range r.Signals {
				if s.Flag != name {
					continue
				}
				if flag.Sources == nil {
					flag.Sources = map[string]bool{}
				}
				flag.Sources[s.Source] = s.Value
				if flag.Detected == nil {
					flag.Detected = new(bool)
				}
				if s.Value {
					*flag.Detected = true
				}
			}
			r.Risk = append(r.Risk, flag)
		}

		order := map[string]int{"ipinfo.io": 0, "ip-api.com": 1, "ipapi.is": 2, "proxycheck.io": 3, "ipquery.io": 4}
		sort.SliceStable(r.Geo, func(i, j int) bool { return order[r.Geo[i].Source] < order[r.Geo[j].Source] })
	})
}
