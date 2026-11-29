// SPDX-License-Identifier: GPL-3.0-or-later

// Package model defines the unified, JSON-serialisable audit report.
package model

import (
	"fmt"
	"sync"
	"time"
)

// StatusOK marks a section whose data source answered successfully.
const StatusOK = "ok"

// NA formats the status of a section whose data source failed.
func NA(reason string) string {
	if reason == "" {
		return "N/A"
	}
	return fmt.Sprintf("N/A (%s)", reason)
}

// Skipped formats the status of a section that was deliberately not run.
func Skipped(reason string) string {
	return fmt.Sprintf("Skipped (%s)", reason)
}

// Report is the top-level document produced by one run.
type Report struct {
	Tool        string      `json:"tool"`
	Version     string      `json:"version"`
	GeneratedAt time.Time   `json:"generated_at"`
	Mode        string      `json:"mode"` // "local" or "target"
	Proxy       string      `json:"proxy,omitempty"`
	Interface   string      `json:"interface,omitempty"`
	DurationMS  int64       `json:"duration_ms"`
	Warnings    []string    `json:"warnings,omitempty"`
	Results     []*IPReport `json:"results"`
}

// IPReport holds every finding about a single IP address.
//
// Probers run concurrently and must mutate the report through Update (or the
// Add* helpers) so writes are serialised.
type IPReport struct {
	mu sync.Mutex

	IP     string `json:"ip"`
	Family int    `json:"family"`

	Geo       []GeoRecord `json:"geolocation"`
	Registry  Registry    `json:"registry"`
	BGP       BGP         `json:"bgp"`
	PeeringDB PeeringDB   `json:"peeringdb"`
	RDNS      RDNS        `json:"rdns"`
	Verdict   Verdict     `json:"carrier_verdict"`

	Usage     Usage      `json:"usage"`
	Risk      []RiskFlag `json:"risk_flags"`
	AbuseIPDB AbuseIPDB  `json:"abuseipdb"`
	CleanTalk CleanTalk  `json:"cleantalk"`

	ServicesStatus string    `json:"services_status"`
	Services       []Service `json:"services"`
	Mail           Mail      `json:"mail"`

	Notes []string `json:"notes,omitempty"`

	// Signals are the raw per-source risk observations behind Risk.
	Signals []RiskSignal `json:"risk_signals,omitempty"`
}

// Update runs fn while holding the report lock.
func (r *IPReport) Update(fn func(r *IPReport)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	fn(r)
}

// AddUsage records one source's opinion about the IP usage type.
func (r *IPReport) AddUsage(source, raw string, weight float64) {
	r.Update(func(r *IPReport) {
		r.Usage.Votes = append(r.Usage.Votes, UsageVote{Source: source, Raw: raw, Weight: weight})
	})
}

// AddSignal records one source's opinion about a boolean risk factor.
func (r *IPReport) AddSignal(source, flag string, value bool) {
	r.Update(func(r *IPReport) {
		r.Signals = append(r.Signals, RiskSignal{Source: source, Flag: flag, Value: value})
	})
}

// AddNote appends a free-form note to the report.
func (r *IPReport) AddNote(note string) {
	r.Update(func(r *IPReport) { r.Notes = append(r.Notes, note) })
}

// BestASN returns the BGP origin ASN, or the most common ASN reported by the
// geolocation sources when no live BGP data is available. Zero means unknown.
func (r *IPReport) BestASN() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.BGP.OriginASNs) > 0 {
		return r.BGP.OriginASNs[0]
	}
	counts := map[int]int{}
	best, bestN := 0, 0
	for _, g := range r.Geo {
		if g.ASN == 0 {
			continue
		}
		counts[g.ASN]++
		if counts[g.ASN] > bestN {
			best, bestN = g.ASN, counts[g.ASN]
		}
	}
	return best
}

// GeoRecord is one IP metadata source's view of the address.
type GeoRecord struct {
	Source      string   `json:"source"`
	Status      string   `json:"status"`
	ASN         int      `json:"asn,omitempty"`
	ASOrg       string   `json:"as_org,omitempty"`
	ISP         string   `json:"isp,omitempty"`
	Country     string   `json:"country,omitempty"`
	CountryCode string   `json:"country_code,omitempty"`
	Region      string   `json:"region,omitempty"`
	City        string   `json:"city,omitempty"`
	Timezone    string   `json:"timezone,omitempty"`
	Latitude    *float64 `json:"latitude,omitempty"`
	Longitude   *float64 `json:"longitude,omitempty"`
}

// Registry is the RDAP / WHOIS registration record.
type Registry struct {
	Status      string `json:"status"`
	Source      string `json:"source,omitempty"` // "rdap", "whois", "rdap+whois"
	Server      string `json:"server,omitempty"`
	Handle      string `json:"handle,omitempty"`
	Name        string `json:"name,omitempty"`
	Country     string `json:"country,omitempty"`
	Type        string `json:"type,omitempty"`
	Org         string `json:"org,omitempty"`
	AbuseEmail  string `json:"abuse_email,omitempty"`
	Range       string `json:"range,omitempty"`
	CIDR        string `json:"cidr,omitempty"`
	Registered  string `json:"registered,omitempty"`
	LastChanged string `json:"last_changed,omitempty"`
	Note        string `json:"note,omitempty"`
}

// Neighbour is an adjacent ASN seen in BGP.
type Neighbour struct {
	ASN   int    `json:"asn"`
	Name  string `json:"name,omitempty"`
	Power int    `json:"power,omitempty"`
}

// BGP is the live routing-table view of the address.
type BGP struct {
	Status         string      `json:"status"`
	Announced      bool        `json:"announced"`
	Prefix         string      `json:"prefix,omitempty"`
	OriginASNs     []int       `json:"origin_asns,omitempty"`
	Holder         string      `json:"holder,omitempty"`
	ASNCountry     string      `json:"asn_country,omitempty"`
	UpstreamStatus string      `json:"upstream_status,omitempty"`
	Upstreams      []Neighbour `json:"upstreams,omitempty"`
}

// PeeringDB is the self-declared identity of the origin network.
type PeeringDB struct {
	Status        string   `json:"status"`
	ASN           int      `json:"asn,omitempty"`
	Name          string   `json:"name,omitempty"`
	AKA           string   `json:"aka,omitempty"`
	InfoType      string   `json:"info_type,omitempty"`
	InfoTypes     []string `json:"info_types,omitempty"`
	InfoScope     string   `json:"info_scope,omitempty"`
	InfoTraffic   string   `json:"info_traffic,omitempty"`
	PolicyGeneral string   `json:"policy_general,omitempty"`
	IXCount       int      `json:"ix_count"`
	FacCount      int      `json:"fac_count"`
	Website       string   `json:"website,omitempty"`
}

// PTR classes.
const (
	PTRResidential = "residential"
	PTRHosting     = "hosting"
	PTRUnknown     = "unknown"
	PTRNone        = "none"
)

// RDNS is the reverse-DNS view of the address.
type RDNS struct {
	Status string   `json:"status"`
	Names  []string `json:"names,omitempty"`
	Class  string   `json:"class,omitempty"`
	Tokens []string `json:"tokens,omitempty"`
}

// UsageVote is one source's raw usage-type label.
type UsageVote struct {
	Source string  `json:"source"`
	Raw    string  `json:"raw"`
	Type   string  `json:"type,omitempty"` // normalised
	Weight float64 `json:"weight"`
}

// Usage aggregates IP usage classification across sources.
type Usage struct {
	Consensus string      `json:"consensus,omitempty"` // isp|hosting|business|education|mobile
	Votes     []UsageVote `json:"votes,omitempty"`
}

// RiskSignal is one source's raw opinion about a risk factor.
type RiskSignal struct {
	Source string `json:"source"`
	Flag   string `json:"flag"`
	Value  bool   `json:"value"`
}

// RiskFlag is an aggregated boolean risk factor.
type RiskFlag struct {
	Name     string          `json:"name"`
	Detected *bool           `json:"detected"` // nil = no source could tell
	Sources  map[string]bool `json:"sources,omitempty"`
}

// CategoryCount is an AbuseIPDB report category tally.
type CategoryCount struct {
	ID    int    `json:"id"`
	Name  string `json:"name"`
	Count int    `json:"count"`
}

// AbuseIPDB is the AbuseIPDB v2 check result.
type AbuseIPDB struct {
	Status        string          `json:"status"`
	Link          string          `json:"link"`
	Score         int             `json:"abuse_confidence_score"`
	TotalReports  int             `json:"total_reports"`
	DistinctUsers int             `json:"num_distinct_users"`
	UsageType     string          `json:"usage_type,omitempty"`
	ISP           string          `json:"isp,omitempty"`
	Domain        string          `json:"domain,omitempty"`
	CountryCode   string          `json:"country_code,omitempty"`
	IsTor         bool            `json:"is_tor"`
	IsWhitelisted bool            `json:"is_whitelisted"`
	LastReported  string          `json:"last_reported_at,omitempty"`
	TopCategories []CategoryCount `json:"top_categories,omitempty"`
}

// CleanTalk is the CleanTalk spam_check result.
type CleanTalk struct {
	Status      string  `json:"status"`
	Link        string  `json:"link"`
	Appears     bool    `json:"appears"`
	InSecurity  bool    `json:"in_security"`
	InAntispam  bool    `json:"in_antispam"`
	Frequency   int     `json:"frequency"`
	SpamRate    float64 `json:"spam_rate"`
	Updated     string  `json:"updated,omitempty"`
	NetworkType string  `json:"network_type,omitempty"`
	Country     string  `json:"country,omitempty"`
}

// LayerVote is one verification layer's observation in the carrier verdict.
type LayerVote struct {
	Layer    string `json:"layer"`
	Observed string `json:"observed"`
	Reads    string `json:"reads_as,omitempty"`
}

// Evidence is one reasoning step behind the verdict.
type Evidence struct {
	Kind string `json:"kind"` // "support", "conflict", "info"
	Text string `json:"text"`
}

// Verdict is the carrier reality cross-verification outcome.
type Verdict struct {
	Code       string      `json:"code"`
	Label      string      `json:"label"`
	Class      string      `json:"class"`  // residential|mobile|hosting|business|education|unknown
	Native     *bool       `json:"native"` // nil = could not be determined
	Confidence string      `json:"confidence"`
	Layers     []LayerVote `json:"layers"`
	Evidence   []Evidence  `json:"evidence"`
}

// Service statuses.
const (
	SvcAvailable = "available"
	SvcFull      = "full_unlock"
	SvcOriginals = "originals_only"
	SvcBlocked   = "blocked"
	SvcPartial   = "restricted"
	SvcUnknown   = "unknown"
	SvcNA        = "n/a"
)

// Service is the accessibility result for one streaming or AI service.
type Service struct {
	Name     string `json:"name"`
	Category string `json:"category"` // "ai" or "streaming"
	Status   string `json:"status"`
	Region   string `json:"region,omitempty"`
	Detail   string `json:"detail,omitempty"`
}

// PortTarget is a single outbound port 25 dial attempt.
type PortTarget struct {
	Host   string `json:"host"`
	Open   bool   `json:"open"`
	Banner string `json:"banner,omitempty"`
	Error  string `json:"error,omitempty"`
}

// Port25 summarises outbound SMTP reachability.
type Port25 struct {
	Status  string       `json:"status"` // open|blocked|partial|Skipped (...)|N/A (...)
	Targets []PortTarget `json:"targets,omitempty"`
}

// DNSBL statuses.
const (
	BLClean   = "clean"
	BLListed  = "listed"
	BLPolicy  = "policy" // policy-only listing (e.g. Spamhaus PBL)
	BLRefused = "refused"
)

// DNSBLResult is the answer of one blacklist zone.
type DNSBLResult struct {
	Zone    string   `json:"zone"`
	Status  string   `json:"status"`
	Codes   []string `json:"codes,omitempty"`
	Meaning string   `json:"meaning,omitempty"`
}

// Mail groups the mail-related checks.
type Mail struct {
	Port25 Port25        `json:"port25"`
	DNSBL  []DNSBLResult `json:"dnsbl"`
}
