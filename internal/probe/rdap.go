// SPDX-License-Identifier: GPL-3.0-or-later

package probe

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/Link2theWorld/ipmint/internal/model"
	"github.com/Link2theWorld/ipmint/internal/netutil"
)

// Registry audits the registration record of an address: structured RDAP
// first, raw port-43 WHOIS as a fallback for failures and missing fields.
type Registry struct {
	HTTP    *http.Client
	BaseURL string       // RDAP bootstrap, default https://rdap.org
	Whois   *WhoisClient // nil disables the fallback
	Timeout time.Duration
}

func (p *Registry) Name() string { return "rdap" }

func (p *Registry) Probe(ctx context.Context, ip netip.Addr, rep *model.IPReport) {
	reg, rdapErr := p.queryRDAP(ctx, ip)
	if rdapErr == nil && registryComplete(reg) {
		reg.Status, reg.Source = model.StatusOK, "rdap"
		rep.Update(func(r *model.IPReport) { r.Registry = reg })
		return
	}

	var whoisErr error = errors.New("fallback disabled")
	if p.Whois != nil {
		var w model.Registry
		w, whoisErr = p.Whois.Lookup(ctx, ip)
		if whoisErr == nil {
			reg = mergeRegistry(reg, w)
		}
	}

	switch {
	case rdapErr == nil && whoisErr == nil:
		reg.Status, reg.Source = model.StatusOK, "rdap+whois"
	case rdapErr == nil:
		reg.Status, reg.Source = model.StatusOK, "rdap"
		reg.Note = "RDAP record incomplete; WHOIS fallback failed: " + netutil.Reason(whoisErr)
	case whoisErr == nil:
		reg.Status, reg.Source = model.StatusOK, "whois"
		reg.Note = "RDAP failed: " + netutil.Reason(rdapErr)
	default:
		reg = model.Registry{Status: model.NA(fmt.Sprintf("rdap: %s; whois: %s", netutil.Reason(rdapErr), netutil.Reason(whoisErr)))}
	}
	rep.Update(func(r *model.IPReport) { r.Registry = reg })
}

func registryComplete(r model.Registry) bool {
	return r.Name != "" && r.Org != "" && r.Country != "" && r.AbuseEmail != ""
}

// mergeRegistry fills the empty fields of a with values from b.
func mergeRegistry(a, b model.Registry) model.Registry {
	fill := func(dst *string, src string) {
		if *dst == "" {
			*dst = src
		}
	}
	fill(&a.Server, b.Server)
	fill(&a.Handle, b.Handle)
	fill(&a.Name, b.Name)
	fill(&a.Country, b.Country)
	fill(&a.Type, b.Type)
	fill(&a.Org, b.Org)
	fill(&a.AbuseEmail, b.AbuseEmail)
	fill(&a.Range, b.Range)
	fill(&a.CIDR, b.CIDR)
	fill(&a.Registered, b.Registered)
	fill(&a.LastChanged, b.LastChanged)
	return a
}

type rdapEntity struct {
	Handle   string            `json:"handle"`
	Roles    []string          `json:"roles"`
	VCard    []json.RawMessage `json:"vcardArray"`
	Entities []rdapEntity      `json:"entities"`
}

type rdapNetwork struct {
	ErrorCode    int      `json:"errorCode"`
	Title        string   `json:"title"`
	Handle       string   `json:"handle"`
	Name         string   `json:"name"`
	Country      string   `json:"country"`
	Type         string   `json:"type"`
	StartAddress string   `json:"startAddress"`
	EndAddress   string   `json:"endAddress"`
	Status       []string `json:"status"`
	Events       []struct {
		Action string `json:"eventAction"`
		Date   string `json:"eventDate"`
	} `json:"events"`
	Entities []rdapEntity `json:"entities"`
	Remarks  []struct {
		Title       string   `json:"title"`
		Description []string `json:"description"`
	} `json:"remarks"`
	CIDRs []struct {
		V4     string `json:"v4prefix"`
		V6     string `json:"v6prefix"`
		Length int    `json:"length"`
	} `json:"cidr0_cidrs"`
}

func (p *Registry) queryRDAP(ctx context.Context, ip netip.Addr) (model.Registry, error) {
	ctx, cancel := context.WithTimeout(ctx, orTimeout(p.Timeout))
	defer cancel()
	var out rdapNetwork
	u := orString(p.BaseURL, "https://rdap.org") + "/ip/" + ip.String()
	resp, err := netutil.GetJSON(ctx, p.HTTP, u, map[string]string{"Accept": "application/rdap+json, application/json"}, &out)
	if err != nil {
		return model.Registry{}, err
	}
	if out.ErrorCode != 0 {
		return model.Registry{}, &netutil.HTTPError{Status: out.ErrorCode}
	}
	reg := parseRDAP(out)
	if resp.URL != nil {
		reg.Server = resp.URL.Host
	}
	if reg.Handle == "" && reg.Name == "" {
		return reg, errors.New("empty RDAP record")
	}
	return reg, nil
}

func parseRDAP(n rdapNetwork) model.Registry {
	reg := model.Registry{
		Handle:  n.Handle,
		Name:    n.Name,
		Country: normCountry(n.Country),
		Type:    n.Type,
	}
	if reg.Type == "" && len(n.Status) > 0 {
		reg.Type = strings.Join(n.Status, ", ")
	}
	if n.StartAddress != "" {
		reg.Range = n.StartAddress + " - " + n.EndAddress
	}
	var cidrs []string
	for _, c := range n.CIDRs {
		if pfx := c.V4 + c.V6; pfx != "" {
			cidrs = append(cidrs, fmt.Sprintf("%s/%d", pfx, c.Length))
		}
	}
	reg.CIDR = strings.Join(cidrs, ", ")
	for _, e := range n.Events {
		switch strings.ToLower(e.Action) {
		case "registration":
			reg.Registered = shortDate(e.Date)
		case "last changed":
			reg.LastChanged = shortDate(e.Date)
		}
	}

	byRole := map[string]vcard{}
	collectEntities(n.Entities, byRole, 0)
	if v, ok := byRole["registrant"]; ok {
		reg.Org = v.displayName()
		if reg.Country == "" {
			reg.Country = normCountry(v.Country)
		}
	}
	if v, ok := byRole["abuse"]; ok {
		reg.AbuseEmail = v.Email
	}
	if reg.Org == "" {
		// RIPE and APNIC keep the free-text "descr" lines in remarks.
		for _, r := range n.Remarks {
			if len(r.Description) > 0 && strings.TrimSpace(r.Description[0]) != "" {
				reg.Org = strings.TrimSpace(r.Description[0])
				break
			}
		}
	}
	return reg
}

type vcard struct {
	FN      string
	Org     string
	Email   string
	Country string
}

func (v vcard) displayName() string {
	if v.FN != "" {
		return v.FN
	}
	return v.Org
}

// collectEntities walks the entity tree and keeps the first entity per role.
func collectEntities(ents []rdapEntity, byRole map[string]vcard, depth int) {
	if depth > 4 {
		return
	}
	for _, e := range ents {
		v := parseVCard(e.VCard)
		for _, role := range e.Roles {
			role = strings.ToLower(role)
			if old, seen := byRole[role]; !seen || (role == "abuse" && old.Email == "" && v.Email != "") {
				byRole[role] = v
			}
		}
		collectEntities(e.Entities, byRole, depth+1)
	}
}

// parseVCard reads a jCard: ["vcard", [[name, params, type, value], ...]].
func parseVCard(raw []json.RawMessage) vcard {
	var v vcard
	if len(raw) < 2 {
		return v
	}
	var props [][]json.RawMessage
	if json.Unmarshal(raw[1], &props) != nil {
		return v
	}
	for _, p := range props {
		if len(p) < 4 {
			continue
		}
		var name string
		_ = json.Unmarshal(p[0], &name)
		switch strings.ToLower(name) {
		case "fn":
			_ = json.Unmarshal(p[3], &v.FN)
		case "org":
			var s flexString
			_ = json.Unmarshal(p[3], &s)
			v.Org = string(s)
		case "email":
			if v.Email == "" {
				_ = json.Unmarshal(p[3], &v.Email)
			}
		case "adr":
			var parts []json.RawMessage
			if json.Unmarshal(p[3], &parts) == nil && len(parts) >= 7 {
				var c flexString
				_ = json.Unmarshal(parts[6], &c)
				v.Country = strings.TrimSpace(string(c))
			}
			if v.Country == "" {
				var params struct {
					Label string `json:"label"`
				}
				_ = json.Unmarshal(p[1], &params)
				lines := strings.Split(strings.TrimSpace(params.Label), "\n")
				v.Country = strings.TrimSpace(lines[len(lines)-1])
			}
		}
	}
	return v
}

func shortDate(s string) string {
	s = strings.TrimSpace(s)
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.UTC().Format("2006-01-02")
	}
	if len(s) >= 10 && s[4] == '-' && s[7] == '-' {
		return s[:10]
	}
	if len(s) == 8 && strings.Trim(s, "0123456789") == "" { // 20060102
		return s[:4] + "-" + s[4:6] + "-" + s[6:]
	}
	return s
}

// countryNames maps the country names registries print in postal addresses to
// ISO 3166-1 alpha-2 codes. Unknown names are kept verbatim.
var countryNames = map[string]string{
	"united states": "US", "united states of america": "US", "usa": "US",
	"canada": "CA", "united kingdom": "GB", "germany": "DE", "france": "FR",
	"netherlands": "NL", "japan": "JP", "china": "CN", "hong kong": "HK",
	"singapore": "SG", "australia": "AU", "korea, republic of": "KR",
	"south korea": "KR", "taiwan": "TW", "india": "IN", "brazil": "BR",
	"russian federation": "RU", "russia": "RU", "mexico": "MX", "italy": "IT",
	"spain": "ES", "sweden": "SE", "switzerland": "CH", "ireland": "IE",
	"puerto rico": "PR", "jamaica": "JM", "bahamas": "BS", "barbados": "BB",
	"seychelles": "SC", "south africa": "ZA", "turkey": "TR", "poland": "PL",
}

func normCountry(s string) string {
	s = strings.TrimSpace(s)
	if len(s) == 2 {
		return strings.ToUpper(s)
	}
	if cc, ok := countryNames[strings.ToLower(s)]; ok {
		return cc
	}
	return s
}
