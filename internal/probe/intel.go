// SPDX-License-Identifier: GPL-3.0-or-later

package probe

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/Link2theWorld/ipmint/internal/model"
	"github.com/Link2theWorld/ipmint/internal/netutil"
)

// IPAPIIs queries ipapi.is. The keyless tier answers with a reduced, flat
// record; with a key the answer carries usage types and risk booleans. Both
// shapes are accepted.
type IPAPIIs struct {
	HTTP    *http.Client
	BaseURL string
	Key     string // optional
	Timeout time.Duration
}

func (p *IPAPIIs) Name() string { return "ipapi.is" }

func (p *IPAPIIs) Probe(ctx context.Context, ip netip.Addr, rep *model.IPReport) {
	rec := model.GeoRecord{Source: p.Name(), Status: model.StatusOK}
	defer func() { rep.Update(func(r *model.IPReport) { r.Geo = append(r.Geo, rec) }) }()

	ctx, cancel := context.WithTimeout(ctx, orTimeout(p.Timeout))
	defer cancel()
	var out struct {
		Error        string          `json:"error"`
		IsBogon      bool            `json:"is_bogon"`
		IsMobile     *bool           `json:"is_mobile"`
		IsDatacenter *bool           `json:"is_datacenter"`
		IsTor        *bool           `json:"is_tor"`
		IsProxy      *bool           `json:"is_proxy"`
		IsVPN        *bool           `json:"is_vpn"`
		IsAbuser     *bool           `json:"is_abuser"`
		Company      json.RawMessage `json:"company"`
		ASN          json.RawMessage `json:"asn"`
		Location     struct {
			Country     string    `json:"country"`
			CountryCode string    `json:"country_code"`
			State       string    `json:"state"`
			City        string    `json:"city"`
			Latitude    flexFloat `json:"latitude"`
			Longitude   flexFloat `json:"longitude"`
			Timezone    string    `json:"timezone"`
		} `json:"location"`
		// Flat (keyless) shape.
		City     string    `json:"city"`
		Region   string    `json:"region"`
		Country  string    `json:"country"`
		Lat      flexFloat `json:"lat"`
		Lon      flexFloat `json:"lon"`
		Timezone string    `json:"timezone"`
	}
	q := url.Values{"q": {ip.String()}}
	if p.Key != "" {
		q.Set("key", p.Key)
	}
	u := orString(p.BaseURL, "https://api.ipapi.is") + "/?" + q.Encode()
	if _, err := netutil.GetJSON(ctx, p.HTTP, u, nil, &out); err != nil {
		rec.Status = model.NA(netutil.Reason(err))
		return
	}
	if out.Error != "" {
		rec.Status = model.NA(netutil.Reason(errors.New(out.Error)))
		return
	}
	if out.IsBogon {
		rec.Status = model.NA("bogon address")
		return
	}

	var company struct {
		Name string `json:"name"`
		Type string `json:"type"`
	}
	if json.Unmarshal(out.Company, &company) != nil {
		_ = json.Unmarshal(out.Company, &company.Name)
	}
	var asn struct {
		ASN  flexInt `json:"asn"`
		Org  string  `json:"org"`
		Type string  `json:"type"`
	}
	if json.Unmarshal(out.ASN, &asn) == nil {
		rec.ASN, rec.ASOrg = int(asn.ASN), asn.Org
	} else {
		var s string
		_ = json.Unmarshal(out.ASN, &s)
		rec.ASN, rec.ASOrg = parseASOrg(s)
	}
	rec.ISP = company.Name

	loc := out.Location
	if loc.CountryCode != "" || loc.Country != "" { // rich shape
		rec.Country, rec.CountryCode = loc.Country, strings.ToUpper(loc.CountryCode)
		rec.Region, rec.City, rec.Timezone = loc.State, loc.City, loc.Timezone
		if loc.Latitude != 0 || loc.Longitude != 0 {
			rec.Latitude, rec.Longitude = ptr(float64(loc.Latitude)), ptr(float64(loc.Longitude))
		}
	} else {
		rec.Country = out.Country
		if cc := normCountry(out.Country); len(cc) == 2 {
			rec.CountryCode = cc
		}
		rec.Region, rec.City, rec.Timezone = out.Region, out.City, out.Timezone
		if out.Lat != 0 || out.Lon != 0 {
			rec.Latitude, rec.Longitude = ptr(float64(out.Lat)), ptr(float64(out.Lon))
		}
	}

	switch {
	case out.IsMobile != nil && *out.IsMobile:
		rep.AddUsage(p.Name(), "mobile", 1)
	case company.Type != "":
		rep.AddUsage(p.Name(), company.Type, 1)
	}
	if asn.Type != "" {
		rep.AddUsage(p.Name()+"/asn", asn.Type, 0.5)
	}
	for flag, v := range map[string]*bool{
		"datacenter": out.IsDatacenter, "proxy": out.IsProxy, "vpn": out.IsVPN,
		"tor": out.IsTor, "abuser": out.IsAbuser,
	} {
		if v != nil {
			rep.AddSignal(p.Name(), flag, *v)
		}
	}
}

// ProxyCheck queries the keyless proxycheck.io v2 endpoint, which classifies
// an address as Residential, Wireless, Business, Hosting or VPN.
type ProxyCheck struct {
	HTTP    *http.Client
	BaseURL string
	Timeout time.Duration
}

func (p *ProxyCheck) Name() string { return "proxycheck.io" }

func (p *ProxyCheck) Probe(ctx context.Context, ip netip.Addr, rep *model.IPReport) {
	rec := model.GeoRecord{Source: p.Name(), Status: model.StatusOK}
	defer func() { rep.Update(func(r *model.IPReport) { r.Geo = append(r.Geo, rec) }) }()

	ctx, cancel := context.WithTimeout(ctx, orTimeout(p.Timeout))
	defer cancel()
	var out map[string]json.RawMessage
	u := orString(p.BaseURL, "https://proxycheck.io") + "/v2/" + ip.String() + "?vpn=1&asn=1"
	if _, err := netutil.GetJSON(ctx, p.HTTP, u, nil, &out); err != nil {
		rec.Status = model.NA(netutil.Reason(err))
		return
	}
	var status, message string
	_ = json.Unmarshal(out["status"], &status)
	_ = json.Unmarshal(out["message"], &message)
	var e struct {
		ASN       string    `json:"asn"`
		Provider  string    `json:"provider"`
		Country   string    `json:"country"`
		ISOCode   string    `json:"isocode"`
		Region    string    `json:"region"`
		City      string    `json:"city"`
		Timezone  string    `json:"timezone"`
		Latitude  flexFloat `json:"latitude"`
		Longitude flexFloat `json:"longitude"`
		Proxy     string    `json:"proxy"`
		Type      string    `json:"type"`
	}
	raw, ok := out[ip.String()]
	if !ok || json.Unmarshal(raw, &e) != nil {
		if message == "" {
			message = "no record in answer"
		}
		if status == "denied" {
			message = "rate limited"
		}
		rec.Status = model.NA(netutil.Reason(errors.New(message)))
		return
	}
	rec.ASN, _ = parseASOrg(e.ASN)
	rec.ASOrg = e.Provider
	rec.Country, rec.CountryCode = e.Country, strings.ToUpper(e.ISOCode)
	rec.Region, rec.City, rec.Timezone = e.Region, e.City, e.Timezone
	if e.Latitude != 0 || e.Longitude != 0 {
		rec.Latitude, rec.Longitude = ptr(float64(e.Latitude)), ptr(float64(e.Longitude))
	}

	if e.Type != "" {
		rep.AddUsage(p.Name(), e.Type, 1)
	}
	typ := strings.ToLower(e.Type)
	rep.AddSignal(p.Name(), "proxy", e.Proxy == "yes" && typ != "vpn" && typ != "tor")
	rep.AddSignal(p.Name(), "vpn", typ == "vpn")
	if typ == "tor" {
		rep.AddSignal(p.Name(), "tor", true)
	}
}

// IPQuery queries the keyless ipquery.io endpoint, which exposes risk
// booleans next to basic geolocation.
type IPQuery struct {
	HTTP    *http.Client
	BaseURL string
	Timeout time.Duration
}

func (p *IPQuery) Name() string { return "ipquery.io" }

func (p *IPQuery) Probe(ctx context.Context, ip netip.Addr, rep *model.IPReport) {
	rec := model.GeoRecord{Source: p.Name(), Status: model.StatusOK}
	defer func() { rep.Update(func(r *model.IPReport) { r.Geo = append(r.Geo, rec) }) }()

	ctx, cancel := context.WithTimeout(ctx, orTimeout(p.Timeout))
	defer cancel()
	var out struct {
		ISP struct {
			ASN string `json:"asn"`
			Org string `json:"org"`
			ISP string `json:"isp"`
		} `json:"isp"`
		Location struct {
			Country     string    `json:"country"`
			CountryCode string    `json:"country_code"`
			City        string    `json:"city"`
			State       string    `json:"state"`
			Latitude    flexFloat `json:"latitude"`
			Longitude   flexFloat `json:"longitude"`
			Timezone    string    `json:"timezone"`
		} `json:"location"`
		Risk *struct {
			IsMobile     bool `json:"is_mobile"`
			IsVPN        bool `json:"is_vpn"`
			IsTor        bool `json:"is_tor"`
			IsProxy      bool `json:"is_proxy"`
			IsDatacenter bool `json:"is_datacenter"`
		} `json:"risk"`
	}
	u := orString(p.BaseURL, "https://api.ipquery.io") + "/" + ip.String()
	if _, err := netutil.GetJSON(ctx, p.HTTP, u, nil, &out); err != nil {
		rec.Status = model.NA(netutil.Reason(err))
		return
	}
	if out.ISP.ASN == "" && out.Location.CountryCode == "" {
		rec.Status = model.NA("empty answer")
		return
	}
	rec.ASN, _ = parseASOrg(out.ISP.ASN)
	rec.ASOrg, rec.ISP = out.ISP.Org, out.ISP.ISP
	l := out.Location
	rec.Country, rec.CountryCode = l.Country, strings.ToUpper(l.CountryCode)
	rec.Region, rec.City, rec.Timezone = l.State, l.City, l.Timezone
	if l.Latitude != 0 || l.Longitude != 0 {
		rec.Latitude, rec.Longitude = ptr(float64(l.Latitude)), ptr(float64(l.Longitude))
	}
	if out.Risk == nil {
		return
	}
	switch {
	case out.Risk.IsDatacenter:
		rep.AddUsage(p.Name(), "hosting", 1)
	case out.Risk.IsMobile:
		rep.AddUsage(p.Name(), "mobile", 1)
	default:
		rep.AddUsage(p.Name(), "isp (weak: no other flag)", 0.5)
	}
	rep.AddSignal(p.Name(), "datacenter", out.Risk.IsDatacenter)
	rep.AddSignal(p.Name(), "proxy", out.Risk.IsProxy)
	rep.AddSignal(p.Name(), "vpn", out.Risk.IsVPN)
	rep.AddSignal(p.Name(), "tor", out.Risk.IsTor)
}
