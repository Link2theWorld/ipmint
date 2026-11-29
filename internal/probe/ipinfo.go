// SPDX-License-Identifier: GPL-3.0-or-later

package probe

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/Link2theWorld/ipmint/internal/model"
	"github.com/Link2theWorld/ipmint/internal/netutil"
)

// IPInfo queries the keyless ipinfo.io endpoint.
type IPInfo struct {
	HTTP    *http.Client
	BaseURL string
	Timeout time.Duration
}

func (p *IPInfo) Name() string { return "ipinfo.io" }

func (p *IPInfo) Probe(ctx context.Context, ip netip.Addr, rep *model.IPReport) {
	rec := model.GeoRecord{Source: p.Name(), Status: model.StatusOK}
	defer func() { rep.Update(func(r *model.IPReport) { r.Geo = append(r.Geo, rec) }) }()

	ctx, cancel := context.WithTimeout(ctx, orTimeout(p.Timeout))
	defer cancel()
	var out struct {
		City     string `json:"city"`
		Region   string `json:"region"`
		Country  string `json:"country"`
		Loc      string `json:"loc"`
		Org      string `json:"org"`
		Timezone string `json:"timezone"`
		Bogon    bool   `json:"bogon"`
	}
	u := orString(p.BaseURL, "https://ipinfo.io") + "/" + ip.String() + "/json"
	if _, err := netutil.GetJSON(ctx, p.HTTP, u, nil, &out); err != nil {
		rec.Status = model.NA(netutil.Reason(err))
		return
	}
	if out.Bogon {
		rec.Status = model.NA("bogon address")
		return
	}
	rec.ASN, rec.ASOrg = parseASOrg(out.Org)
	rec.CountryCode = strings.ToUpper(out.Country)
	rec.Region, rec.City, rec.Timezone = out.Region, out.City, out.Timezone
	if lat, lon, ok := strings.Cut(out.Loc, ","); ok {
		if la, err1 := strconv.ParseFloat(lat, 64); err1 == nil {
			if lo, err2 := strconv.ParseFloat(lon, 64); err2 == nil {
				rec.Latitude, rec.Longitude = ptr(la), ptr(lo)
			}
		}
	}
}

// IPAPICom queries ip-api.com (free tier, plain HTTP only).
type IPAPICom struct {
	HTTP    *http.Client
	BaseURL string
	Timeout time.Duration
}

func (p *IPAPICom) Name() string { return "ip-api.com" }

func (p *IPAPICom) Probe(ctx context.Context, ip netip.Addr, rep *model.IPReport) {
	rec := model.GeoRecord{Source: p.Name(), Status: model.StatusOK}
	defer func() { rep.Update(func(r *model.IPReport) { r.Geo = append(r.Geo, rec) }) }()

	ctx, cancel := context.WithTimeout(ctx, orTimeout(p.Timeout))
	defer cancel()
	var out struct {
		Status      string  `json:"status"`
		Message     string  `json:"message"`
		Country     string  `json:"country"`
		CountryCode string  `json:"countryCode"`
		RegionName  string  `json:"regionName"`
		City        string  `json:"city"`
		Lat         float64 `json:"lat"`
		Lon         float64 `json:"lon"`
		Timezone    string  `json:"timezone"`
		ISP         string  `json:"isp"`
		Org         string  `json:"org"`
		AS          string  `json:"as"`
		Mobile      bool    `json:"mobile"`
		Proxy       bool    `json:"proxy"`
		Hosting     bool    `json:"hosting"`
	}
	u := orString(p.BaseURL, "http://ip-api.com") + "/json/" + ip.String() +
		"?fields=status,message,country,countryCode,regionName,city,lat,lon,timezone,isp,org,as,mobile,proxy,hosting"
	if _, err := netutil.GetJSON(ctx, p.HTTP, u, nil, &out); err != nil {
		rec.Status = model.NA(netutil.Reason(err))
		return
	}
	if out.Status != "success" {
		rec.Status = model.NA(netutil.Reason(errors.New(orString(out.Message, "query failed"))))
		return
	}
	rec.ASN, rec.ASOrg = parseASOrg(out.AS)
	rec.ISP = out.ISP
	rec.Country, rec.CountryCode = out.Country, strings.ToUpper(out.CountryCode)
	rec.Region, rec.City, rec.Timezone = out.RegionName, out.City, out.Timezone
	rec.Latitude, rec.Longitude = ptr(out.Lat), ptr(out.Lon)

	switch {
	case out.Hosting:
		rep.AddUsage(p.Name(), "hosting", 1)
	case out.Mobile:
		rep.AddUsage(p.Name(), "mobile", 1)
	default:
		// "not flagged as hosting" is only a weak hint of an access network.
		rep.AddUsage(p.Name(), "isp (weak: no other flag)", 0.5)
	}
	rep.AddSignal(p.Name(), "datacenter", out.Hosting)
	rep.AddSignal(p.Name(), "proxy", out.Proxy)
}
