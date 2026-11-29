// SPDX-License-Identifier: GPL-3.0-or-later

package probe

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/Link2theWorld/ipmint/internal/model"
	"github.com/Link2theWorld/ipmint/internal/netutil"
)

// RIPEstat reads the live BGP view of an address: announced prefix, origin
// ASN, the ASN holder and registration country, and upstream neighbours.
type RIPEstat struct {
	HTTP    *http.Client
	BaseURL string // default https://stat.ripe.net/data
	Timeout time.Duration
	// MaxUpstreams caps the upstream list (default 5).
	MaxUpstreams int
}

func (p *RIPEstat) Name() string { return "ripestat" }

func (p *RIPEstat) get(ctx context.Context, endpoint, resource string, data any) error {
	ctx, cancel := context.WithTimeout(ctx, orTimeout(p.Timeout))
	defer cancel()
	u := fmt.Sprintf("%s/%s/data.json?resource=%s&sourceapp=ipmint",
		orString(p.BaseURL, "https://stat.ripe.net/data"), endpoint, url.QueryEscape(resource))
	wrapper := struct {
		Data any `json:"data"`
	}{Data: data}
	_, err := netutil.GetJSON(ctx, p.HTTP, u, nil, &wrapper)
	return err
}

func (p *RIPEstat) Probe(ctx context.Context, ip netip.Addr, rep *model.IPReport) {
	var info struct {
		ASNs   []flexInt `json:"asns"`
		Prefix string    `json:"prefix"`
	}
	if err := p.get(ctx, "network-info", ip.String(), &info); err != nil {
		rep.Update(func(r *model.IPReport) { r.BGP.Status = model.NA(netutil.Reason(err)) })
		return
	}
	bgp := model.BGP{Status: model.StatusOK, Prefix: info.Prefix}
	for _, a := range info.ASNs {
		if a > 0 {
			bgp.OriginASNs = append(bgp.OriginASNs, int(a))
		}
	}
	bgp.Announced = len(bgp.OriginASNs) > 0 && bgp.Prefix != ""
	// Publish the origin early: PeeringDB is waiting for it.
	rep.Update(func(r *model.IPReport) { r.BGP = bgp })
	if !bgp.Announced {
		return
	}

	asn := fmt.Sprintf("AS%d", bgp.OriginASNs[0])
	var (
		holder, country, upStatus string
		upstreams                 []model.Neighbour
		g                         errgroup.Group
	)
	g.Go(func() error {
		holder = p.holder(ctx, asn)
		return nil
	})
	g.Go(func() error {
		var out struct {
			Located []struct {
				Location string `json:"location"`
			} `json:"located_resources"`
		}
		if err := p.get(ctx, "rir-stats-country", asn, &out); err == nil && len(out.Located) > 0 {
			country = strings.ToUpper(strings.TrimSpace(out.Located[0].Location))
		}
		return nil
	})
	g.Go(func() error {
		upstreams, upStatus = p.upstreams(ctx, asn)
		return nil
	})
	_ = g.Wait()

	rep.Update(func(r *model.IPReport) {
		r.BGP.Holder = holder
		r.BGP.ASNCountry = country
		r.BGP.Upstreams = upstreams
		r.BGP.UpstreamStatus = upStatus
	})
}

func (p *RIPEstat) holder(ctx context.Context, asn string) string {
	var out struct {
		Holder string `json:"holder"`
	}
	if err := p.get(ctx, "as-overview", asn, &out); err != nil {
		return ""
	}
	return out.Holder
}

// upstreams returns the strongest "left" neighbours of asn, i.e. the networks
// most often seen before it in AS paths.
func (p *RIPEstat) upstreams(ctx context.Context, asn string) ([]model.Neighbour, string) {
	var out struct {
		Neighbours []struct {
			ASN   flexInt `json:"asn"`
			Type  string  `json:"type"`
			Power flexInt `json:"power"`
		} `json:"neighbours"`
	}
	if err := p.get(ctx, "asn-neighbours", asn, &out); err != nil {
		return nil, model.NA(netutil.Reason(err))
	}
	var ups []model.Neighbour
	for _, n := range out.Neighbours {
		if n.Type == "left" && n.ASN > 0 {
			ups = append(ups, model.Neighbour{ASN: int(n.ASN), Power: int(n.Power)})
		}
	}
	sort.SliceStable(ups, func(i, j int) bool { return ups[i].Power > ups[j].Power })
	limit := p.MaxUpstreams
	if limit <= 0 {
		limit = 5
	}
	if len(ups) > limit {
		ups = ups[:limit]
	}
	var g errgroup.Group
	for i := range ups {
		if i >= 3 { // name only the top three to stay polite
			break
		}
		g.Go(func() error {
			ups[i].Name = p.holder(ctx, fmt.Sprintf("AS%d", ups[i].ASN))
			return nil
		})
	}
	_ = g.Wait()
	return ups, model.StatusOK
}
