// SPDX-License-Identifier: GPL-3.0-or-later

package probe

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"time"

	"github.com/Link2theWorld/ipmint/internal/model"
	"github.com/Link2theWorld/ipmint/internal/netutil"
)

// PeeringDB reads the self-declared identity of the origin network. It must
// run after the origin ASN is known (see IPReport.BestASN).
type PeeringDB struct {
	HTTP    *http.Client
	BaseURL string // default https://www.peeringdb.com/api
	Timeout time.Duration
}

func (p *PeeringDB) Name() string { return "peeringdb" }

func (p *PeeringDB) Probe(ctx context.Context, _ netip.Addr, rep *model.IPReport) {
	asn := rep.BestASN()
	if asn == 0 {
		rep.Update(func(r *model.IPReport) { r.PeeringDB.Status = model.NA("origin ASN unknown") })
		return
	}
	ctx, cancel := context.WithTimeout(ctx, orTimeout(p.Timeout))
	defer cancel()
	var out struct {
		Data []struct {
			Name          string   `json:"name"`
			AKA           string   `json:"aka"`
			InfoType      string   `json:"info_type"`
			InfoTypes     []string `json:"info_types"`
			InfoScope     string   `json:"info_scope"`
			InfoTraffic   string   `json:"info_traffic"`
			PolicyGeneral string   `json:"policy_general"`
			IXCount       flexInt  `json:"ix_count"`
			FacCount      flexInt  `json:"fac_count"`
			Website       string   `json:"website"`
		} `json:"data"`
	}
	u := fmt.Sprintf("%s/net?asn=%d", orString(p.BaseURL, "https://www.peeringdb.com/api"), asn)
	if _, err := netutil.GetJSON(ctx, p.HTTP, u, nil, &out); err != nil {
		reason := netutil.Reason(err)
		rep.Update(func(r *model.IPReport) { r.PeeringDB = model.PeeringDB{Status: model.NA(reason), ASN: asn} })
		return
	}
	if len(out.Data) == 0 {
		rep.Update(func(r *model.IPReport) {
			r.PeeringDB = model.PeeringDB{Status: model.NA(fmt.Sprintf("AS%d has no PeeringDB record", asn)), ASN: asn}
		})
		return
	}
	d := out.Data[0]
	pdb := model.PeeringDB{
		Status:        model.StatusOK,
		ASN:           asn,
		Name:          d.Name,
		AKA:           d.AKA,
		InfoType:      d.InfoType,
		InfoTypes:     d.InfoTypes,
		InfoScope:     d.InfoScope,
		InfoTraffic:   d.InfoTraffic,
		PolicyGeneral: d.PolicyGeneral,
		IXCount:       int(d.IXCount),
		FacCount:      int(d.FacCount),
		Website:       d.Website,
	}
	if pdb.InfoType == "" && len(pdb.InfoTypes) > 0 {
		pdb.InfoType = pdb.InfoTypes[0]
	}
	rep.Update(func(r *model.IPReport) { r.PeeringDB = pdb })
}
