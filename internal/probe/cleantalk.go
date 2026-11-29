// SPDX-License-Identifier: GPL-3.0-or-later

package probe

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"time"

	"github.com/Link2theWorld/ipmint/internal/model"
	"github.com/Link2theWorld/ipmint/internal/netutil"
)

// CleanTalk queries the CleanTalk spam_check API. Without a key it only
// records the manual lookup link; the public web page is never scraped.
type CleanTalk struct {
	HTTP    *http.Client
	BaseURL string // default https://api.cleantalk.org
	Key     string
	Timeout time.Duration
}

func (p *CleanTalk) Name() string { return "cleantalk" }

func (p *CleanTalk) Probe(ctx context.Context, ip netip.Addr, rep *model.IPReport) {
	res := model.CleanTalk{Link: "https://cleantalk.org/blacklists/" + ip.String()}
	defer func() { rep.Update(func(r *model.IPReport) { r.CleanTalk = res }) }()
	if p.Key == "" {
		res.Status = model.Skipped("set CLEANTALK_API_KEY")
		return
	}

	ctx, cancel := context.WithTimeout(ctx, orTimeout(p.Timeout))
	defer cancel()
	type entry struct {
		Appears     flexBool  `json:"appears"`
		InSecurity  flexBool  `json:"in_security"`
		InAntispam  flexBool  `json:"in_antispam"`
		Frequency   flexInt   `json:"frequency"`
		SpamRate    flexFloat `json:"spam_rate"`
		Updated     string    `json:"updated"`
		NetworkType string    `json:"network_type"`
		Country     string    `json:"country"`
	}
	var out struct {
		Data         map[string]entry `json:"data"`
		ErrorMessage string           `json:"error_message"`
	}
	q := url.Values{"method_name": {"spam_check"}, "auth_key": {p.Key}, "ip": {ip.String()}}
	u := orString(p.BaseURL, "https://api.cleantalk.org") + "/?" + q.Encode()
	_, err := netutil.GetJSON(ctx, p.HTTP, u, nil, &out)
	if err == nil && out.ErrorMessage != "" {
		err = errors.New(out.ErrorMessage)
	}
	if err != nil {
		res.Status = model.NA(netutil.Reason(err))
		return
	}
	e, ok := out.Data[ip.String()]
	if !ok {
		for _, v := range out.Data { // key formatting may differ (IPv6 case)
			e, ok = v, true
			break
		}
	}
	if !ok {
		res.Status = model.NA("no record in answer")
		return
	}
	res.Status = model.StatusOK
	res.Appears = bool(e.Appears)
	res.InSecurity = bool(e.InSecurity)
	res.InAntispam = bool(e.InAntispam)
	res.Frequency = int(e.Frequency)
	res.SpamRate = float64(e.SpamRate)
	res.Updated = e.Updated
	res.NetworkType = e.NetworkType
	res.Country = e.Country

	if e.NetworkType != "" {
		rep.AddUsage(p.Name(), e.NetworkType, 0.5)
	}
	rep.AddSignal(p.Name(), "abuser", res.Appears || res.InSecurity)
}
