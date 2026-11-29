// SPDX-License-Identifier: GPL-3.0-or-later

package probe

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/Link2theWorld/ipmint/internal/model"
	"github.com/Link2theWorld/ipmint/internal/netutil"
)

// RDNS resolves the PTR record of an address and classifies its naming
// pattern as residential access or hosting infrastructure.
type RDNS struct {
	Resolver Resolver
	Timeout  time.Duration
}

func (p *RDNS) Name() string { return "rdns" }

func (p *RDNS) Probe(ctx context.Context, ip netip.Addr, rep *model.IPReport) {
	ctx, cancel := context.WithTimeout(ctx, orTimeout(p.Timeout))
	defer cancel()
	names, err := orResolver(p.Resolver).LookupAddr(ctx, ip.String())
	out := model.RDNS{Status: model.StatusOK}
	var de *net.DNSError
	switch {
	case err != nil && errors.As(err, &de) && de.IsNotFound:
		out.Class = model.PTRNone
	case err != nil && len(names) == 0:
		out.Status = model.NA(netutil.Reason(err))
	default:
		for _, n := range names {
			out.Names = append(out.Names, strings.TrimSuffix(n, "."))
		}
		out.Class, out.Tokens = ClassifyPTR(out.Names)
	}
	rep.Update(func(r *model.IPReport) { r.RDNS = out })
}

// Tokens matched against whole hostname labels (digits stripped).
var (
	residentialTokens = set("dyn", "dynamic", "dynamicip", "dhcp", "cpe", "res", "resi",
		"residential", "pool", "fiber", "fibre", "ftth", "fttx", "fttp", "dsl", "adsl",
		"vdsl", "xdsl", "cable", "catv", "broadband", "bb", "ppp", "pppoe", "dialup",
		"dial", "dip", "cust", "customer", "customers", "subscriber", "subs", "home",
		"user", "users", "client", "clients", "mobile", "lte", "wireless", "hsd",
		"lightspeed", "fios", "docsis", "modem", "access", "abo", "nat")
	hostingTokens = set("vps", "vserver", "cloud", "host", "hosting", "hosted", "server",
		"servers", "srv", "compute", "ec", "vm", "kvm", "node", "dedicated", "ded",
		"colo", "colocation", "dc", "datacenter", "rack", "static-host", "cdn", "edge",
		"cache", "instance", "droplet", "vultr", "linode", "ovh", "hetzner", "contabo")
	// Substrings distinctive enough to match anywhere in the name.
	residentialSubstr = []string{"broadband", "dynamic", "residential", "sbcglobal", "comcast", "pppoe"}
	hostingSubstr     = []string{"amazonaws", "googleusercontent", "compute", "hosting", "vultrusercontent",
		"digitalocean", "linodeusercontent", "your-server", "clients.your-server", "cloudapp", "colocrossing"}
)

func set(items ...string) map[string]bool {
	m := make(map[string]bool, len(items))
	for _, i := range items {
		m[i] = true
	}
	return m
}

// ClassifyPTR inspects PTR names and returns a class plus the matched tokens.
func ClassifyPTR(names []string) (class string, tokens []string) {
	if len(names) == 0 {
		return model.PTRNone, nil
	}
	resHits, hostHits := map[string]bool{}, map[string]bool{}
	for _, name := range names {
		name = strings.ToLower(strings.TrimSuffix(name, "."))
		labels := strings.FieldsFunc(name, func(r rune) bool {
			return !(r >= 'a' && r <= 'z') && !(r >= '0' && r <= '9')
		})
		for _, l := range labels {
			tok := strings.Trim(l, "0123456789")
			if tok == "" {
				continue
			}
			if residentialTokens[tok] {
				resHits[tok] = true
			}
			if hostingTokens[tok] {
				hostHits[tok] = true
			}
		}
		for _, s := range residentialSubstr {
			if strings.Contains(name, s) {
				resHits[s] = true
			}
		}
		for _, s := range hostingSubstr {
			if strings.Contains(name, s) {
				hostHits[s] = true
			}
		}
	}
	keys := func(m map[string]bool) []string {
		out := make([]string, 0, len(m))
		for k := range m {
			out = append(out, k)
		}
		sort.Strings(out)
		return out
	}
	switch {
	case len(hostHits) > len(resHits):
		return model.PTRHosting, keys(hostHits)
	case len(resHits) > len(hostHits):
		return model.PTRResidential, keys(resHits)
	case len(resHits) > 0: // tie: ambiguous
		return model.PTRUnknown, append(keys(resHits), keys(hostHits)...)
	}
	return model.PTRUnknown, nil
}
