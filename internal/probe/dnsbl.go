// SPDX-License-Identifier: GPL-3.0-or-later

package probe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/Link2theWorld/ipmint/internal/model"
	"github.com/Link2theWorld/ipmint/internal/netutil"
)

// Zone describes one DNS blacklist.
type Zone struct {
	Name string
	V6   bool // zone accepts IPv6 queries
	// Codes names known return codes; unlisted codes are reported verbatim.
	Codes map[string]string
	// Policy lists return codes that are policy listings rather than
	// evidence of abuse (e.g. Spamhaus PBL).
	Policy map[string]bool
	// Refused lists return codes meaning "your resolver may not query us".
	Refused map[string]string
}

// DefaultZones is the built-in blacklist set. SORBS is intentionally absent:
// the service was shut down in June 2024.
var DefaultZones = []Zone{
	{
		Name: "zen.spamhaus.org", V6: true,
		Codes: map[string]string{
			"127.0.0.2": "SBL", "127.0.0.3": "SBL CSS", "127.0.0.4": "XBL",
			"127.0.0.5": "XBL", "127.0.0.6": "XBL", "127.0.0.7": "XBL",
			"127.0.0.9": "DROP", "127.0.0.10": "PBL (ISP)", "127.0.0.11": "PBL (Spamhaus)",
		},
		Policy: map[string]bool{"127.0.0.10": true, "127.0.0.11": true},
		Refused: map[string]string{
			"127.255.255.252": "malformed query",
			"127.255.255.254": "query via public resolver refused",
			"127.255.255.255": "excessive queries",
		},
	},
	{Name: "b.barracudacentral.org"},
	{Name: "bl.spamcop.net"},
	{Name: "dnsbl-1.uceprotect.net"},
	{Name: "psbl.surriel.com"},
	{Name: "dnsbl.dronebl.org", V6: true},
	{Name: "bl.mailspike.net"},
}

// DNSBL checks an address against DNS blacklists.
type DNSBL struct {
	Resolver Resolver
	Zones    []Zone
	Timeout  time.Duration
}

func (p *DNSBL) Name() string { return "dnsbl" }

func (p *DNSBL) Probe(ctx context.Context, ip netip.Addr, rep *model.IPReport) {
	zones := p.Zones
	if zones == nil {
		zones = DefaultZones
	}
	results := make([]model.DNSBLResult, len(zones))
	var g errgroup.Group
	for i, z := range zones {
		g.Go(func() error {
			results[i] = p.check(ctx, ip, z)
			return nil
		})
	}
	_ = g.Wait()
	rep.Update(func(r *model.IPReport) { r.Mail.DNSBL = results })
}

func (p *DNSBL) check(ctx context.Context, ip netip.Addr, z Zone) model.DNSBLResult {
	res := model.DNSBLResult{Zone: z.Name}
	if ip.Is6() && !z.V6 {
		res.Status = model.NA("IPv4 only")
		return res
	}
	ctx, cancel := context.WithTimeout(ctx, orTimeout(p.Timeout))
	defer cancel()
	answers, err := orResolver(p.Resolver).LookupHost(ctx, ReverseName(ip)+"."+z.Name)
	if err != nil {
		var de *net.DNSError
		if errors.As(err, &de) && de.IsNotFound {
			res.Status = model.BLClean
			return res
		}
		res.Status = model.NA(netutil.Reason(err))
		return res
	}
	sort.Strings(answers)
	var meanings []string
	listed, policy, refused := false, false, false
	for _, a := range answers {
		if !strings.HasPrefix(a, "127.") {
			// A blacklist only ever answers inside 127.0.0.0/8; anything else
			// is a wildcard or hijacking resolver.
			res.Status = model.NA("unexpected answer " + a)
			res.Codes = nil
			return res
		}
		res.Codes = append(res.Codes, a)
		switch {
		case z.Refused[a] != "":
			refused = true
			meanings = append(meanings, z.Refused[a])
		case z.Policy[a]:
			policy = true
			meanings = append(meanings, z.Codes[a])
		default:
			listed = true
			if m := z.Codes[a]; m != "" {
				meanings = append(meanings, m)
			}
		}
	}
	res.Meaning = strings.Join(meanings, ", ")
	switch {
	case listed:
		res.Status = model.BLListed
	case policy:
		res.Status = model.BLPolicy
	case refused:
		res.Status = model.BLRefused
	default:
		res.Status = model.BLClean
	}
	return res
}

// ReverseName returns the DNSBL query label for ip: reversed octets for IPv4,
// reversed nibbles for IPv6.
func ReverseName(ip netip.Addr) string {
	ip = ip.Unmap()
	if ip.Is4() {
		b := ip.As4()
		return fmt.Sprintf("%d.%d.%d.%d", b[3], b[2], b[1], b[0])
	}
	b := ip.As16()
	const hex = "0123456789abcdef"
	var sb strings.Builder
	for i := len(b) - 1; i >= 0; i-- {
		sb.WriteByte(hex[b[i]&0x0f])
		sb.WriteByte('.')
		sb.WriteByte(hex[b[i]>>4])
		if i > 0 {
			sb.WriteByte('.')
		}
	}
	return sb.String()
}

// TorDNSEL asks the Tor Project's exit list whether an address is an exit.
type TorDNSEL struct {
	Resolver Resolver
	Zone     string // default dnsel.torproject.org
	Timeout  time.Duration
}

func (p *TorDNSEL) Name() string { return "tor-dnsel" }

func (p *TorDNSEL) Probe(ctx context.Context, ip netip.Addr, rep *model.IPReport) {
	if !ip.Is4() {
		return // the exit list is IPv4 only
	}
	zone := p.Zone
	if zone == "" {
		zone = "dnsel.torproject.org"
	}
	ctx, cancel := context.WithTimeout(ctx, orTimeout(p.Timeout))
	defer cancel()
	answers, err := orResolver(p.Resolver).LookupHost(ctx, ReverseName(ip)+"."+zone)
	if err != nil {
		var de *net.DNSError
		if errors.As(err, &de) && de.IsNotFound {
			rep.AddSignal(p.Name(), "tor", false)
		}
		return
	}
	for _, a := range answers {
		if a == "127.0.0.2" {
			rep.AddSignal(p.Name(), "tor", true)
			return
		}
	}
}
