// SPDX-License-Identifier: GPL-3.0-or-later

// Package runner wires the probers together: it resolves which addresses to
// audit, runs every prober concurrently and hands the results to the audit
// engine.
package runner

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/Link2theWorld/ipmint/internal/audit"
	"github.com/Link2theWorld/ipmint/internal/model"
	"github.com/Link2theWorld/ipmint/internal/netutil"
	"github.com/Link2theWorld/ipmint/internal/probe"
)

// Config is the fully parsed command-line configuration.
type Config struct {
	Version      string
	Force4       bool
	Force6       bool
	Target       string
	Proxy        *url.URL
	Interface    string
	AbuseIPDBKey string
	CleanTalkKey string
	IPAPIIsKey   string
	Timeout      time.Duration
}

// Run executes one audit and returns the report. It fails only when there is
// nothing to audit (bad target, no egress address); probe failures are
// recorded inside the report instead.
func Run(ctx context.Context, cfg Config) (*model.Report, error) {
	start := time.Now()
	if cfg.Timeout <= 0 {
		cfg.Timeout = 8 * time.Second
	}
	meta, err := netutil.New(netutil.Options{Proxy: cfg.Proxy, Interface: cfg.Interface, Timeout: cfg.Timeout})
	if err != nil {
		return nil, err
	}
	rep := &model.Report{
		Tool:        "ipmint",
		Version:     cfg.Version,
		GeneratedAt: start.UTC(),
		Mode:        "local",
		Interface:   cfg.Interface,
	}
	if cfg.Proxy != nil {
		rep.Proxy = cfg.Proxy.Redacted()
	}

	var addrs []netip.Addr
	local := cfg.Target == ""
	if !local {
		rep.Mode = "target"
		addr, err := parseTarget(cfg)
		if err != nil {
			return nil, err
		}
		addrs = []netip.Addr{addr}
	} else {
		addrs, rep.Warnings, err = detectEgress(ctx, cfg)
		if err != nil {
			return nil, err
		}
	}

	rep.Results = make([]*model.IPReport, len(addrs))
	var g errgroup.Group
	for i, addr := range addrs {
		g.Go(func() error {
			rep.Results[i] = auditIP(ctx, cfg, meta, addr, local)
			return nil
		})
	}
	_ = g.Wait()
	rep.DurationMS = time.Since(start).Milliseconds()
	return rep, nil
}

func parseTarget(cfg Config) (netip.Addr, error) {
	addr, err := netip.ParseAddr(cfg.Target)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("target %q is not an IP address", cfg.Target)
	}
	addr = addr.Unmap().WithZone("")
	switch {
	case cfg.Force4 && !addr.Is4():
		return netip.Addr{}, errors.New("-4 was given but the target is an IPv6 address")
	case cfg.Force6 && !addr.Is6():
		return netip.Addr{}, errors.New("-6 was given but the target is an IPv4 address")
	case !addr.IsGlobalUnicast() || addr.IsPrivate():
		return netip.Addr{}, fmt.Errorf("target %s is not a public unicast address", addr)
	}
	return addr, nil
}

// detectEgress finds the public address of each requested family.
func detectEgress(ctx context.Context, cfg Config) ([]netip.Addr, []string, error) {
	families := []int{netutil.FamilyV4, netutil.FamilyV6}
	switch {
	case cfg.Force4 && !cfg.Force6:
		families = []int{netutil.FamilyV4}
	case cfg.Force6 && !cfg.Force4:
		families = []int{netutil.FamilyV6}
	}
	found := make([]netip.Addr, len(families))
	errs := make([]error, len(families))
	var g errgroup.Group
	for i, fam := range families {
		g.Go(func() error {
			n, err := netutil.New(netutil.Options{Family: fam, Proxy: cfg.Proxy, Interface: cfg.Interface, Timeout: cfg.Timeout})
			if err != nil {
				errs[i] = err
				return nil
			}
			found[i], errs[i] = probe.DetectEgress(ctx, n.HTTPClient(), fam, cfg.Timeout, nil)
			return nil
		})
	}
	_ = g.Wait()

	var (
		addrs    []netip.Addr
		warnings []string
	)
	for i, fam := range families {
		if errs[i] != nil {
			warnings = append(warnings, fmt.Sprintf("IPv%d egress not detected: %s", fam, netutil.Reason(errs[i])))
			continue
		}
		addrs = append(addrs, found[i])
	}
	if len(addrs) == 0 {
		return nil, nil, fmt.Errorf("no public egress address detected (%s)", joinWarnings(warnings))
	}
	return addrs, warnings, nil
}

func joinWarnings(w []string) string {
	out := ""
	for i, s := range w {
		if i > 0 {
			out += "; "
		}
		out += s
	}
	return out
}

func auditIP(ctx context.Context, cfg Config, meta *netutil.Net, addr netip.Addr, local bool) *model.IPReport {
	fam := netutil.FamilyV4
	if addr.Is6() {
		fam = netutil.FamilyV6
	}
	rep := &model.IPReport{IP: addr.String(), Family: fam}

	// Metadata APIs are asked about the address explicitly, so they may use
	// any family. Egress-dependent checks must leave through the audited one.
	egress := meta
	if local {
		if n, err := netutil.New(netutil.Options{Family: fam, Proxy: cfg.Proxy, Interface: cfg.Interface, Timeout: cfg.Timeout}); err == nil {
			egress = n
		}
	}
	hc := meta.HTTPClient()
	to := cfg.Timeout
	resolver := net.DefaultResolver

	geo := []probe.Prober{
		&probe.IPInfo{HTTP: hc, Timeout: to},
		&probe.IPAPICom{HTTP: hc, Timeout: to},
		&probe.IPAPIIs{HTTP: hc, Key: cfg.IPAPIIsKey, Timeout: to},
		&probe.ProxyCheck{HTTP: hc, Timeout: to},
		&probe.IPQuery{HTTP: hc, Timeout: to},
	}
	independent := []probe.Prober{
		&probe.Registry{HTTP: hc, Timeout: to, Whois: &probe.WhoisClient{Dial: meta.DialContext, Timeout: to}},
		&probe.RDNS{Resolver: resolver, Timeout: to},
		&probe.AbuseIPDB{HTTP: hc, Key: cfg.AbuseIPDBKey, Timeout: to},
		&probe.CleanTalk{HTTP: hc, Key: cfg.CleanTalkKey, Timeout: to},
		&probe.DNSBL{Resolver: resolver, Timeout: to},
		&probe.TorDNSEL{Resolver: resolver, Timeout: to},
	}

	// Outbound checks describe the machine (or proxy) running the tool, so
	// they only make sense for the local egress or when routed via a proxy.
	egressChecks := local || cfg.Proxy != nil
	if egressChecks {
		independent = append(independent, &probe.Streaming{HTTP: egress.HTTPClient(), Timeout: to})
		if !local {
			rep.AddNote("Streaming and port 25 results describe the proxy's egress, not necessarily the target address.")
		} else if cfg.Proxy != nil {
			rep.AddNote("Probes run through the proxy; for dual-stack destinations the proxy chooses the address family.")
		}
	} else {
		rep.ServicesStatus = model.Skipped("target mode: needs the target's own egress; use --proxy to route through it")
	}
	switch {
	case !egressChecks:
		rep.Mail.Port25.Status = model.Skipped("target mode: outbound check needs the target's own egress")
	case !egress.CanDialRaw():
		rep.Mail.Port25.Status = model.NA(netutil.ErrRawTCPViaHTTPProxy.Error())
	default:
		independent = append(independent, &probe.Port25{Dial: egress.DialContext})
	}

	var (
		g       errgroup.Group
		geoWG   sync.WaitGroup
		geoDone = make(chan struct{})
	)
	run := func(p probe.Prober) {
		defer func() {
			if r := recover(); r != nil {
				rep.AddNote(fmt.Sprintf("%s: internal error: %v", p.Name(), r))
			}
		}()
		p.Probe(ctx, addr, rep)
	}
	for _, p := range geo {
		geoWG.Add(1)
		g.Go(func() error {
			defer geoWG.Done()
			run(p)
			return nil
		})
	}
	go func() { geoWG.Wait(); close(geoDone) }()
	for _, p := range independent {
		g.Go(func() error { run(p); return nil })
	}
	// Routing layer: PeeringDB needs the origin ASN, taken from live BGP or,
	// failing that, from the geolocation sources.
	g.Go(func() error {
		run(&probe.RIPEstat{HTTP: hc, Timeout: to})
		if rep.BestASN() == 0 {
			<-geoDone
		}
		run(&probe.PeeringDB{HTTP: hc, Timeout: to})
		return nil
	})
	_ = g.Wait()

	// A resolver that answers blacklist queries with non-loopback addresses
	// (fake-IP proxies, captive portals) makes every DNS-based check blind.
	hijacked := 0
	for _, d := range rep.Mail.DNSBL {
		if strings.HasPrefix(d.Status, "N/A (unexpected answer") {
			hijacked++
		}
	}
	if hijacked > 0 && hijacked == len(rep.Mail.DNSBL) {
		rep.AddNote("The system resolver rewrites DNS answers (fake-IP proxy or captive portal): DNSBL and Tor exit-list checks could not run. Re-run with a plain resolver for those results.")
	}

	audit.Aggregate(rep)
	verdict := audit.Evaluate(rep)
	rep.Update(func(r *model.IPReport) { r.Verdict = verdict })
	return rep
}
