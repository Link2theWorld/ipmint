// SPDX-License-Identifier: GPL-3.0-or-later

package probe

import (
	"bufio"
	"context"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/Link2theWorld/ipmint/internal/model"
	"github.com/Link2theWorld/ipmint/internal/netutil"
)

// DefaultSMTPTargets are well-known MX hosts used to test outbound port 25.
var DefaultSMTPTargets = []string{
	"gmail-smtp-in.l.google.com:25",
	"mx1.qq.com:25",
	"outlook-com.olc.protection.outlook.com:25",
}

// Port25 tests whether outbound SMTP leaves the local egress.
type Port25 struct {
	Dial    DialFunc
	Targets []string
	Timeout time.Duration // per dial, default 3s
}

func (p *Port25) Name() string { return "port25" }

func (p *Port25) Probe(ctx context.Context, _ netip.Addr, rep *model.IPReport) {
	targets := p.Targets
	if targets == nil {
		targets = DefaultSMTPTargets
	}
	timeout := p.Timeout
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	results := make([]model.PortTarget, len(targets))
	var g errgroup.Group
	for i, t := range targets {
		g.Go(func() error {
			results[i] = p.dial(ctx, t, timeout)
			return nil
		})
	}
	_ = g.Wait()

	open, silent, attempted := 0, 0, 0
	for _, r := range results {
		switch {
		case r.Open:
			open++
		case r.Error == errNoGreeting:
			silent++
		}
		if !strings.HasPrefix(r.Error, "no IPv") && r.Error != netutil.ErrRawTCPViaHTTPProxy.Error() {
			attempted++
		}
	}
	out := model.Port25{Targets: results}
	switch {
	case attempted == 0:
		reason := "no target reachable over this path"
		if len(results) > 0 {
			reason = results[0].Error
		}
		out.Status = model.NA(reason)
	case open == 0 && silent == attempted:
		// Every connection was accepted yet no server spoke: something on
		// the path (transparent proxy, TUN device) answers the handshake.
		out.Status = model.NA("TCP connects but no SMTP greeting; transparent proxy on the path?")
	case open == attempted:
		out.Status = "open"
	case open == 0:
		out.Status = "blocked"
	default:
		out.Status = "partial"
	}
	rep.Update(func(r *model.IPReport) { r.Mail.Port25 = out })
}

func (p *Port25) dial(ctx context.Context, target string, timeout time.Duration) model.PortTarget {
	res := model.PortTarget{Host: target}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := p.Dial(ctx, "tcp", target)
	if err != nil {
		res.Error = netutil.Reason(err)
		return res
	}
	defer conn.Close()
	// A completed handshake is not proof: transparent proxies accept any
	// connection locally. Only a real SMTP greeting counts as open.
	_ = conn.SetReadDeadline(time.Now().Add(4 * time.Second))
	line, _ := bufio.NewReader(conn).ReadString('\n')
	line = strings.TrimSpace(line)
	if len(line) > 80 {
		line = line[:80]
	}
	if !strings.HasPrefix(line, "220") {
		res.Error = errNoGreeting
		return res
	}
	res.Open, res.Banner = true, line
	return res
}

const errNoGreeting = "no SMTP greeting"
