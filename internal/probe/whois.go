// SPDX-License-Identifier: GPL-3.0-or-later

package probe

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/Link2theWorld/ipmint/internal/model"
)

// WhoisClient is a minimal RFC 3912 client: it asks IANA which registry is
// authoritative for an address, then queries that registry.
type WhoisClient struct {
	Dial    DialFunc
	IANA    string // host:port, default whois.iana.org:43
	Timeout time.Duration
}

const whoisMaxBytes = 256 << 10

func (w *WhoisClient) query(ctx context.Context, server, q string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, orTimeout(w.Timeout))
	defer cancel()
	conn, err := w.Dial(ctx, "tcp", server)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	if _, err := io.WriteString(conn, q+"\r\n"); err != nil {
		return "", err
	}
	b, err := io.ReadAll(io.LimitReader(conn, whoisMaxBytes))
	if err != nil && len(b) == 0 {
		return "", err
	}
	return string(b), nil
}

// Lookup returns the registration record of ip.
func (w *WhoisClient) Lookup(ctx context.Context, ip netip.Addr) (model.Registry, error) {
	if w.Dial == nil {
		return model.Registry{}, errors.New("no dialer")
	}
	iana := w.IANA
	if iana == "" {
		iana = "whois.iana.org:43"
	}
	raw, err := w.query(ctx, iana, ip.String())
	if err != nil {
		return model.Registry{}, fmt.Errorf("iana: %w", err)
	}
	server := whoisReferral(raw)
	if server == "" {
		return model.Registry{}, errors.New("no referral from IANA")
	}
	hostport := server
	if _, _, err := net.SplitHostPort(hostport); err != nil {
		hostport = net.JoinHostPort(server, "43")
	}
	q := ip.String()
	if strings.Contains(server, "arin.net") {
		q = "n + " + q // ask ARIN for full network records
	}
	raw, err = w.query(ctx, hostport, q)
	if err != nil {
		return model.Registry{}, err
	}
	reg := ParseWhois(raw)
	reg.Server = server
	if reg.Name == "" && reg.Org == "" && reg.Range == "" {
		return reg, errors.New("unparseable WHOIS answer")
	}
	return reg, nil
}

func whoisReferral(raw string) string {
	for _, line := range strings.Split(raw, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "refer", "whois":
			if v = strings.TrimSpace(v); v != "" {
				return v
			}
		}
	}
	return ""
}

var (
	whoisAbuseLine = regexp.MustCompile(`(?i)abuse contact for .* is '([^']+)'`)
	emailRe        = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)
)

type whoisBlock map[string][]string

func (b whoisBlock) first(keys ...string) string {
	for _, k := range keys {
		if v := b[k]; len(v) > 0 && v[0] != "" {
			return v[0]
		}
	}
	return ""
}

func (b whoisBlock) has(keys ...string) bool { return b.first(keys...) != "" }

// ParseWhois extracts the key registration fields from a raw WHOIS answer in
// either the RPSL style (RIPE, APNIC, AFRINIC, LACNIC) or the ARIN style.
func ParseWhois(raw string) model.Registry {
	var (
		blocks []whoisBlock
		cur    whoisBlock
		reg    model.Registry
	)
	flush := func() {
		if len(cur) > 0 {
			blocks = append(blocks, cur)
		}
		cur = nil
	}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimRight(line, "\r \t")
		if strings.HasPrefix(line, "%") || strings.HasPrefix(line, "#") {
			if m := whoisAbuseLine.FindStringSubmatch(line); m != nil && reg.AbuseEmail == "" {
				reg.AbuseEmail = m[1]
			}
			continue
		}
		if strings.TrimSpace(line) == "" {
			flush()
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok || strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
			continue // continuation line or free text
		}
		if cur == nil {
			cur = whoisBlock{}
		}
		k = strings.ToLower(strings.TrimSpace(k))
		cur[k] = append(cur[k], strings.TrimSpace(v))
	}
	flush()

	var netBlock whoisBlock
	arin := false
	for _, b := range blocks {
		switch {
		case b.has("netrange"):
			netBlock, arin = b, true // ARIN lists the most specific network last
		case b.has("inetnum", "inet6num") && netBlock == nil:
			netBlock = b // RPSL registries list the most specific object first
		}
	}
	if netBlock != nil {
		reg.Range = netBlock.first("netrange", "inetnum", "inet6num")
		reg.CIDR = netBlock.first("cidr")
		reg.Name = netBlock.first("netname")
		reg.Handle = netBlock.first("nethandle")
		reg.Type = netBlock.first("nettype", "status")
		reg.Country = normCountry(netBlock.first("country"))
		reg.Registered = shortDate(netBlock.first("regdate", "created"))
		reg.LastChanged = shortDate(netBlock.first("updated", "last-modified", "changed"))
		reg.Org = netBlock.first("owner")
		if arin {
			// "Organization: Google LLC (GOGL)" -> "Google LLC"
			org := netBlock.first("organization")
			if i := strings.LastIndex(org, " ("); i > 0 {
				org = org[:i]
			}
			reg.Org = org
		}
	}
	for _, b := range blocks {
		if name := b.first("org-name", "orgname"); name != "" && (reg.Org == "" || !arin) {
			reg.Org = name
			if !arin {
				break
			}
		}
	}
	if reg.Org == "" && netBlock != nil {
		reg.Org = netBlock.first("descr")
	}
	for _, b := range blocks {
		if reg.Country == "" {
			reg.Country = normCountry(b.first("country"))
		}
		if reg.AbuseEmail == "" {
			reg.AbuseEmail = b.first("orgabuseemail", "abuse-mailbox")
		}
	}
	if reg.AbuseEmail == "" {
		for _, m := range emailRe.FindAllString(raw, -1) {
			if strings.Contains(strings.ToLower(m), "abuse") {
				reg.AbuseEmail = m
				break
			}
		}
	}
	return reg
}
