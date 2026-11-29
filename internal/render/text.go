// SPDX-License-Identifier: GPL-3.0-or-later

// Package render prints a report as an aligned terminal view or as JSON.
package render

import (
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/Link2theWorld/ipmint/internal/model"
)

// Options controls the terminal renderer.
type Options struct {
	Color bool
	Width int
}

// DetectOptions inspects the output file: colours are used only on a real
// terminal, and never when noColor or the NO_COLOR convention asks otherwise.
func DetectOptions(f *os.File, noColor bool) Options {
	isTerm := prepareTerminal(f)
	o := Options{Color: isTerm && !noColor && os.Getenv("NO_COLOR") == ""}
	o.Width = terminalWidth(f)
	if o.Width == 0 {
		o.Width, _ = strconv.Atoi(os.Getenv("COLUMNS"))
	}
	if o.Width == 0 {
		o.Width = 100
	}
	return o
}

type printer struct {
	w     io.Writer
	color bool
	width int
}

func (p *printer) paint(s string, st style) string {
	if !p.color || st == stNone || s == "" {
		return s
	}
	return "\x1b[" + string(st) + "m" + s + "\x1b[0m"
}

func (p *printer) println(parts ...string) {
	fmt.Fprintln(p.w, strings.Join(parts, ""))
}

func (p *printer) section(title string) {
	p.println()
	p.println(p.paint("▌ "+strings.ToUpper(title), stHead))
}

const labelWidth = 16

// kv prints "  label   value", wrapping long values under the value column.
func (p *printer) kv(label string, value cell) {
	avail := p.width - 2 - labelWidth - 1
	lines := wrap(value.text, avail)
	for i, l := range lines {
		lab := ""
		if i == 0 {
			lab = label
		}
		p.println("  ", p.paint(pad(lab, labelWidth), stDim), " ", p.paint(l, value.st))
	}
}

func (p *printer) table(t *table) {
	widths := t.layout(p.width - 2)
	var sb strings.Builder
	sb.WriteString("  ")
	for i, h := range t.head {
		if i > 0 {
			sb.WriteString("  ")
		}
		sb.WriteString(p.paint(pad(truncate(h, widths[i]), widths[i]), stDim))
	}
	p.println(strings.TrimRight(sb.String(), " "))
	for _, row := range t.rows {
		sb.Reset()
		sb.WriteString("  ")
		for i := range t.head {
			if i > 0 {
				sb.WriteString("  ")
			}
			var cl cell
			if i < len(row) {
				cl = row[i]
			}
			txt := truncate(cl.text, widths[i])
			sb.WriteString(p.paint(txt, cl.st))
			if i < len(t.head)-1 {
				sb.WriteString(strings.Repeat(" ", widths[i]-width(txt)))
			}
		}
		p.println(sb.String())
	}
}

// statusCell renders a section status: nothing for ok, dim text otherwise.
func statusCell(status string) cell {
	if status == "" {
		return c("N/A (no result)", stDim)
	}
	return c(status, stDim)
}

func dash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

// Text writes the human-readable report.
func Text(w io.Writer, rep *model.Report, o Options) {
	if o.Width < 60 {
		o.Width = 60
	}
	if o.Width > 140 {
		o.Width = 140
	}
	p := &printer{w: w, color: o.Color, width: o.Width}

	name, tagline := " "+rep.Tool+" "+rep.Version, "  IP quality · network authenticity · reputation audit"
	if width(name)+width(tagline) > o.Width {
		tagline = ""
	}
	p.println(p.paint(name, stBold), p.paint(tagline, stDim))
	meta := []string{rep.GeneratedAt.UTC().Format("2006-01-02 15:04:05 UTC")}
	if rep.Mode == "target" {
		meta = append(meta, "mode: remote target")
	} else {
		meta = append(meta, "mode: local egress")
	}
	if rep.Proxy != "" {
		meta = append(meta, "proxy: "+rep.Proxy)
	}
	if rep.Interface != "" {
		meta = append(meta, "interface: "+rep.Interface)
	}
	meta = append(meta, fmt.Sprintf("%.1fs", float64(rep.DurationMS)/1000))
	for _, l := range wrap(strings.Join(meta, " · "), o.Width-1) {
		p.println(p.paint(" "+l, stDim))
	}
	for _, wmsg := range rep.Warnings {
		p.println(p.paint(" ! "+wmsg, stYellow))
	}

	for _, r := range rep.Results {
		p.ipReport(r)
	}
	p.println()
}

func (p *printer) ipReport(r *model.IPReport) {
	title := fmt.Sprintf("━━ IPv%d  %s ", r.Family, r.IP)
	if n := p.width - width(title); n > 0 {
		title += strings.Repeat("━", n)
	}
	p.println()
	p.println(p.paint(title, stBold))

	p.verdict(r)
	p.geo(r)
	p.registry(r)
	p.network(r)
	p.reputation(r)
	p.services(r)
	p.mail(r)

	if len(r.Notes) > 0 {
		p.section("Notes")
		for _, n := range r.Notes {
			for i, l := range wrap(n, p.width-4) {
				bullet := "· "
				if i > 0 {
					bullet = "  "
				}
				p.println("  ", p.paint(bullet+l, stDim))
			}
		}
	}
}

func verdictStyle(code string) style {
	switch {
	case code == "native_residential" || code == "native_mobile":
		return stBadgeGreen
	case code == "geofeed_washed" || code == "unannounced":
		return stBadgeRed
	case code == "inconclusive":
		return stBadgeDim
	}
	return stBadgeYellow
}

func (p *printer) verdict(r *model.IPReport) {
	v := r.Verdict
	p.section("Carrier Reality Verdict")
	p.println("  ", p.paint(" "+v.Label+" ", verdictStyle(v.Code)))
	native := "undetermined"
	if v.Native != nil {
		native = map[bool]string{true: "yes", false: "no"}[*v.Native]
	}
	p.println("  ", p.paint(fmt.Sprintf("class: %s · native: %s · confidence: %s", dash(v.Class), native, dash(v.Confidence)), stDim))
	p.println()

	t := &table{head: []string{"Layer", "Observed", "Reads as"}}
	for _, l := range v.Layers {
		st := stNone
		switch l.Reads {
		case "access":
			st = stGreen
		case "hosting":
			st = stYellow
		}
		obs := plain(dash(l.Observed))
		if strings.HasPrefix(l.Observed, "N/A") || strings.HasPrefix(l.Observed, "no ") {
			obs.st = stDim
		}
		t.add(plain(l.Layer), obs, c(dash(l.Reads), st))
	}
	p.table(t)
	p.println()
	for _, e := range v.Evidence {
		mark, st := "·", stDim
		switch e.Kind {
		case "support":
			mark, st = "✓", stGreen
		case "conflict":
			mark, st = "✗", stRed
		}
		for i, l := range wrap(e.Text, p.width-6) {
			if i == 0 {
				p.println("  ", p.paint(mark, st), " ", l)
			} else {
				p.println("    ", l)
			}
		}
	}
}

func (p *printer) geo(r *model.IPReport) {
	p.section("Basic Info & Geolocation")
	t := &table{head: []string{"Source", "ASN", "Organization", "CC", "Region / City", "Timezone", "Coordinates"}}
	var failed []model.GeoRecord
	for _, g := range r.Geo {
		if g.Status != model.StatusOK {
			failed = append(failed, g)
			continue
		}
		asn := "-"
		if g.ASN > 0 {
			asn = "AS" + strconv.Itoa(g.ASN)
		}
		org := g.ASOrg
		if org == "" {
			org = g.ISP
		}
		coord := "-"
		if g.Latitude != nil && g.Longitude != nil {
			coord = fmt.Sprintf("%.4f, %.4f", *g.Latitude, *g.Longitude)
		}
		place := strings.Join(nonEmpty(g.Region, g.City), " / ")
		t.add(plain(g.Source), plain(asn), plain(dash(org)), plain(dash(g.CountryCode)),
			plain(dash(place)), plain(dash(g.Timezone)), plain(coord))
	}
	if len(r.Geo) == 0 {
		p.println("  ", p.paint("N/A (no source answered)", stDim))
		return
	}
	if len(t.rows) > 0 {
		p.table(t)
	}
	// Failed sources go below the table so their reason is never truncated.
	for _, g := range failed {
		p.kv(g.Source, statusCell(g.Status))
	}
}

func nonEmpty(parts ...string) []string {
	var out []string
	for _, s := range parts {
		if strings.TrimSpace(s) != "" {
			out = append(out, s)
		}
	}
	return out
}

func (p *printer) registry(r *model.IPReport) {
	p.section("WHOIS / RDAP")
	g := r.Registry
	if g.Status != model.StatusOK {
		p.kv("Status", statusCell(g.Status))
		return
	}
	p.kv("Source", plain(strings.Join(nonEmpty(g.Source, g.Server), " · ")))
	p.kv("Handle", plain(dash(g.Handle)))
	p.kv("NetName", plain(dash(g.Name)))
	p.kv("Organization", plain(dash(g.Org)))
	p.kv("Country", plain(dash(g.Country)))
	p.kv("Type", plain(dash(g.Type)))
	p.kv("Range", plain(dash(strings.Join(nonEmpty(g.Range, g.CIDR), "  ·  "))))
	p.kv("Abuse contact", plain(dash(g.AbuseEmail)))
	p.kv("Registered", plain(dash(g.Registered)+" · last changed "+dash(g.LastChanged)))
	if g.Note != "" {
		p.kv("Note", c(g.Note, stDim))
	}
}

func (p *printer) network(r *model.IPReport) {
	p.section("BGP · PeeringDB · rDNS")
	b := r.BGP
	switch {
	case b.Status != model.StatusOK:
		p.kv("BGP", statusCell(b.Status))
	case !b.Announced:
		p.kv("BGP", c("not announced in the global routing table", stRed))
	default:
		asns := make([]string, len(b.OriginASNs))
		for i, a := range b.OriginASNs {
			asns[i] = "AS" + strconv.Itoa(a)
		}
		p.kv("Prefix", plain(b.Prefix))
		p.kv("Origin ASN", plain(strings.Join(nonEmpty(strings.Join(asns, ", "), b.Holder), "  ")))
		p.kv("ASN country", plain(dash(b.ASNCountry)))
		switch {
		case len(b.Upstreams) > 0:
			ups := make([]string, len(b.Upstreams))
			for i, u := range b.Upstreams {
				ups[i] = "AS" + strconv.Itoa(u.ASN)
				if u.Name != "" {
					ups[i] += " " + u.Name
				}
			}
			p.kv("Upstreams", plain(strings.Join(ups, "; ")))
		case b.UpstreamStatus != "" && b.UpstreamStatus != model.StatusOK:
			p.kv("Upstreams", statusCell(b.UpstreamStatus))
		default:
			p.kv("Upstreams", plain("-"))
		}
	}

	d := r.PeeringDB
	if d.Status != model.StatusOK {
		p.kv("PeeringDB", statusCell(d.Status))
	} else {
		p.kv("PeeringDB", plain(fmt.Sprintf("AS%d %s", d.ASN, d.Name)))
		p.kv("  info_type", plain(dash(d.InfoType)))
		p.kv("  info_scope", plain(dash(d.InfoScope)))
		p.kv("  presence", plain(fmt.Sprintf("%d IX · %d facilities", d.IXCount, d.FacCount)))
	}

	n := r.RDNS
	switch {
	case n.Status != model.StatusOK:
		p.kv("rDNS (PTR)", statusCell(n.Status))
	case len(n.Names) == 0:
		p.kv("rDNS (PTR)", c("no PTR record", stDim))
	default:
		txt := strings.Join(n.Names, ", ") + "  → " + n.Class
		if len(n.Tokens) > 0 {
			txt += " [" + strings.Join(n.Tokens, ", ") + "]"
		}
		p.kv("rDNS (PTR)", plain(txt))
	}
}

func (p *printer) reputation(r *model.IPReport) {
	p.section("IP Type · Risk · Reputation")

	usage := c("unknown", stDim)
	switch r.Usage.Consensus {
	case "":
	case "isp", "mobile":
		usage = c(strings.ToUpper(r.Usage.Consensus), stGreen)
	case "hosting":
		usage = c("HOSTING", stYellow)
	default:
		usage = plain(strings.ToUpper(r.Usage.Consensus))
	}
	p.kv("Usage type", usage)
	if len(r.Usage.Votes) > 0 {
		votes := make([]string, 0, len(r.Usage.Votes))
		for _, v := range r.Usage.Votes {
			votes = append(votes, v.Source+": "+v.Raw)
		}
		p.kv("  by source", c(strings.Join(votes, "; "), stDim))
	}

	var flags strings.Builder
	for i, f := range r.Risk {
		if i > 0 {
			flags.WriteString("  ")
		}
		name := strings.ToUpper(f.Name[:1]) + f.Name[1:]
		if f.Name == "vpn" {
			name = "VPN"
		}
		switch {
		case f.Detected == nil:
			flags.WriteString(p.paint(name+" n/a", stDim))
		case *f.Detected:
			flags.WriteString(p.paint(" "+name+" YES ", stBadgeRed))
		default:
			flags.WriteString(p.paint(name+" no", stGreen))
		}
	}
	p.println("  ", p.paint(pad("Risk factors", labelWidth), stDim), " ", flags.String())
	for _, f := range r.Risk {
		if f.Detected == nil || !*f.Detected {
			continue
		}
		var by []string
		for src, val := range f.Sources {
			if val {
				by = append(by, src)
			}
		}
		sort.Strings(by)
		p.kv("  "+f.Name, c("flagged by "+strings.Join(by, ", "), stDim))
	}

	a := r.AbuseIPDB
	if a.Status != model.StatusOK {
		p.kv("AbuseIPDB", statusCell(a.Status))
		p.kv("  lookup", c(a.Link, stDim))
	} else {
		st := stGreen
		switch {
		case a.Score >= 50:
			st = stRed
		case a.Score > 0:
			st = stYellow
		}
		p.kv("AbuseIPDB", c(fmt.Sprintf("confidence %d%% · %d reports · %d distinct users", a.Score, a.TotalReports, a.DistinctUsers), st))
		p.kv("  usage / ISP", plain(strings.Join(nonEmpty(dash(a.UsageType), a.ISP, a.Domain), " · ")))
		p.kv("  Tor exit", plain(map[bool]string{true: "yes", false: "no"}[a.IsTor]))
		if len(a.TopCategories) > 0 {
			cats := make([]string, len(a.TopCategories))
			for i, cat := range a.TopCategories {
				cats[i] = fmt.Sprintf("%s ×%d", cat.Name, cat.Count)
			}
			p.kv("  top reports", plain(strings.Join(cats, ", ")))
		}
	}

	k := r.CleanTalk
	if k.Status != model.StatusOK {
		p.kv("CleanTalk", statusCell(k.Status))
		p.kv("  lookup", c(k.Link, stDim))
	} else {
		listed := c("clean", stGreen)
		if k.Appears {
			listed = c("LISTED", stRed)
		}
		sec := "no"
		if k.InSecurity {
			sec = "YES"
			listed.st = stRed
		}
		listed.text = fmt.Sprintf("%s · security blacklist: %s · frequency %d · spam rate %s · updated %s",
			listed.text, sec, k.Frequency, strconv.FormatFloat(k.SpamRate, 'f', -1, 64), dash(k.Updated))
		p.kv("CleanTalk", listed)
	}
}

func (p *printer) services(r *model.IPReport) {
	p.section("Streaming & AI Accessibility")
	if r.ServicesStatus != model.StatusOK {
		p.kv("Status", statusCell(r.ServicesStatus))
		return
	}
	t := &table{head: []string{"Service", "Status", "Region", "Detail"}}
	lastCat := ""
	for _, s := range r.Services {
		if lastCat != "" && s.Category != lastCat {
			t.add()
		}
		lastCat = s.Category
		var st cell
		switch s.Status {
		case model.SvcAvailable:
			st = c("Available", stGreen)
		case model.SvcFull:
			st = c("Full unlock", stGreen)
		case model.SvcOriginals:
			st = c("Originals only", stYellow)
		case model.SvcPartial:
			st = c("Restricted", stYellow)
		case model.SvcBlocked:
			st = c("Blocked", stRed)
		case model.SvcNA:
			st = c("N/A", stDim)
		default:
			st = c("Unknown", stDim)
		}
		t.add(plain(s.Name), st, plain(dash(s.Region)), c(s.Detail, stDim))
	}
	p.table(t)
}

func (p *printer) mail(r *model.IPReport) {
	p.section("Mail & DNSBL")
	m := r.Mail.Port25
	st := stDim
	switch m.Status {
	case "open":
		st = stGreen
	case "blocked":
		st = stRed
	case "partial":
		st = stYellow
	case "":
		m.Status = "N/A (no result)"
	}
	txt := m.Status
	if len(m.Targets) > 0 {
		parts := make([]string, len(m.Targets))
		for i, tg := range m.Targets {
			host, _, _ := strings.Cut(tg.Host, ":")
			if tg.Open {
				parts[i] = host + " ✓"
			} else {
				parts[i] = host + " ✗ " + tg.Error
			}
		}
		txt += "  (" + strings.Join(parts, "; ") + ")"
	}
	p.kv("Outbound :25", c(txt, st))

	listed, clean, other := 0, 0, 0
	for _, d := range r.Mail.DNSBL {
		switch d.Status {
		case model.BLListed:
			listed++
		case model.BLClean:
			clean++
		default:
			other++
		}
	}
	sum := c(fmt.Sprintf("%d listed · %d clean · %d other", listed, clean, other), stGreen)
	if listed > 0 {
		sum.st = stRed
	}
	if len(r.Mail.DNSBL) == 0 {
		sum = c("N/A (no result)", stDim)
	}
	p.kv("DNSBL", sum)
	t := &table{head: []string{"  Zone", "Result", "Answer"}}
	for _, d := range r.Mail.DNSBL {
		var res cell
		switch d.Status {
		case model.BLClean:
			res = c("clean", stGreen)
		case model.BLListed:
			res = c("LISTED", stRed)
		case model.BLPolicy:
			res = c("policy listing", stYellow)
		case model.BLRefused:
			res = c("query refused", stDim)
		default:
			res = c(d.Status, stDim)
		}
		ans := strings.Join(nonEmpty(strings.Join(d.Codes, " "), d.Meaning), " · ")
		t.add(plain("  "+d.Zone), res, c(ans, stDim))
	}
	if len(t.rows) > 0 {
		p.table(t)
	}
}
