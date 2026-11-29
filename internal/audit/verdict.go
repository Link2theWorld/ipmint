// SPDX-License-Identifier: GPL-3.0-or-later

package audit

import (
	"fmt"
	"sort"
	"strings"

	"github.com/Link2theWorld/ipmint/internal/model"
)

// Verdict codes.
const (
	CodeResidential  = "residential"
	CodeMobile       = "mobile"
	CodeHosting      = "hosting"
	CodeBusiness     = "business"
	CodeEducation    = "education"
	CodeBroadcast    = "broadcast"
	CodeWashed       = "geofeed_washed"
	CodeDisputed     = "disputed_residential"
	CodeUnannounced  = "unannounced"
	CodeInconclusive = "inconclusive"
)

// Layer readings.
const (
	readAccess    = "access"
	readHosting   = "hosting"
	readTransit   = "transit"
	readBusiness  = "business"
	readEducation = "education"
)

// readPeeringDB maps a PeeringDB info_type to what it says about the network.
func readPeeringDB(infoType string) string {
	switch strings.ToLower(strings.TrimSpace(infoType)) {
	case "cable/dsl/isp":
		return readAccess
	case "content":
		return readHosting
	case "nsp", "network services", "route server", "route collector":
		// Transit and infrastructure operators sell to both access and
		// hosting customers, so this reading is neutral.
		return readTransit
	case "enterprise", "non-profit", "government":
		return readBusiness
	case "educational/research":
		return readEducation
	}
	return ""
}

func readPTR(class string) string {
	switch class {
	case model.PTRResidential:
		return readAccess
	case model.PTRHosting:
		return readHosting
	}
	return ""
}

// geoConsensus returns the majority country code among geolocation sources.
func geoConsensus(geo []model.GeoRecord) (cc string, agree, total int) {
	counts := map[string]int{}
	for _, g := range geo {
		if g.Status == model.StatusOK && len(g.CountryCode) == 2 {
			counts[g.CountryCode]++
			total++
		}
	}
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if counts[k] > agree {
			cc, agree = k, counts[k]
		}
	}
	return cc, agree, total
}

func isCC(s string) bool { return len(s) == 2 && s != "EU" && s != "AP" && s != "ZZ" }

// Evaluate cross-verifies the registration, routing, self-declared identity,
// reverse DNS and commercial database layers and returns the carrier reality
// verdict. It only reads rep; call Aggregate first so Usage.Consensus is set.
func Evaluate(rep *model.IPReport) model.Verdict {
	var v model.Verdict
	rep.Update(func(r *model.IPReport) { v = evaluate(r) })
	return v
}

func evaluate(r *model.IPReport) model.Verdict {
	var (
		v       model.Verdict
		support = func(f string, a ...any) {
			v.Evidence = append(v.Evidence, model.Evidence{Kind: "support", Text: fmt.Sprintf(f, a...)})
		}
		conflict = func(f string, a ...any) {
			v.Evidence = append(v.Evidence, model.Evidence{Kind: "conflict", Text: fmt.Sprintf(f, a...)})
		}
		info = func(f string, a ...any) {
			v.Evidence = append(v.Evidence, model.Evidence{Kind: "info", Text: fmt.Sprintf(f, a...)})
		}
		layer = func(name, observed, reads string) {
			v.Layers = append(v.Layers, model.LayerVote{Layer: name, Observed: observed, Reads: reads})
		}
	)

	// --- Collect the layers -------------------------------------------------
	regOK := r.Registry.Status == model.StatusOK
	rdapCC := ""
	if regOK {
		if isCC(r.Registry.Country) {
			rdapCC = r.Registry.Country
		}
		layer("Registry", joinNonEmpty(" · ", r.Registry.Name, r.Registry.Org, r.Registry.Country), "")
	} else {
		layer("Registry", r.Registry.Status, "")
	}

	bgpOK := r.BGP.Status == model.StatusOK
	asnCC := ""
	switch {
	case bgpOK && r.BGP.Announced:
		if isCC(r.BGP.ASNCountry) {
			asnCC = r.BGP.ASNCountry
		}
		obs := fmt.Sprintf("%s ← AS%d", r.BGP.Prefix, r.BGP.OriginASNs[0])
		layer("BGP", joinNonEmpty(" · ", obs, r.BGP.Holder, r.BGP.ASNCountry), "")
	case bgpOK:
		layer("BGP", "not announced", "")
	default:
		layer("BGP", r.BGP.Status, "")
	}

	pdb := ""
	if r.PeeringDB.Status == model.StatusOK {
		pdb = readPeeringDB(r.PeeringDB.InfoType)
		obs := joinNonEmpty(" · ", r.PeeringDB.Name, orDash(r.PeeringDB.InfoType), r.PeeringDB.InfoScope,
			fmt.Sprintf("%d IX / %d fac", r.PeeringDB.IXCount, r.PeeringDB.FacCount))
		layer("PeeringDB", obs, pdb)
	} else {
		layer("PeeringDB", r.PeeringDB.Status, "")
	}

	ptr := ""
	switch {
	case r.RDNS.Status != model.StatusOK:
		layer("rDNS", r.RDNS.Status, "")
	case len(r.RDNS.Names) == 0:
		layer("rDNS", "no PTR record", "")
	default:
		ptr = readPTR(r.RDNS.Class)
		obs := r.RDNS.Names[0]
		if len(r.RDNS.Tokens) > 0 {
			obs += " [" + strings.Join(r.RDNS.Tokens, ",") + "]"
		}
		layer("rDNS", obs, ptr)
	}

	com := r.Usage.Consensus
	comRead := map[string]string{
		UsageISP: readAccess, UsageMobile: readAccess, UsageHosting: readHosting,
		UsageBusiness: readBusiness, UsageEducation: readEducation,
	}[com]
	if com != "" {
		var parts []string
		for _, vote := range r.Usage.Votes {
			if vote.Type != "" {
				parts = append(parts, vote.Source+"="+vote.Type)
			}
		}
		layer("Commercial DBs", strings.Join(parts, ", "), comRead)
	} else {
		layer("Commercial DBs", "no usage type available", "")
	}

	geoCC, agree, total := geoConsensus(r.Geo)
	if geoCC != "" {
		layer("Geolocation", fmt.Sprintf("%s (%d/%d sources)", geoCC, agree, total), "")
	} else {
		layer("Geolocation", "no data", "")
	}

	// --- Decide the network class ------------------------------------------
	infraHosting := pdb == readHosting || ptr == readHosting
	infraAccess := pdb == readAccess || ptr == readAccess
	infraDesc := func(want string) string {
		var parts []string
		if pdb == want {
			parts = append(parts, fmt.Sprintf("PeeringDB lists AS%d as %q", r.PeeringDB.ASN, r.PeeringDB.InfoType))
		}
		if ptr == want {
			parts = append(parts, fmt.Sprintf("PTR %s matches %s naming", r.RDNS.Names[0], r.RDNS.Class))
		}
		return strings.Join(parts, " and ")
	}

	washed, disputed := false, false
	v.Confidence = "medium"
	switch {
	case bgpOK && !r.BGP.Announced:
		v.Code, v.Label, v.Class, v.Confidence = CodeUnannounced, "Not Announced in BGP (unrouted address)", "unknown", "high"
		conflict("RIPEstat sees no prefix covering this address in the global routing table")

	case comRead == readAccess:
		v.Class = "residential"
		if com == UsageMobile {
			v.Class = "mobile"
		}
		switch {
		case infraHosting && !infraAccess:
			washed = true
			v.Confidence = "medium"
			if pdb == readHosting && ptr == readHosting {
				v.Confidence = "high"
			}
			v.Class = "hosting"
			conflict("Commercial databases label the address %s, but %s", strings.ToUpper(com), infraDesc(readHosting))
		case infraHosting && infraAccess:
			v.Confidence = "low"
			support("Commercial databases label the address %s", strings.ToUpper(com))
			conflict("Infrastructure layers disagree: %s; %s", infraDesc(readAccess), infraDesc(readHosting))
		case infraAccess:
			v.Confidence = "high"
			support("Commercial databases label the address %s and %s", strings.ToUpper(com), infraDesc(readAccess))
		default:
			support("Commercial databases label the address %s", strings.ToUpper(com))
			info("Neither PeeringDB nor reverse DNS independently confirms an access network")
		}

	case comRead == readHosting:
		v.Class = "hosting"
		switch {
		case infraAccess && !infraHosting:
			disputed = true
			v.Class, v.Confidence = "residential", "low"
			conflict("Commercial databases label the address HOSTING, but %s", infraDesc(readAccess))
		case infraHosting:
			v.Confidence = "high"
			support("Commercial databases label the address HOSTING and %s", infraDesc(readHosting))
		default:
			support("Commercial databases label the address HOSTING")
		}

	case comRead == readBusiness || comRead == readEducation:
		v.Class = com
		support("Commercial databases label the address %s", strings.ToUpper(com))
		if (comRead == readBusiness && pdb == readBusiness) || (comRead == readEducation && pdb == readEducation) {
			v.Confidence = "high"
			support("PeeringDB lists AS%d as %q", r.PeeringDB.ASN, r.PeeringDB.InfoType)
		}

	default: // no commercial label: fall back to the infrastructure layers
		v.Confidence = "low"
		switch {
		case infraHosting && !infraAccess:
			v.Class = "hosting"
			support("No commercial usage label; %s", infraDesc(readHosting))
		case infraAccess && !infraHosting:
			v.Class = "residential"
			support("No commercial usage label; %s", infraDesc(readAccess))
		case pdb == readBusiness:
			v.Class = "business"
			support("No commercial usage label; PeeringDB lists AS%d as %q", r.PeeringDB.ASN, r.PeeringDB.InfoType)
		case pdb == readEducation:
			v.Class = "education"
			support("No commercial usage label; PeeringDB lists AS%d as %q", r.PeeringDB.ASN, r.PeeringDB.InfoType)
		default:
			v.Class = "unknown"
		}
	}

	if pdb == readTransit {
		info("PeeringDB lists AS%d as %q, which is neutral between access and hosting", r.PeeringDB.ASN, r.PeeringDB.InfoType)
	}
	for _, bl := range r.Mail.DNSBL {
		if bl.Status == model.BLPolicy && strings.Contains(bl.Meaning, "PBL") {
			info("Spamhaus PBL lists the range as end-user space, typical of access networks")
		}
	}

	// --- Decide nativity: registration country vs. where it is used ---------
	usedCC, usedBy := geoCC, "geolocation consensus"
	if usedCC == "" {
		usedCC, usedBy = asnCC, "origin ASN registration"
	}
	broadcast := false
	switch {
	case rdapCC != "" && usedCC != "" && rdapCC != usedCC:
		broadcast = true
		v.Native = new(bool)
		conflict("Registered in %s (%s) but %s places it in %s", rdapCC, orDash(r.Registry.Name), usedBy, usedCC)
		if asnCC != "" && asnCC != rdapCC && r.BGP.Announced {
			conflict("Announced by AS%d (%s), an ASN registered in %s", r.BGP.OriginASNs[0], orDash(r.BGP.Holder), asnCC)
		}
	case rdapCC != "" && usedCC != "":
		yes := true
		v.Native = &yes
		support("Registration country %s matches %s", rdapCC, usedBy)
		if asnCC != "" && asnCC != rdapCC && r.BGP.Announced {
			info("Origin AS%d is registered in %s, a foreign network announcing a locally registered block", r.BGP.OriginASNs[0], asnCC)
		}
	default:
		info("Nativity not determined: registration or location country is missing")
	}

	// --- Label --------------------------------------------------------------
	if v.Code == CodeUnannounced {
		return v
	}
	switch {
	case washed:
		v.Code = CodeWashed
		v.Label = "Suspected Geofeed-Washed Hosting (Commercial=ISP, PeeringDB/PTR=Datacenter)"
	case broadcast:
		v.Code = CodeBroadcast
		v.Label = "Broadcast / Swapped IP (RDAP ≠ BGP)"
	case disputed:
		v.Code = CodeDisputed
		v.Label = "Likely Residential ISP (commercial Hosting label disputed)"
	case v.Class == "unknown":
		v.Code, v.Label, v.Confidence = CodeInconclusive, "Inconclusive (insufficient independent evidence)", "low"
	default:
		names := map[string]string{
			"residential": "Residential ISP", "mobile": "Mobile Carrier",
			"hosting": "Datacenter / Hosting", "business": "Business / Enterprise Network",
			"education": "Education / Research Network",
		}
		v.Code = v.Class
		if v.Native != nil && *v.Native {
			v.Code = "native_" + v.Class
			v.Label = "Native " + names[v.Class]
		} else {
			v.Label = names[v.Class] + " (nativity unverified)"
		}
	}
	return v
}

func joinNonEmpty(sep string, parts ...string) string {
	var out []string
	for _, p := range parts {
		if strings.TrimSpace(p) != "" {
			out = append(out, p)
		}
	}
	return strings.Join(out, sep)
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
