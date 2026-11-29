// SPDX-License-Identifier: GPL-3.0-or-later

package probe

import (
	"context"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/Link2theWorld/ipmint/internal/model"
	"github.com/Link2theWorld/ipmint/internal/netutil"
)

// Fetcher performs one browser-like GET. It is the only network dependency
// of a service check, which keeps the checks unit-testable.
type Fetcher func(ctx context.Context, url string, hdr map[string]string) (*netutil.Response, error)

// ServiceCheck is one streaming / AI accessibility heuristic.
type ServiceCheck struct {
	Name     string
	Category string // "ai" or "streaming"
	Run      func(ctx context.Context, fetch Fetcher) model.Service
}

// Streaming probes the regional accessibility of consumer services from the
// current egress. Every check is a best-effort heuristic over public pages.
type Streaming struct {
	HTTP    *http.Client
	Checks  []ServiceCheck
	Timeout time.Duration
}

func (p *Streaming) Name() string { return "streaming" }

// DefaultServiceChecks is the built-in service list, in display order.
func DefaultServiceChecks() []ServiceCheck {
	return []ServiceCheck{
		{"OpenAI / ChatGPT", "ai", checkOpenAI},
		{"Anthropic / Claude", "ai", checkClaude},
		{"Google Gemini", "ai", checkGemini},
		{"Netflix", "streaming", checkNetflix},
		{"Disney+", "streaming", checkDisney},
		{"YouTube", "streaming", checkYouTube},
		{"TikTok", "streaming", checkTikTok},
		{"Spotify", "streaming", checkSpotify},
	}
}

func (p *Streaming) Probe(ctx context.Context, _ netip.Addr, rep *model.IPReport) {
	checks := p.Checks
	if checks == nil {
		checks = DefaultServiceChecks()
	}
	fetch := func(ctx context.Context, url string, hdr map[string]string) (*netutil.Response, error) {
		h := map[string]string{
			"User-Agent":      netutil.BrowserUA,
			"Accept":          "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
			"Accept-Language": "en-US,en;q=0.9",
		}
		for k, v := range hdr {
			h[k] = v
		}
		return netutil.Fetch(ctx, p.HTTP, http.MethodGet, url, h, 1<<20)
	}
	results := make([]model.Service, len(checks))
	var g errgroup.Group
	for i, c := range checks {
		g.Go(func() error {
			cctx, cancel := context.WithTimeout(ctx, orTimeout(p.Timeout))
			defer cancel()
			svc := c.Run(cctx, fetch)
			svc.Name, svc.Category = c.Name, c.Category
			results[i] = svc
			return nil
		})
	}
	_ = g.Wait()
	rep.Update(func(r *model.IPReport) {
		r.ServicesStatus = model.StatusOK
		r.Services = results
	})
}

func svcNA(err error) model.Service {
	return model.Service{Status: model.SvcNA, Detail: netutil.Reason(err)}
}

// aiRestricted lists regions the three AI providers publicly exclude. It is a
// secondary signal used when a provider's own answer is inconclusive.
var aiRestricted = map[string]bool{
	"CN": true, "HK": true, "MO": true, "RU": true, "BY": true,
	"IR": true, "KP": true, "SY": true, "CU": true,
}

var traceLocRe = regexp.MustCompile(`(?m)^loc=([A-Z]{2})\s*$`)

// cfRegion reads the two-letter region from a Cloudflare trace page.
func cfRegion(ctx context.Context, fetch Fetcher, host string) string {
	resp, err := fetch(ctx, "https://"+host+"/cdn-cgi/trace", nil)
	if err != nil || resp.Status != http.StatusOK {
		return ""
	}
	if m := traceLocRe.FindSubmatch(resp.Body); m != nil {
		return string(m[1])
	}
	return ""
}

func firstMatch(body []byte, res ...*regexp.Regexp) string {
	for _, re := range res {
		if m := re.FindSubmatch(body); m != nil {
			return string(m[1])
		}
	}
	return ""
}

// --- AI services -----------------------------------------------------------

func checkOpenAI(ctx context.Context, fetch Fetcher) model.Service {
	var (
		region  string
		resp    *netutil.Response
		respErr error
		g       errgroup.Group
	)
	g.Go(func() error { region = cfRegion(ctx, fetch, "chatgpt.com"); return nil })
	g.Go(func() error {
		resp, respErr = fetch(ctx, "https://api.openai.com/compliance/cookie_requirements", map[string]string{
			"Accept":  "*/*",
			"Origin":  "https://platform.openai.com",
			"Referer": "https://platform.openai.com/",
		})
		return nil
	})
	_ = g.Wait()
	return interpretOpenAI(region, resp, respErr)
}

func interpretOpenAI(region string, resp *netutil.Response, err error) model.Service {
	svc := model.Service{Region: region}
	switch {
	case err == nil && strings.Contains(string(resp.Body), "unsupported_country"):
		svc.Status, svc.Detail = model.SvcBlocked, "API reports unsupported_country"
	case aiRestricted[region]:
		svc.Status, svc.Detail = model.SvcBlocked, "region is on the provider's unsupported list"
	case err == nil:
		svc.Status = model.SvcAvailable
	case region != "":
		svc.Status, svc.Detail = model.SvcAvailable, "inferred from region; API check failed: "+netutil.Reason(err)
	default:
		return svcNA(err)
	}
	return svc
}

func checkClaude(ctx context.Context, fetch Fetcher) model.Service {
	var (
		region  string
		resp    *netutil.Response
		respErr error
		g       errgroup.Group
	)
	g.Go(func() error { region = cfRegion(ctx, fetch, "claude.ai"); return nil })
	g.Go(func() error { resp, respErr = fetch(ctx, "https://claude.ai/login", nil); return nil })
	_ = g.Wait()
	return interpretClaude(region, resp, respErr)
}

func interpretClaude(region string, resp *netutil.Response, err error) model.Service {
	svc := model.Service{Region: region}
	switch {
	case err == nil && resp.URL != nil && strings.Contains(resp.URL.String(), "unavailable-in-region"):
		svc.Status, svc.Detail = model.SvcBlocked, "redirected to the unavailable-in-region page"
	case aiRestricted[region]:
		svc.Status, svc.Detail = model.SvcBlocked, "region is on the provider's unsupported list"
	case err == nil && resp.Status == http.StatusOK:
		svc.Status = model.SvcAvailable
	case err == nil && region != "":
		svc.Status, svc.Detail = model.SvcAvailable, "inferred from region (login page answered a bot challenge)"
	case err == nil:
		svc.Status, svc.Detail = model.SvcUnknown, (&netutil.HTTPError{Status: resp.Status}).Error()
	case region != "":
		svc.Status, svc.Detail = model.SvcAvailable, "inferred from region; login page failed: "+netutil.Reason(err)
	default:
		return svcNA(err)
	}
	return svc
}

var geminiRegionRe = regexp.MustCompile(`,2,1,200,"([A-Z]{3})"`)

// aiRestricted3 mirrors aiRestricted for the alpha-3 codes Gemini embeds.
var aiRestricted3 = map[string]bool{
	"CHN": true, "HKG": true, "MAC": true, "RUS": true, "BLR": true,
	"IRN": true, "PRK": true, "SYR": true, "CUB": true,
}

func checkGemini(ctx context.Context, fetch Fetcher) model.Service {
	resp, err := fetch(ctx, "https://gemini.google.com/", nil)
	if err != nil {
		return svcNA(err)
	}
	return interpretGemini(resp)
}

func interpretGemini(resp *netutil.Response) model.Service {
	svc := model.Service{Region: firstMatch(resp.Body, geminiRegionRe)}
	body := string(resp.Body)
	switch {
	case resp.URL != nil && strings.Contains(resp.URL.Path, "/sorry"):
		svc.Status, svc.Detail = model.SvcNA, "Google served a CAPTCHA"
	case resp.Status != http.StatusOK:
		svc.Status, svc.Detail = model.SvcUnknown, (&netutil.HTTPError{Status: resp.Status}).Error()
	case aiRestricted3[svc.Region]:
		svc.Status, svc.Detail = model.SvcBlocked, "region is on the provider's unsupported list"
	case strings.Contains(body, "45631641,null,true"):
		svc.Status = model.SvcAvailable
	case svc.Region != "":
		svc.Status, svc.Detail = model.SvcAvailable, "app page served for this region"
	default:
		svc.Status, svc.Detail = model.SvcUnknown, "region marker not found (the heuristic may be stale)"
	}
	return svc
}

// --- Streaming services ----------------------------------------------------

const (
	netflixOriginal = "https://www.netflix.com/title/81280792" // Netflix original
	netflixLicensed = "https://www.netflix.com/title/70143836" // licensed catalogue title
)

var (
	netflixURLRe   = regexp.MustCompile(`netflix\.com/([a-z]{2})(?:-[a-z]{2})?/title`)
	netflixBodyRes = []*regexp.Regexp{
		regexp.MustCompile(`"requestCountry":\{"id":"([A-Z]{2})"`),
		regexp.MustCompile(`"currentCountry":"([A-Z]{2})"`),
		regexp.MustCompile(`"countryCode":"([A-Z]{2})"`),
		regexp.MustCompile(`"country":"([A-Z]{2})"`),
	}
)

func checkNetflix(ctx context.Context, fetch Fetcher) model.Service {
	var (
		orig, lic       *netutil.Response
		origErr, licErr error
		g               errgroup.Group
	)
	g.Go(func() error { orig, origErr = fetch(ctx, netflixOriginal, nil); return nil })
	g.Go(func() error { lic, licErr = fetch(ctx, netflixLicensed, nil); return nil })
	_ = g.Wait()
	if origErr != nil && licErr != nil {
		return svcNA(origErr)
	}
	return interpretNetflix(orig, lic)
}

// interpretNetflix compares an original title with a licensed one: both
// visible means the full catalogue, only the original means "originals only".
func interpretNetflix(orig, lic *netutil.Response) model.Service {
	status := func(r *netutil.Response) int {
		if r == nil {
			return 0
		}
		return r.Status
	}
	svc := model.Service{}
	for _, r := range []*netutil.Response{lic, orig} {
		if r == nil || svc.Region != "" {
			continue
		}
		svc.Region = firstMatch(r.Body, netflixBodyRes...)
		if svc.Region == "" && r.URL != nil {
			if m := netflixURLRe.FindStringSubmatch(r.URL.String()); m != nil {
				svc.Region = strings.ToUpper(m[1])
			}
		}
	}
	o, l := status(orig), status(lic)
	switch {
	case o == http.StatusForbidden || l == http.StatusForbidden:
		svc.Status, svc.Detail = model.SvcBlocked, "HTTP 403 (address rejected)"
	case l == http.StatusOK:
		svc.Status = model.SvcFull
	case o == http.StatusOK:
		svc.Status, svc.Detail = model.SvcOriginals, "licensed catalogue hidden"
	case o == http.StatusNotFound && l == http.StatusNotFound:
		svc.Status, svc.Detail = model.SvcOriginals, "reference titles hidden in this region"
	default:
		svc.Status, svc.Detail = model.SvcUnknown, "unexpected answers"
	}
	return svc
}

var regionJSONRe = regexp.MustCompile(`"(?:region|countryCode|country)"\s*:\s*"([A-Za-z]{2})"`)

func checkDisney(ctx context.Context, fetch Fetcher) model.Service {
	resp, err := fetch(ctx, "https://www.disneyplus.com/", nil)
	if err != nil {
		return svcNA(err)
	}
	return interpretDisney(resp)
}

// interpretDisney is deliberately coarse: an exact entitlement check needs
// Disney's device-token flow and its embedded client key, which this tool
// does not carry.
func interpretDisney(resp *netutil.Response) model.Service {
	svc := model.Service{Region: strings.ToUpper(firstMatch(resp.Body, regionJSONRe))}
	final := ""
	if resp.URL != nil {
		final = resp.URL.String()
	}
	switch {
	case strings.Contains(final, "unavailable") || strings.Contains(final, "preview"):
		svc.Status, svc.Detail = model.SvcBlocked, "redirected to the not-available page"
	case resp.Status == http.StatusForbidden:
		svc.Status, svc.Detail = model.SvcBlocked, "HTTP 403 (address rejected)"
	case resp.Status == http.StatusOK:
		svc.Status, svc.Detail = model.SvcAvailable, "storefront reachable (coarse check)"
	default:
		svc.Status, svc.Detail = model.SvcUnknown, (&netutil.HTTPError{Status: resp.Status}).Error()
	}
	return svc
}

var youtubeRegionRes = []*regexp.Regexp{
	regexp.MustCompile(`"contentRegion":"([A-Z]{2})"`),
	regexp.MustCompile(`"INNERTUBE_CONTEXT_GL":"([A-Z]{2})"`),
	regexp.MustCompile(`"GL":"([A-Z]{2})"`),
}

func checkYouTube(ctx context.Context, fetch Fetcher) model.Service {
	resp, err := fetch(ctx, "https://www.youtube.com/premium", map[string]string{
		"Cookie": "SOCS=CAI; CONSENT=YES+1", // skip the EU consent interstitial
	})
	if err != nil {
		return svcNA(err)
	}
	return interpretYouTube(resp)
}

func interpretYouTube(resp *netutil.Response) model.Service {
	svc := model.Service{Region: firstMatch(resp.Body, youtubeRegionRes...)}
	body := string(resp.Body)
	host := ""
	if resp.URL != nil {
		host = resp.URL.Hostname()
	}
	switch {
	case strings.HasSuffix(host, "google.cn"):
		svc.Region, svc.Status, svc.Detail = "CN", model.SvcBlocked, "redirected to google.cn"
	case resp.Status != http.StatusOK:
		svc.Status, svc.Detail = model.SvcUnknown, (&netutil.HTTPError{Status: resp.Status}).Error()
	case strings.Contains(body, "Premium is not available in your country"):
		svc.Status, svc.Detail = model.SvcPartial, "YouTube reachable, Premium not offered"
	case svc.Region != "":
		svc.Status, svc.Detail = model.SvcAvailable, "Premium offered"
	default:
		svc.Status, svc.Detail = model.SvcUnknown, "region marker not found"
	}
	return svc
}

var tiktokRegionRe = regexp.MustCompile(`"region":"([A-Z]{2})"`)

func checkTikTok(ctx context.Context, fetch Fetcher) model.Service {
	resp, err := fetch(ctx, "https://www.tiktok.com/", nil)
	if err != nil {
		return svcNA(err)
	}
	return interpretTikTok(resp)
}

func interpretTikTok(resp *netutil.Response) model.Service {
	svc := model.Service{Region: firstMatch(resp.Body, tiktokRegionRe)}
	final := ""
	if resp.URL != nil {
		final = resp.URL.String()
	}
	switch {
	case strings.Contains(final, "notfound") || strings.Contains(final, "/about"):
		svc.Status, svc.Detail = model.SvcBlocked, "redirected to the not-available page"
	case resp.Status == http.StatusForbidden:
		svc.Status, svc.Detail = model.SvcBlocked, "HTTP 403 (address rejected)"
	case resp.Status == http.StatusOK && svc.Region != "":
		svc.Status = model.SvcAvailable
	case resp.Status == http.StatusOK:
		svc.Status, svc.Detail = model.SvcUnknown, "region marker not found"
	default:
		svc.Status, svc.Detail = model.SvcUnknown, (&netutil.HTTPError{Status: resp.Status}).Error()
	}
	return svc
}

var spotifyPathRe = regexp.MustCompile(`^/([a-z]{2})(?:-[a-z]{2,4})?(?:/|$)`)

func checkSpotify(ctx context.Context, fetch Fetcher) model.Service {
	// The premium page redirects to a per-market path such as /us/premium/.
	resp, err := fetch(ctx, "https://www.spotify.com/premium/", nil)
	if err != nil {
		return svcNA(err)
	}
	return interpretSpotify(resp)
}

func interpretSpotify(resp *netutil.Response) model.Service {
	svc := model.Service{}
	path, final := "", ""
	if resp.URL != nil {
		path, final = resp.URL.Path, resp.URL.String()
	}
	if m := spotifyPathRe.FindStringSubmatch(path); m != nil {
		svc.Region = strings.ToUpper(m[1])
	}
	switch {
	case strings.Contains(final, "why-not-available"):
		svc.Status, svc.Detail = model.SvcBlocked, "market not served"
	case resp.Status == http.StatusForbidden:
		svc.Status, svc.Detail = model.SvcBlocked, "HTTP 403 (address rejected)"
	case resp.Status == http.StatusOK && svc.Region != "":
		svc.Status = model.SvcAvailable
	case resp.Status == http.StatusOK:
		svc.Status, svc.Detail = model.SvcUnknown, "storefront region not exposed"
	default:
		svc.Status, svc.Detail = model.SvcUnknown, (&netutil.HTTPError{Status: resp.Status}).Error()
	}
	return svc
}
