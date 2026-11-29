// SPDX-License-Identifier: GPL-3.0-or-later

package probe

import (
	"context"
	"errors"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/ipmint/internal/model"
	"github.com/Link2theWorld/ipmint/internal/netutil"
)

func resp(status int, finalURL, body string) *netutil.Response {
	u, _ := url.Parse(finalURL)
	return &netutil.Response{Status: status, URL: u, Body: []byte(body)}
}

func TestInterpretNetflix(t *testing.T) {
	cases := []struct {
		name      string
		orig, lic *netutil.Response
		status    string
		region    string
	}{
		{"full", resp(200, "https://www.netflix.com/jp-en/title/81280792", ""), resp(200, "https://www.netflix.com/jp-en/title/70143836", ""), model.SvcFull, "JP"},
		{"originals", resp(200, "https://www.netflix.com/title/81280792", `x"requestCountry":{"id":"SG"}`), resp(404, "https://www.netflix.com/title/70143836", ""), model.SvcOriginals, "SG"},
		{"blocked", resp(403, "https://www.netflix.com/title/81280792", ""), resp(403, "https://www.netflix.com/title/70143836", ""), model.SvcBlocked, ""},
		{"one failed", nil, resp(200, "https://www.netflix.com/de/title/70143836", ""), model.SvcFull, "DE"},
	}
	for _, c := range cases {
		got := interpretNetflix(c.orig, c.lic)
		if got.Status != c.status || got.Region != c.region {
			t.Errorf("%s: got %s/%q, want %s/%q", c.name, got.Status, got.Region, c.status, c.region)
		}
	}
}

func TestInterpretAI(t *testing.T) {
	if got := interpretOpenAI("US", resp(200, "", `{}`), nil); got.Status != model.SvcAvailable || got.Region != "US" {
		t.Errorf("openai ok: %+v", got)
	}
	if got := interpretOpenAI("", resp(403, "", `{"error":{"code":"unsupported_country"}}`), nil); got.Status != model.SvcBlocked {
		t.Errorf("openai unsupported: %+v", got)
	}
	if got := interpretOpenAI("HK", nil, errors.New("boom")); got.Status != model.SvcBlocked {
		t.Errorf("openai restricted region: %+v", got)
	}
	if got := interpretOpenAI("", nil, context.DeadlineExceeded); got.Status != model.SvcNA || got.Detail != "timeout" {
		t.Errorf("openai n/a: %+v", got)
	}

	if got := interpretClaude("US", resp(200, "https://www.anthropic.com/app-unavailable-in-region", ""), nil); got.Status != model.SvcBlocked {
		t.Errorf("claude redirect: %+v", got)
	}
	if got := interpretClaude("GB", resp(403, "https://claude.ai/login", "Just a moment..."), nil); got.Status != model.SvcAvailable {
		t.Errorf("claude challenge: %+v", got)
	}

	if got := interpretGemini(resp(200, "https://gemini.google.com/", `[45631641,null,true] ,2,1,200,"USA"`)); got.Status != model.SvcAvailable || got.Region != "USA" {
		t.Errorf("gemini ok: %+v", got)
	}
	if got := interpretGemini(resp(200, "https://www.google.com/sorry/index", "")); got.Status != model.SvcNA {
		t.Errorf("gemini captcha: %+v", got)
	}
}

func TestInterpretMedia(t *testing.T) {
	if got := interpretYouTube(resp(200, "https://www.youtube.com/premium", `"contentRegion":"KR"`)); got.Status != model.SvcAvailable || got.Region != "KR" {
		t.Errorf("youtube ok: %+v", got)
	}
	if got := interpretYouTube(resp(200, "https://www.youtube.com/premium", `"contentRegion":"CU" Premium is not available in your country`)); got.Status != model.SvcPartial {
		t.Errorf("youtube no premium: %+v", got)
	}
	if got := interpretYouTube(resp(200, "https://www.google.cn/", "")); got.Status != model.SvcBlocked || got.Region != "CN" {
		t.Errorf("youtube cn: %+v", got)
	}
	if got := interpretTikTok(resp(200, "https://www.tiktok.com/", `{"region":"US"}`)); got.Status != model.SvcAvailable || got.Region != "US" {
		t.Errorf("tiktok ok: %+v", got)
	}
	if got := interpretTikTok(resp(200, "https://www.tiktok.com/hk/notfound", "")); got.Status != model.SvcBlocked {
		t.Errorf("tiktok hk: %+v", got)
	}
	if got := interpretGemini(resp(200, "https://gemini.google.com/", `x,2,1,200,"HKG"`)); got.Status != model.SvcBlocked {
		t.Errorf("gemini restricted: %+v", got)
	}
	if got := interpretDisney(resp(200, "https://www.disneyplus.com/", `{"region":"us"}`)); got.Status != model.SvcAvailable || got.Region != "US" {
		t.Errorf("disney ok: %+v", got)
	}
	if got := interpretSpotify(resp(200, "https://www.spotify.com/kr-ko/premium/", "")); got.Status != model.SvcAvailable || got.Region != "KR" {
		t.Errorf("spotify ok: %+v", got)
	}
	if got := interpretSpotify(resp(200, "https://www.spotify.com/us/why-not-available/", "")); got.Status != model.SvcBlocked {
		t.Errorf("spotify unavailable: %+v", got)
	}
	if got := interpretDisney(resp(200, "https://www.disneyplus.com/unavailable", "")); got.Status != model.SvcBlocked {
		t.Errorf("disney unavailable: %+v", got)
	}
}

// One slow or failing service must not delay or break the others.
func TestStreamingIsolation(t *testing.T) {
	checks := []ServiceCheck{
		{"Fast", "ai", func(context.Context, Fetcher) model.Service { return model.Service{Status: model.SvcAvailable} }},
		{"Hangs", "streaming", func(ctx context.Context, _ Fetcher) model.Service {
			<-ctx.Done()
			return svcNA(ctx.Err())
		}},
	}
	rep := &model.IPReport{}
	start := time.Now()
	(&Streaming{Checks: checks, Timeout: 200 * time.Millisecond}).Probe(context.Background(), netip.Addr{}, rep)
	if time.Since(start) > 2*time.Second {
		t.Fatal("timeout not enforced")
	}
	if len(rep.Services) != 2 || rep.Services[0].Name != "Fast" || rep.Services[0].Status != model.SvcAvailable {
		t.Fatalf("services = %+v", rep.Services)
	}
	if rep.Services[1].Status != model.SvcNA || !strings.Contains(rep.Services[1].Detail, "timeout") {
		t.Errorf("hung service = %+v", rep.Services[1])
	}
}
