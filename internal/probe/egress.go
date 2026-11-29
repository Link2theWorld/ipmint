// SPDX-License-Identifier: GPL-3.0-or-later

package probe

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/Link2theWorld/ipmint/internal/netutil"
)

// Echo endpoints that only have records of a single address family, so they
// reveal the egress address of that family even behind a proxy.
var (
	EgressEndpointsV4 = []string{
		"https://api4.ipify.org",
		"https://ipv4.icanhazip.com",
		"https://v4.ident.me",
	}
	EgressEndpointsV6 = []string{
		"https://api6.ipify.org",
		"https://ipv6.icanhazip.com",
		"https://v6.ident.me",
	}
)

// DetectEgress races the echo endpoints of one family and returns the first
// valid public address.
func DetectEgress(ctx context.Context, c *http.Client, family int, timeout time.Duration, endpoints []string) (netip.Addr, error) {
	if endpoints == nil {
		endpoints = EgressEndpointsV4
		if family == netutil.FamilyV6 {
			endpoints = EgressEndpointsV6
		}
	}
	ctx, cancel := context.WithTimeout(ctx, orTimeout(timeout))
	defer cancel()

	type result struct {
		addr netip.Addr
		err  error
	}
	ch := make(chan result, len(endpoints))
	for _, ep := range endpoints {
		go func(ep string) {
			resp, err := netutil.Fetch(ctx, c, http.MethodGet, ep, nil, 256)
			if err != nil {
				ch <- result{err: err}
				return
			}
			if resp.Status != http.StatusOK {
				ch <- result{err: &netutil.HTTPError{Status: resp.Status}}
				return
			}
			addr, err := netip.ParseAddr(strings.TrimSpace(string(resp.Body)))
			if err != nil {
				ch <- result{err: errors.New("unexpected echo answer")}
				return
			}
			addr = addr.Unmap()
			if (family == netutil.FamilyV4 && !addr.Is4()) || (family == netutil.FamilyV6 && !addr.Is6()) {
				ch <- result{err: fmt.Errorf("echo answered with the wrong family")}
				return
			}
			ch <- result{addr: addr}
		}(ep)
	}
	var lastErr error
	for range endpoints {
		r := <-ch
		if r.err == nil {
			return r.addr, nil
		}
		lastErr = r.err
	}
	return netip.Addr{}, lastErr
}
