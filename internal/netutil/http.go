// SPDX-License-Identifier: GPL-3.0-or-later

package netutil

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"syscall"
)

const (
	// ToolUA identifies the tool to metadata APIs.
	ToolUA = "ipmint/1 (+https://github.com/Link2theWorld/ipmint)"
	// BrowserUA is sent to consumer services that only answer browsers.
	BrowserUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

	defaultBodyLimit = 2 << 20
)

// HTTPError is a non-2xx answer from an API.
type HTTPError struct {
	Status int
}

func (e *HTTPError) Error() string { return fmt.Sprintf("HTTP %d", e.Status) }

// Response is a fully read HTTP response.
type Response struct {
	Status int
	URL    *url.URL // final URL after redirects
	Header http.Header
	Body   []byte
}

// Fetch performs one request and reads at most limit bytes of the body.
func Fetch(ctx context.Context, c *http.Client, method, rawurl string, hdr map[string]string, limit int64) (*Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, rawurl, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", ToolUA)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if limit <= 0 {
		limit = defaultBodyLimit
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit))
	if err != nil && len(body) == 0 {
		return nil, err
	}
	return &Response{Status: resp.StatusCode, URL: resp.Request.URL, Header: resp.Header, Body: body}, nil
}

// GetJSON GETs rawurl and decodes a 2xx JSON body into out.
func GetJSON(ctx context.Context, c *http.Client, rawurl string, hdr map[string]string, out any) (*Response, error) {
	h := map[string]string{"Accept": "application/json"}
	for k, v := range hdr {
		h[k] = v
	}
	resp, err := Fetch(ctx, c, http.MethodGet, rawurl, h, 0)
	if err != nil {
		return nil, err
	}
	if resp.Status < 200 || resp.Status > 299 {
		return resp, &HTTPError{Status: resp.Status}
	}
	if err := json.Unmarshal(resp.Body, out); err != nil {
		return resp, fmt.Errorf("invalid JSON: %w", err)
	}
	return resp, nil
}

// Reason condenses an error into a short, secret-free phrase suitable for an
// "N/A (reason)" field. URLs are stripped because they may carry API keys.
func Reason(err error) string {
	if err == nil {
		return ""
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		if ue.Timeout() {
			return "timeout"
		}
		err = ue.Err
	}
	var he *HTTPError
	if errors.As(err, &he) {
		switch he.Status {
		case http.StatusTooManyRequests:
			return "rate limited"
		case http.StatusUnauthorized:
			return "HTTP 401 unauthorized"
		case http.StatusForbidden:
			return "HTTP 403 forbidden"
		case http.StatusNotFound:
			return "HTTP 404 not found"
		}
		return he.Error()
	}
	var na *NoAddressError
	if errors.As(err, &na) {
		return fmt.Sprintf("no IPv%d address", na.Family)
	}
	if errors.Is(err, ErrRawTCPViaHTTPProxy) {
		return ErrRawTCPViaHTTPProxy.Error()
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	if errors.Is(err, context.Canceled) {
		return "cancelled"
	}
	var de *net.DNSError
	if errors.As(err, &de) {
		if de.IsNotFound {
			return "dns: no such host"
		}
		if de.IsTimeout {
			return "dns timeout"
		}
		return "dns error"
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return "connection refused"
	}
	if errors.Is(err, syscall.ECONNRESET) {
		return "connection reset"
	}
	if errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH) {
		return "network unreachable"
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "timeout"
	}
	msg := err.Error()
	// Windows reports socket failures as WSA* codes that the portable errno
	// checks above do not match, so fall back to the message text.
	switch low := strings.ToLower(msg); {
	case strings.Contains(low, "refused"):
		return "connection refused"
	case strings.Contains(low, "forcibly closed"), strings.Contains(low, "connection reset"):
		return "connection reset"
	case strings.Contains(low, "unreachable"):
		return "network unreachable"
	}
	if i := strings.LastIndex(msg, ": "); i >= 0 && len(msg)-i > 4 {
		msg = msg[i+2:]
	}
	if len(msg) > 60 {
		msg = msg[:57] + "..."
	}
	return msg
}
