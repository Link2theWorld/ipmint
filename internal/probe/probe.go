// SPDX-License-Identifier: GPL-3.0-or-later

// Package probe contains one isolated prober per external data source.
//
// A prober never returns an error and never panics the run: on failure it
// writes an "N/A (reason)" status into its own section of the report.
package probe

import (
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/Link2theWorld/ipmint/internal/model"
)

// Prober is a single, independently testable data source.
type Prober interface {
	// Name identifies the source in reports and notes.
	Name() string
	// Probe queries the source about ip and records the outcome in rep.
	Probe(ctx context.Context, ip netip.Addr, rep *model.IPReport)
}

// Resolver is the subset of net.Resolver the DNS-based probers need.
type Resolver interface {
	LookupAddr(ctx context.Context, addr string) ([]string, error)
	LookupHost(ctx context.Context, host string) ([]string, error)
}

// DialFunc opens a raw TCP connection.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

const defaultTimeout = 8 * time.Second

func orTimeout(d time.Duration) time.Duration {
	if d <= 0 {
		return defaultTimeout
	}
	return d
}

func orString(s, def string) string {
	if s == "" {
		return def
	}
	return strings.TrimRight(s, "/")
}

func orResolver(r Resolver) Resolver {
	if r == nil {
		return net.DefaultResolver
	}
	return r
}

// flexInt decodes JSON numbers, numeric strings and "AS123"-style strings.
type flexInt int

func (f *flexInt) UnmarshalJSON(b []byte) error {
	s := strings.ToUpper(strings.Trim(string(b), `" `))
	s = strings.TrimPrefix(s, "AS")
	n, err := strconv.ParseFloat(s, 64)
	if err != nil {
		*f = 0
		return nil
	}
	*f = flexInt(n)
	return nil
}

// flexFloat decodes JSON numbers and numeric strings.
type flexFloat float64

func (f *flexFloat) UnmarshalJSON(b []byte) error {
	n, err := strconv.ParseFloat(strings.Trim(string(b), `" `), 64)
	if err != nil {
		*f = 0
		return nil
	}
	*f = flexFloat(n)
	return nil
}

// flexBool decodes true/false, 0/1 and their string forms.
type flexBool bool

func (f *flexBool) UnmarshalJSON(b []byte) error {
	switch strings.ToLower(strings.Trim(string(b), `" `)) {
	case "true", "1", "yes":
		*f = true
	default:
		*f = false
	}
	return nil
}

// flexString decodes a JSON string, or the first element of a string array.
type flexString string

func (f *flexString) UnmarshalJSON(b []byte) error {
	var s string
	if json.Unmarshal(b, &s) == nil {
		*f = flexString(s)
		return nil
	}
	var arr []string
	if json.Unmarshal(b, &arr) == nil && len(arr) > 0 {
		*f = flexString(arr[0])
	}
	return nil
}

// parseASOrg splits "AS15169 Google LLC" into (15169, "Google LLC").
func parseASOrg(s string) (int, string) {
	s = strings.TrimSpace(s)
	if len(s) < 3 || !strings.EqualFold(s[:2], "AS") {
		return 0, s
	}
	head, rest, _ := strings.Cut(s[2:], " ")
	n, err := strconv.Atoi(head)
	if err != nil {
		return 0, s
	}
	return n, strings.TrimSpace(rest)
}

func ptr[T any](v T) *T { return &v }
