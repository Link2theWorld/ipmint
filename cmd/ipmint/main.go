// SPDX-License-Identifier: GPL-3.0-or-later

// Command ipmint audits the quality, network authenticity and reputation of
// an IP address: the local egress by default, or any address with --target.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"time"

	"github.com/Link2theWorld/ipmint/internal/netutil"
	"github.com/Link2theWorld/ipmint/internal/render"
	"github.com/Link2theWorld/ipmint/internal/runner"
)

// version is overridden at build time with -ldflags "-X main.version=...".
var version = "dev"

const usage = `ipmint %s - IP quality, network authenticity and reputation audit

Usage:
  ipmint [flags]

Flags:
  -4                      audit the IPv4 egress only
  -6                      audit the IPv6 egress only
  -t, --target <IP>       audit a remote IP (outbound checks are skipped unless --proxy is set)
  -x, --proxy <URL>       route probes through http://, https:// or socks5:// (user:pass@ allowed)
  -i, --interface <name>  bind outbound sockets to a network interface
      --abuseipdb-key <k> AbuseIPDB v2 key      (env ABUSEIPDB_API_KEY)
      --cleantalk-key <k> CleanTalk auth key    (env CLEANTALK_API_KEY)
      --ipapiis-key <k>   optional ipapi.is key (env IPAPIIS_API_KEY)
      --json              print the full report as JSON
      --no-color          disable ANSI colours  (env NO_COLOR)
      --timeout <dur>     per-probe timeout (default 8s)
      --version           print the version

Examples:
  ipmint
  ipmint -4 --json | jq .results[0].carrier_verdict
  ipmint -t 8.8.8.8
  ipmint -x socks5://user:pass@127.0.0.1:1080
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout *os.File, stderr io.Writer) int {
	fs := flag.NewFlagSet("ipmint", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var (
		cfg      runner.Config
		proxyRaw string
		jsonOut  bool
		noColor  bool
		showVer  bool
	)
	fs.BoolVar(&cfg.Force4, "4", false, "")
	fs.BoolVar(&cfg.Force6, "6", false, "")
	fs.StringVar(&cfg.Target, "t", "", "")
	fs.StringVar(&cfg.Target, "target", "", "")
	fs.StringVar(&proxyRaw, "x", "", "")
	fs.StringVar(&proxyRaw, "proxy", "", "")
	fs.StringVar(&cfg.Interface, "i", "", "")
	fs.StringVar(&cfg.Interface, "interface", "", "")
	fs.StringVar(&cfg.AbuseIPDBKey, "abuseipdb-key", os.Getenv("ABUSEIPDB_API_KEY"), "")
	fs.StringVar(&cfg.CleanTalkKey, "cleantalk-key", os.Getenv("CLEANTALK_API_KEY"), "")
	fs.StringVar(&cfg.IPAPIIsKey, "ipapiis-key", os.Getenv("IPAPIIS_API_KEY"), "")
	fs.BoolVar(&jsonOut, "json", false, "")
	fs.BoolVar(&noColor, "no-color", false, "")
	fs.DurationVar(&cfg.Timeout, "timeout", 8*time.Second, "")
	fs.BoolVar(&showVer, "version", false, "")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprintf(stdout, usage, version)
			return 0
		}
		fmt.Fprintf(stderr, "ipmint: %v\n\n", err)
		fmt.Fprintf(stderr, usage, version)
		return 2
	}
	if showVer {
		fmt.Fprintln(stdout, "ipmint", version)
		return 0
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "ipmint: unexpected argument %q\n", fs.Arg(0))
		return 2
	}
	if cfg.Timeout < time.Second {
		fmt.Fprintln(stderr, "ipmint: --timeout must be at least 1s")
		return 2
	}
	proxyURL, err := netutil.ParseProxy(proxyRaw)
	if err != nil {
		fmt.Fprintf(stderr, "ipmint: %v\n", err)
		return 2
	}
	cfg.Proxy = proxyURL
	cfg.Version = version

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	opts := render.DetectOptions(stdout, noColor)
	if !jsonOut {
		fmt.Fprintln(stderr, "ipmint: probing, this takes up to a few timeouts...")
	}
	rep, err := runner.Run(ctx, cfg)
	if err != nil {
		fmt.Fprintf(stderr, "ipmint: %v\n", err)
		return 1
	}
	if jsonOut {
		if err := render.JSON(stdout, rep); err != nil {
			fmt.Fprintf(stderr, "ipmint: %v\n", err)
			return 1
		}
		return 0
	}
	render.Text(stdout, rep, opts)
	return 0
}
