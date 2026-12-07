package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"time"

	"gioui.org/app"

	"hopglass/internal/netcore"
	"hopglass/internal/platform"
	"hopglass/internal/ui"
	"hopglass/internal/updater"
)

func main() {
	selfCheck := flag.Bool("selfcheck", false, "Run non-interactive self-check of network modules and updater")
	showVersion := flag.Bool("version", false, "Print embedded version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Printf("HopGlass v%s (build %s, commit %s)\n", Version, BuildDate, GitCommit)
		return
	}
	if *selfCheck {
		os.Exit(runSelfCheck())
	}

	go func() {
		err := ui.Run(ui.BuildInfo{
			Version:   Version,
			BuildDate: BuildDate,
			GitCommit: GitCommit,
		})
		if err != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}()
	app.Main()
}

func runSelfCheck() int {
	fmt.Printf("HopGlass v%s (build %s, commit %s)\n", Version, BuildDate, GitCommit)
	fmt.Printf("OS: %s, Elevated=%v\n", platform.OSDisplayName(), platform.IsElevated())

	ifaces, err := netcore.ActiveBindableInterfaces()
	if err != nil {
		fmt.Printf("FAIL interfaces: %v\n", err)
		return 1
	}
	fmt.Printf("OK interfaces: %d active bindable\n", len(ifaces))
	var bind netcore.SourceBinding
	if len(ifaces) > 0 {
		bind = netcore.BindFromInterface(ifaces[0])
		fmt.Printf("  Primary: %s\n", ifaces[0].DisplayLabel())
	}

	routes, err := netcore.ListRoutes()
	if err != nil {
		fmt.Printf("FAIL routes: %v\n", err)
		return 1
	}
	fmt.Printf("OK routes: %d entries\n", len(routes))

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Check updater resilience
	upd := updater.Check(ctx, Version, updater.Endpoint)
	fmt.Printf("OK updater: unreachable=%v available=%v msg=%q\n", upd.Unreachable, upd.Available, upd.Message)

	// Quick HTTP/TLS check
	httpRes := netcore.InspectHTTP(ctx, netcore.HTTPInspectRequest{
		RawURL:          "cloudflare.com",
		Method:          "HEAD",
		FollowRedirects: true,
		Binding:         bind,
	})
	if httpRes.Error != "" {
		fmt.Printf("WARN http: %s\n", httpRes.Error)
	} else {
		fmt.Printf("OK http: %s (%s) %.1fms TLS=%s\n", httpRes.FinalURL, httpRes.Status, httpRes.Timing.TotalMs, httpRes.TLS.Version)
	}

	// Quick DNS check
	dnsRes := netcore.LookupDNS(ctx, "cloudflare.com", "A", "1.1.1.1", bind)
	if dnsRes.Error != "" {
		fmt.Printf("WARN dns: %s\n", dnsRes.Error)
	} else {
		fmt.Printf("OK dns: %d records in %.1fms\n", len(dnsRes.Records), dnsRes.LatencyMs)
	}

	fmt.Println("SELFCHECK PASSED")
	return 0
}
