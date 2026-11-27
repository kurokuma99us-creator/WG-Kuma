package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

const version = "1.0.0"

func splitCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if s := strings.TrimSpace(part); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func runResolve(args []string) int {
	fs := flag.NewFlagSet("resolve", flag.ExitOnError)
	host := fs.String("host", "", "hostname or IP to resolve")
	iface := fs.String("iface", "", "physical network interface to bind (e.g. en0)")
	dnsList := fs.String("dns", "", "comma-separated DNS server IPs")
	timeoutSec := fs.Int("timeout", 4, "per-server timeout in seconds")
	asJSON := fs.Bool("json", false, "output JSON")
	_ = fs.Parse(args)

	if strings.TrimSpace(*host) == "" {
		fmt.Fprintln(os.Stderr, "resolve: --host is required")
		return 2
	}
	res, err := ResolveOnInterface(*host, *iface, splitCSV(*dnsList), time.Duration(*timeoutSec)*time.Second)
	if err != nil {
		fmt.Fprintf(os.Stderr, "resolve failed: %v\n", err)
		return 1
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		_ = enc.Encode(res)
	} else {
		fmt.Printf("IP=%s TTL=%d SERVER=%s\n", res.IP, res.TTL, res.Server)
	}
	return 0
}

func runProxy(args []string) int {
	fs := flag.NewFlagSet("proxy", flag.ExitOnError)
	configPath := fs.String("config", "", "path to JSON config file (supports SIGHUP reload)")
	listenAddr := fs.String("listen", "127.0.0.53:53", "listen address (host:port)")
	tunnelIf := fs.String("tunnel-if", "", "WireGuard utun interface")
	tunnelIP := fs.String("tunnel-ip", "", "WireGuard tunnel client IPv4")
	tunnelDNS := fs.String("tunnel-dns", "", "comma-separated tunnel DNS server IPs")
	physIf := fs.String("phys-if", "", "physical interface for bypass domains")
	physDNS := fs.String("phys-dns", "", "comma-separated physical DNS server IPs")
	bypass := fs.String("bypass-domains", "", "comma-separated domains resolved via physical DNS")
	timeoutMs := fs.Int("timeout-ms", 3500, "upstream query timeout in milliseconds")
	_ = fs.Parse(args)

	var cfg ProxyConfig
	var err error
	if *configPath != "" {
		cfg, err = LoadProxyConfig(*configPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "failed to load config: %v\n", err)
			return 1
		}
		if cfg.ListenAddr == "" {
			cfg.ListenAddr = *listenAddr
		}
	} else {
		cfg = ProxyConfig{
			ListenAddr:      *listenAddr,
			TunnelInterface: *tunnelIf,
			TunnelIP:        *tunnelIP,
			TunnelDNS:       splitCSV(*tunnelDNS),
			PhysInterface:   *physIf,
			PhysDNS:         splitCSV(*physDNS),
			BypassDomains:   splitCSV(*bypass),
			TimeoutMs:       *timeoutMs,
		}
	}

	proxy := NewDNSProxy(cfg, *configPath)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	go func() {
		for sig := range sigCh {
			if sig == syscall.SIGHUP {
				if err := proxy.ReloadFromFile(); err != nil {
					log.Printf("reload failed: %v", err)
				}
				continue
			}
			cancel()
			return
		}
	}()

	if err := proxy.Start(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "proxy error: %v\n", err)
		return 1
	}
	return 0
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: wgkuma-dnsd <resolve|proxy|version> [flags]")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "resolve":
		os.Exit(runResolve(os.Args[2:]))
	case "proxy":
		os.Exit(runProxy(os.Args[2:]))
	case "version":
		fmt.Printf("wgkuma-dnsd v%s\n", version)
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n", os.Args[1])
		os.Exit(2)
	}
}
