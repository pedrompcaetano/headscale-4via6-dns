package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

type config struct {
	listen       string
	domain       string
	headscaleURL string
	apiKey       string
	caCert       string
	pollInterval time.Duration
	ttl          time.Duration
}

func main() {
	log.SetFlags(log.LstdFlags | log.LUTC)
	log.SetPrefix("4via6-dns: ")

	cfg, err := parseFlags()
	if err != nil {
		log.Fatalf("%v", err)
	}

	client, err := newHeadscaleClient(cfg.headscaleURL, cfg.apiKey, cfg.caCert)
	if err != nil {
		log.Fatalf("setting up Headscale client: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var initial []netip.Prefix

	initialCtx, cancelInitial := context.WithTimeout(ctx, 15*time.Second)
	routes, err := client.routes(initialCtx)
	cancelInitial()

	if err != nil {
		log.Printf("initial Headscale route poll failed: %v", err)
	} else {
		initial = routes
		log.Printf("loaded %d active 4via6 route(s)", len(initial))
	}

	store := &routeStore{}
	store.Replace(initial)

	handler := &dnsHandler{
		domain: cfg.domain,
		store:  store,
		ttl:    uint32(cfg.ttl / time.Second),
	}

	go runPoller(ctx, client, store, cfg.pollInterval)

	server, err := startDNSServer(cfg.listen, handler)
	if err != nil {
		log.Fatalf("%v", err)
	}

	log.Printf("listening on %s for *.%s", cfg.listen, cfg.domain)

	<-ctx.Done()
	log.Printf("shutting down")
	server.Close()
}

func parseFlags() (config, error) {
	listen := flag.String(
		"listen",
		envOr("LISTEN_ADDR", ":53"),
		"UDP and TCP listen address (env LISTEN_ADDR)",
	)
	domain := flag.String(
		"domain",
		os.Getenv("DOMAIN"),
		"DNS suffix served by the sidecar, e.g. 4via6.example.com (env DOMAIN)",
	)
	headscaleURL := flag.String(
		"headscale-url",
		os.Getenv("HEADSCALE_URL"),
		"Headscale base URL (env HEADSCALE_URL)",
	)
	apiKey := flag.String(
		"api-key",
		"",
		"Headscale API key (or env HEADSCALE_API_KEY)",
	)
	caCert := flag.String(
		"ca-cert",
		os.Getenv("CA_CERT"),
		"optional PEM CA bundle for Headscale TLS (env CA_CERT)",
	)
	pollInterval := flag.Duration(
		"poll-interval",
		envDurationOrDefault("POLL_INTERVAL", 30*time.Second),
		"how often to refresh active routes from Headscale (env POLL_INTERVAL)",
	)
	ttl := flag.Duration(
		"ttl",
		envDurationOrDefault("TTL", 30*time.Second),
		"TTL of synthesized AAAA answers (env TTL)",
	)

	flag.Parse()

	domainValue := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(*domain)), ".")
	if domainValue == "" {
		return config{}, fmt.Errorf("domain is required (set -domain or DOMAIN)")
	}

	if strings.Contains(domainValue, "..") || strings.HasPrefix(domainValue, ".") {
		return config{}, fmt.Errorf("invalid domain %q", domainValue)
	}

	if strings.TrimSpace(*headscaleURL) == "" {
		return config{}, fmt.Errorf("Headscale URL is required (set -headscale-url or HEADSCALE_URL)")
	}

	apiKeyValue := strings.TrimSpace(*apiKey)
	if apiKeyValue == "" {
		apiKeyValue = strings.TrimSpace(os.Getenv("HEADSCALE_API_KEY"))
	}

	if apiKeyValue == "" {
		return config{}, fmt.Errorf("Headscale API key is required (set -api-key or HEADSCALE_API_KEY)")
	}

	if *pollInterval < time.Second {
		return config{}, fmt.Errorf("poll interval must be at least 1s")
	}

	if *ttl < time.Second {
		return config{}, fmt.Errorf("TTL must be at least 1s")
	}

	return config{
		listen:       *listen,
		domain:       domainValue,
		headscaleURL: *headscaleURL,
		apiKey:       apiKeyValue,
		caCert:       *caCert,
		pollInterval: *pollInterval,
		ttl:          *ttl,
	}, nil
}

func envOr(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}

	return fallback
}

func envDurationOrDefault(key string, fallback time.Duration) time.Duration {
	value := os.Getenv(key)
	if value == "" {
		return fallback
	}

	duration, err := time.ParseDuration(value)
	if err != nil {
		log.Printf("invalid %s=%q: %v; using %s", key, value, err, fallback)

		return fallback
	}

	return duration
}
