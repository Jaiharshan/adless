package main

import (
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

const version = "1.0.0"

func main() {
	dataDir := flag.String("data", envOr("ADLESS_DATA", "adless-data"), "directory for config, lists and logs")
	dnsAddr := flag.String("dns", "", "override the DNS listen address (e.g. :5353)")
	httpAddr := flag.String("http", "", "override the dashboard listen address (e.g. :3000)")
	tlsOn := flag.Bool("tls", false, "serve the dashboard over HTTPS (self-signed cert if none supplied)")
	tlsCert := flag.String("tls-cert", "", "path to a TLS certificate (PEM); enables HTTPS")
	tlsKey := flag.String("tls-key", "", "path to the TLS private key (PEM)")
	flag.Parse()

	cfg, err := LoadConfig(*dataDir)
	if err != nil {
		log.Fatalf("config: %v", err)
	}
	if *dnsAddr != "" {
		cfg.DNSListen = *dnsAddr
	}
	if *httpAddr != "" {
		cfg.HTTPListen = *httpAddr
	}

	// TLS: the flag enables HTTPS and persists; explicit cert/key override the
	// auto-generated self-signed pair.
	cfg.mu.RLock()
	tlsEnabled := cfg.TLSEnabled
	cfg.mu.RUnlock()
	if *tlsOn {
		tlsEnabled = true
	}
	secure := false
	var certFile, keyFile string
	if tlsEnabled || (*tlsCert != "" && *tlsKey != "") {
		secure = true
		if *tlsCert != "" && *tlsKey != "" {
			certFile, keyFile = *tlsCert, *tlsKey
		} else {
			c, k, err := ensureCert(cfg.DataDir)
			if err != nil {
				log.Fatalf("tls: %v", err)
			}
			certFile, keyFile = c, k
		}
		cfg.mu.Lock()
		cfg.TLSEnabled = true
		cfg.mu.Unlock()
		_ = cfg.Save()
	}
	auth := NewAuth()

	stats := NewStats(5000)
	filter := NewFilter(cfg)
	filter.Reload() // instant start from whatever is cached on disk

	srv := NewServer(cfg, filter, stats)
	srv.AI = NewClassifier(cfg, filter)

	udp, err := srv.ListenUDP(cfg.DNSListen)
	if err != nil {
		log.Fatalf("dns/udp %s: %v\n%s", cfg.DNSListen, err, hintPort53(cfg.DNSListen))
	}
	defer udp.Close()
	tcp, err := srv.ListenTCP(cfg.DNSListen)
	if err != nil {
		log.Fatalf("dns/tcp %s: %v", cfg.DNSListen, err)
	}
	defer tcp.Close()

	web := NewWeb(cfg, filter, stats, srv, auth, secure)
	httpSrv := &http.Server{
		Addr: cfg.HTTPListen, Handler: web,
		// Without limits, a few stalled connections could tie up a small machine.
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second,
		WriteTimeout: 60 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 16 << 10,
	}
	go func() {
		var err error
		if secure {
			err = httpSrv.ListenAndServeTLS(certFile, keyFile)
		} else {
			err = httpSrv.ListenAndServe()
		}
		if err != nil && err != http.ErrServerClosed {
			log.Fatalf("dashboard %s: %v", cfg.HTTPListen, err)
		}
	}()

	// Refresh blocklists in the background so startup is never blocked on network.
	go refreshLoop(cfg, filter)
	// Optionally retrain the AI model periodically from fresh lists + feedback.
	go autoTrainLoop(cfg, srv.AI)

	scheme := "http"
	if secure {
		scheme = "https"
	}
	banner(cfg, filter, scheme, secure, certFile, !cfg.authConfigured())

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	<-stop
	fmt.Println("\nshutting down…")
}

func refreshLoop(cfg *Config, filter *Filter) {
	client := &http.Client{Timeout: 60 * time.Second}
	// First download shortly after boot.
	time.Sleep(2 * time.Second)
	ok, problems := filter.Download(client)
	log.Printf("blocklists: %d downloaded, %d rules active", ok, filter.RuleCount())
	for _, p := range problems {
		log.Printf("blocklist problem: %s", p)
	}
	for {
		cfg.mu.RLock()
		hours := cfg.RefreshHours
		cfg.mu.RUnlock()
		if hours <= 0 {
			hours = 24
		}
		time.Sleep(time.Duration(hours) * time.Hour)
		ok, _ := filter.Download(client)
		log.Printf("blocklists refreshed: %d lists, %d rules active", ok, filter.RuleCount())
	}
}

// autoTrainLoop retrains the AI model on a schedule when auto-training is on. It
// checks hourly whether a retrain is due (based on the model's last-trained time),
// so changing the interval or toggling it on takes effect without a restart.
func autoTrainLoop(cfg *Config, c *Classifier) {
	if c == nil {
		return
	}
	tick := time.NewTicker(time.Hour)
	defer tick.Stop()
	for range tick.C {
		cfg.mu.RLock()
		on := cfg.AIAutoTrain
		days := cfg.AITrainDays
		cfg.mu.RUnlock()
		if !on {
			continue
		}
		if days < 1 {
			days = 7
		}
		if c.DueForRetrain(days) {
			c.Retrain()
		}
	}
}

func banner(cfg *Config, filter *Filter, scheme string, secure bool, certFile string, setupNeeded bool) {
	fmt.Printf(`
  Adless %s  —  network ad & tracker blocker
  -------------------------------------------------
  DNS server : %s  (udp/tcp)
  Dashboard  : %s://%s
%s  Rules      : %d
  Upstreams  : %v

  Point a device's DNS to this machine's IP to filter it.
  Press Ctrl+C to stop.

`, version, cfg.DNSListen, scheme, hostURL(cfg.HTTPListen, "localhost"), tlsBanner(secure, certFile), filter.RuleCount(), cfg.Upstreams)
	if setupNeeded {
		fmt.Printf("  First run: open %s://%s and create your admin login.\n\n", scheme, hostURL(cfg.HTTPListen, "<this-machine>"))
	}
}

func hintPort53(addr string) string {
	if addr == ":53" || addr == "0.0.0.0:53" {
		return "port 53 needs admin/root, or is taken by another resolver.\n" +
			"Try running elevated, free the port, or use -dns :5353 for a test."
	}
	return ""
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// hostURL fills in a host for listen addresses such as ":3000" that have none.
func hostURL(listen, host string) string {
	if strings.HasPrefix(listen, ":") {
		return host + listen
	}
	return listen
}
