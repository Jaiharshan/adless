package main

import (
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

func TestLocalGuard(t *testing.T) {
	g := &localGuard{nets: []netip.Prefix{netip.MustParsePrefix("2001:db8:1:2::/64")}, next: time.Now().Add(time.Hour)}
	for ip, want := range map[string]bool{
		"127.0.0.1": true, "::1": true, "192.168.0.20": true, "10.1.2.3": true, "172.16.0.9": true,
		"::ffff:192.168.0.20": true, "fe80::1%eth0": true, "fd00::5": true,
		"2001:db8:1:2::99": true, // same home subnet
		"2001:db8:1:3::99": false, "8.8.8.8": false, "::ffff:8.8.8.8": false, "172.32.0.1": false,
	} {
		if got := g.allows(netip.MustParseAddr(ip)); got != want {
			t.Errorf("allows(%s)=%v want %v", ip, got, want)
		}
	}
	if g.allowsHostPort("garbage") {
		t.Error("an unreadable address must be refused")
	}
}

func TestDashboardRefusesInternetClients(t *testing.T) {
	cfg := DefaultConfig(t.TempDir())
	cfg.Lists = nil
	f, st := NewFilter(cfg), NewStats(10)
	w := NewWeb(cfg, f, st, NewServer(cfg, f, st), NewAuth(), false)
	for addr, want := range map[string]int{"203.0.113.7:5000": 403, "192.168.0.20:5000": 200} {
		r := httptest.NewRequest("GET", "/api/auth/status", nil)
		r.RemoteAddr = addr
		rec := httptest.NewRecorder()
		w.ServeHTTP(rec, r)
		if rec.Code != want {
			t.Errorf("%s got %d want %d", addr, rec.Code, want)
		}
	}
}
