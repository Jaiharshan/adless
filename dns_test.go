package main

import (
	"net"
	"strings"
	"testing"
	"time"
)

func buildQuery(id uint16, name string, qtype uint16) []byte {
	msg := []byte{byte(id >> 8), byte(id), 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, label := range strings.Split(name, ".") {
		msg = append(msg, byte(len(label)))
		msg = append(msg, label...)
	}
	msg = append(msg, 0)
	msg = putBE16(msg, qtype)
	msg = putBE16(msg, 1)
	return msg
}

func TestNormDomain(t *testing.T) {
	cases := map[string]string{
		"Example.COM.":   "example.com",
		"*.ads.net":      "ads.net",
		" tracker.io ":   "tracker.io",
		"localhost":      "",
		"nodot":          "",
		"bad/char.com":   "",
		"a.b-c_d.co":     "a.b-c_d.co",
	}
	for in, want := range cases {
		if got := normDomain(in); got != want {
			t.Errorf("normDomain(%q)=%q want %q", in, got, want)
		}
	}
}

func TestFilterMatch(t *testing.T) {
	f := NewFilter(DefaultConfig(t.TempDir()))
	f.block = map[string]struct{}{"doubleclick.net": {}, "ads.example.com": {}}
	f.allow = map[string]struct{}{"good.ads.example.com": {}}

	check := func(host string, want bool) {
		if got, _ := f.Match(host); got != want {
			t.Errorf("Match(%q)=%v want %v", host, got, want)
		}
	}
	check("doubleclick.net", true)
	check("sub.doubleclick.net", true) // subdomain of a blocked domain
	check("notdoubleclick.net", false) // not a subdomain, must not match
	check("ads.example.com", true)
	check("good.ads.example.com", false) // allow overrides block
	check("example.com", false)
}

func TestParseListFormats(t *testing.T) {
	block := map[string]struct{}{}
	allow := map[string]struct{}{}
	in := strings.NewReader(strings.Join([]string{
		"# comment", "! adblock comment",
		"0.0.0.0 ads.tracker.com",
		"127.0.0.1 metrics.site.net analytics.site.net",
		"||banner.example.org^",
		"@@||safe.example.org^",
		"plain-domain.com",
		"example.com##.ad", // element hiding, must be ignored
		"/regex.*/",        // regex, ignored
	}, "\n"))
	parseList(in, block, allow)
	for _, d := range []string{"ads.tracker.com", "metrics.site.net", "analytics.site.net", "banner.example.org", "plain-domain.com"} {
		if _, ok := block[d]; !ok {
			t.Errorf("expected %q blocked", d)
		}
	}
	if _, ok := allow["safe.example.org"]; !ok {
		t.Error("expected safe.example.org allowed")
	}
	if _, ok := block["example.com"]; ok {
		t.Error("element-hiding rule must not add a block")
	}
}

func TestParseQuestionRoundTrip(t *testing.T) {
	q := buildQuery(0x1234, "ads.example.com", typeA)
	name, qtype, qend, ok := parseQuestion(q)
	if !ok || name != "ads.example.com" || qtype != typeA {
		t.Fatalf("parse got name=%q type=%d ok=%v", name, qtype, ok)
	}
	if qend != len(q) {
		t.Errorf("qend=%d want %d", qend, len(q))
	}
}

func TestBuildBlockedA(t *testing.T) {
	q := buildQuery(0xABCD, "ad.doubleclick.net", typeA)
	_, qtype, qend, _ := parseQuestion(q)
	resp := buildBlocked(q, qtype, qend, "zero")
	if resp[0] != 0xAB || resp[1] != 0xCD {
		t.Error("response ID must match the query")
	}
	if be16(resp, 2)&0x8000 == 0 {
		t.Error("QR bit must be set")
	}
	if an := be16(resp, 6); an != 1 {
		t.Fatalf("ANCOUNT=%d want 1", an)
	}
	// TTL should be readable and the address 0.0.0.0
	if ttl := minTTL(resp); ttl != 10 {
		t.Errorf("minTTL=%d want 10", ttl)
	}
	rdata := resp[len(resp)-4:]
	if rdata[0]|rdata[1]|rdata[2]|rdata[3] != 0 {
		t.Errorf("A record should be 0.0.0.0, got %v", rdata)
	}
}

func TestBuildBlockedNXDOMAIN(t *testing.T) {
	q := buildQuery(1, "x.ads.com", typeA)
	_, qtype, qend, _ := parseQuestion(q)
	resp := buildBlocked(q, qtype, qend, "nxdomain")
	if be16(resp, 2)&0x000F != 3 {
		t.Error("RCODE must be NXDOMAIN (3)")
	}
	if be16(resp, 6) != 0 {
		t.Error("NXDOMAIN response must have no answers")
	}
}

func TestHandleBlocked(t *testing.T) {
	cfg := DefaultConfig(t.TempDir())
	cfg.Lists = nil
	f := NewFilter(cfg)
	f.block = map[string]struct{}{"tracker.com": {}}
	st := NewStats(100)
	srv := NewServer(cfg, f, st)

	resp := srv.Handle(buildQuery(7, "a.tracker.com", typeA), "10.0.0.5")
	if be16(resp, 6) != 1 {
		t.Fatal("expected a synthesized answer")
	}
	if st.blocked != 1 || st.total != 1 {
		t.Errorf("stats blocked=%d total=%d", st.blocked, st.total)
	}
	rec := st.Recent(1)
	if len(rec) != 1 || !rec[0].Blocked || rec[0].Client != "10.0.0.5" {
		t.Errorf("log entry wrong: %+v", rec)
	}
}

func TestHandleForwardAndCache(t *testing.T) {
	// Fake upstream that answers every query with a valid A record (TTL 10).
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			req := make([]byte, n)
			copy(req, buf[:n])
			_, qt, qend, ok := parseQuestion(req)
			if !ok {
				continue
			}
			pc.WriteTo(buildBlocked(req, qt, qend, "zero"), addr)
		}
	}()

	cfg := DefaultConfig(t.TempDir())
	cfg.Lists = nil
	cfg.Upstreams = []string{pc.LocalAddr().String()}
	f := NewFilter(cfg)
	st := NewStats(100)
	srv := NewServer(cfg, f, st)

	r1 := srv.Handle(buildQuery(11, "example.org", typeA), "c1")
	if r1 == nil || be16(r1, 6) != 1 {
		t.Fatal("forward failed")
	}
	time.Sleep(10 * time.Millisecond)
	r2 := srv.Handle(buildQuery(22, "example.org", typeA), "c2")
	if r2[0] != 0 || r2[1] != 22 {
		t.Error("cached response must carry the new query's ID")
	}
	if st.cached != 1 {
		t.Errorf("expected 1 cached hit, got %d", st.cached)
	}
}
