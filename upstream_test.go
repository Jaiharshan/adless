package main

import (
	"bytes"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// fakeUpstream serves UDP and TCP on one port. A nil reply means stay silent.
func fakeUpstream(t *testing.T, udp, tcp func(req []byte) []byte) (string, *atomic.Int64) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	hits := &atomic.Int64{}
	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			hits.Add(1)
			if r := udp(append([]byte(nil), buf[:n]...)); r != nil {
				pc.WriteTo(r, addr)
			}
		}
	}()
	if tcp != nil {
		ln, err := net.Listen("tcp", pc.LocalAddr().String())
		if err != nil {
			t.Skip("tcp port taken")
		}
		t.Cleanup(func() { ln.Close() })
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				var l [2]byte
				readFull(c, l[:])
				req := make([]byte, be16(l[:], 0))
				readFull(c, req)
				r := tcp(req)
				c.Write(append(putBE16(nil, uint16(len(r))), r...))
				c.Close()
			}
		}()
	}
	return pc.LocalAddr().String(), hits
}

func silent([]byte) []byte { return nil }

// reply builds an answer with n A records of the given TTL.
func reply(req []byte, n int, ttl byte) []byte {
	_, _, qend, _ := parseQuestion(req)
	out := []byte{req[0], req[1], 0x81, 0x80, 0, 1, byte(n >> 8), byte(n), 0, 0, 0, 0}
	out = append(out, req[12:qend]...)
	for i := 0; i < n; i++ {
		out = append(out, 0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, ttl, 0, 4, 192, 0, 2, byte(i))
	}
	return out
}

func one(req []byte) []byte { return reply(req, 1, 60) }

func testServer(t *testing.T, ups ...string) *Server {
	cfg := DefaultConfig(t.TempDir())
	cfg.Lists = nil
	cfg.Upstreams = ups
	return NewServer(cfg, NewFilter(cfg), NewStats(100))
}

func TestDeadUpstreamIsSkipped(t *testing.T) {
	dead, deadHits := fakeUpstream(t, silent, nil)
	good, _ := fakeUpstream(t, one, nil)
	s := testServer(t, dead, good)
	for i := 0; i < 20; i++ {
		start := time.Now()
		r := s.Handle(buildQuery(uint16(i), fmt.Sprintf("n%d.example.org", i), typeA), "c")
		el := time.Since(start)
		if r == nil || be16(r, 6) != 1 {
			t.Fatalf("query %d: no answer", i)
		}
		if i == 0 && el > time.Second {
			t.Errorf("first lookup took %v, want about %v", el, hedgeDelay)
		}
		if i > 0 && el > hedgeDelay/2 {
			t.Errorf("lookup %d took %v: dead upstream still in front", i, el)
		}
	}
	if n := deadHits.Load(); n != 1 {
		t.Errorf("dead upstream was asked %d times, want 1", n)
	}
	time.Sleep(attemptTimeout) // once its attempt times out it must stay at the back
	if got, _ := s.health.order("udp", []string{dead, good}); got[0] != good {
		t.Error("dead upstream returned to the front after timing out")
	}
}

func TestRecoveredUpstreamReturnsToFront(t *testing.T) {
	var h upstreamHealth
	h.fail("udp", "a")
	if got, _ := h.order("udp", []string{"a", "b"}); got[0] != "b" {
		t.Fatal("failed upstream should be last")
	}
	if got, _ := h.order("tcp", []string{"a", "b"}); got[0] != "a" {
		t.Error("a UDP failure must not affect TCP")
	}
	h.ok("udp", "a")
	if got, _ := h.order("udp", []string{"a", "b"}); got[0] != "a" {
		t.Error("recovered upstream should be first again")
	}
}

func TestAllUpstreamsDead(t *testing.T) {
	dead, _ := fakeUpstream(t, silent, nil)
	s := testServer(t, dead)
	r := s.Handle(buildQuery(9, "example.org", typeA), "c")
	if r == nil || r[3]&0x0F != 2 {
		t.Fatalf("want SERVFAIL, got %v", r)
	}
}

func TestRefusedFallsThrough(t *testing.T) {
	refuse, _ := fakeUpstream(t, func(q []byte) []byte { _, _, e, _ := parseQuestion(q); return simpleError(q, e, 5) }, nil)
	good, _ := fakeUpstream(t, one, nil)
	if r := testServer(t, refuse, good).Handle(buildQuery(9, "example.org", typeA), "c"); be16(r, 6) != 1 {
		t.Fatal("REFUSED should fall through to the next upstream")
	}
}

func TestForgedReplyIgnored(t *testing.T) {
	pc, _ := net.ListenPacket("udp", "127.0.0.1:0")
	defer pc.Close()
	go func() {
		buf := make([]byte, 65535)
		n, addr, _ := pc.ReadFrom(buf)
		req := append([]byte(nil), buf[:n]...)
		badID := reply(req, 2, 60)
		badID[0] ^= 0xFF
		pc.WriteTo(badID, addr)
		pc.WriteTo(reply(buildQuery(be16(req, 0), "evil.example", typeA), 2, 60), addr)
		pc.WriteTo(one(req), addr)
	}()
	r := testServer(t, pc.LocalAddr().String()).Handle(buildQuery(77, "example.org", typeA), "c")
	if be16(r, 6) != 1 {
		t.Fatalf("a forged reply was accepted (answers=%d)", be16(r, 6))
	}
}

func TestLargeAnswerOverTCP(t *testing.T) {
	trunc := func(q []byte) []byte { _, _, e, _ := parseQuestion(q); return truncateReply(one(q), e) }
	up, udpHits := fakeUpstream(t, trunc, func(q []byte) []byte { return reply(q, 91, 60) })
	s := testServer(t, up)
	q := buildQuery(5, "big.example.org", typeA)

	if r := s.Handle(q, "c"); !isTruncated(r) {
		t.Fatal("a UDP client must be told to retry over TCP")
	}
	r := s.handle(q, "c", true)
	if isTruncated(r) || be16(r, 6) != 91 {
		t.Fatalf("TCP client got %d answers, truncated=%v; want 91", be16(r, 6), isTruncated(r))
	}
	// The big answer is now cached, but it must not be pushed at a UDP client.
	before := udpHits.Load()
	r = s.Handle(q, "c")
	if !isTruncated(r) || len(r) > 512 {
		t.Errorf("cached reply of %d bytes sent to a 512-byte UDP client", len(r))
	}
	if udpHits.Load() != before {
		t.Error("expected a cache hit")
	}
}

func soaReply(req []byte, rcode byte, ttl, minimum byte) []byte {
	r := reply(req, 0, 0)
	r[3] |= rcode
	r[9] = 1
	r = append(r, 0xC0, 0x0C, 0, 6, 0, 1, 0, 0, 0, ttl, 0, 22, 0, 0)
	return append(append(r, make([]byte, 19)...), minimum)
}

func TestNegativeCaching(t *testing.T) {
	up, hits := fakeUpstream(t, func(q []byte) []byte { return soaReply(q, 3, 200, 50) }, nil)
	s := testServer(t, up)
	for i := 0; i < 3; i++ {
		if r := s.Handle(buildQuery(uint16(i), "nope.example.org", typeA), "c"); r[3]&0x0F != 3 {
			t.Fatal("want NXDOMAIN")
		}
	}
	if n := hits.Load(); n != 1 {
		t.Errorf("upstream asked %d times for a missing name, want 1", n)
	}
	q := buildQuery(1, "x.example.org", typeA)
	if got := minTTL(soaReply(q, 3, 200, 50)); got != 50 {
		t.Errorf("negative TTL=%d want 50", got)
	}
	if got := minTTL(reply(q, 0, 0)); got != 0 {
		t.Error("empty reply without SOA must not be cached")
	}
	if got := minTTL(soaReply(q, 2, 200, 50)); got != 0 {
		t.Error("SERVFAIL must not be cached")
	}
}

func TestCacheAgesTTLAndKeepsSpelling(t *testing.T) {
	up, _ := fakeUpstream(t, one, nil)
	s := testServer(t, up)
	s.Handle(buildQuery(1, "example.org", typeA), "c")
	s.cache.mu.Lock()
	for k, it := range s.cache.m {
		it.stored = it.stored.Add(-20 * time.Second)
		s.cache.m[k] = it
	}
	s.cache.mu.Unlock()
	r := s.Handle(buildQuery(2, "ExAmPlE.org", typeA), "c")
	if got := minTTL(r); got < 38 || got > 40 {
		t.Errorf("TTL after 20s in cache = %d, want about 40", got)
	}
	if !bytes.Contains(r, []byte("ExAmPlE")) {
		t.Error("reply must repeat the client's spelling of the name")
	}
}

func TestCacheKeySeparatesDNSSEC(t *testing.T) {
	plain := buildQuery(1, "example.org", typeA)
	dnssec := append(append([]byte(nil), plain...), 0, 0, 41, 0x04, 0xD0, 0, 0, 0x80, 0, 0, 0)
	dnssec[11] = 1
	size, edns, do := clientEDNS(dnssec)
	if size != 1232 || !edns || !do {
		t.Fatalf("clientEDNS = %d %v %v", size, edns, do)
	}
	if cacheKey(plain, "example.org", len(plain), false, false) == cacheKey(dnssec, "example.org", len(plain), edns, do) {
		t.Error("DNSSEC and plain clients must not share answers")
	}
}

func TestCacheIsBounded(t *testing.T) {
	var c answerCache
	small := make([]byte, 60)
	for i := 0; i < cacheMaxEntries+5000; i++ {
		c.put(fmt.Sprint(i), small, time.Hour)
	}
	if len(c.m) > cacheMaxEntries {
		t.Errorf("%d entries, limit %d", len(c.m), cacheMaxEntries)
	}
	big := make([]byte, 60000)
	for i := 0; i < 600; i++ {
		c.put(strings.Repeat("b", i%50)+fmt.Sprint(i), big, time.Hour)
	}
	sum := 0
	for k, it := range c.m {
		sum += itemSize(k, it)
	}
	if sum != c.bytes || sum > cacheMaxBytes {
		t.Errorf("cache holds %d bytes, accounted %d, limit %d", sum, c.bytes, cacheMaxBytes)
	}
	c.clear()
	if len(c.m) != 0 || c.bytes != 0 {
		t.Error("clear left data behind")
	}
}

func FuzzHandle(f *testing.F) {
	q := buildQuery(1, "example.org", typeA)
	f.Add(q, reply(q, 2, 60))
	f.Add(q, soaReply(q, 3, 200, 50))
	f.Fuzz(func(t *testing.T, req, resp []byte) {
		if _, _, qend, ok := parseQuestion(req); ok {
			_, edns, do := clientEDNS(req)
			cacheKey(req, "x", qend, edns, do)
			simpleError(req, qend, 2)
			if answers(resp, req, qend) && len(resp) >= qend {
				truncateReply(resp, qend)
			}
		}
		minTTL(resp)
		ageTTLs(resp, 30)
	})
}

func TestQuickErrorDoesNotBeatSlowAnswer(t *testing.T) {
	slow, _ := fakeUpstream(t, func(q []byte) []byte { time.Sleep(hedgeDelay * 2); return one(q) }, nil)
	broken, _ := fakeUpstream(t, func(q []byte) []byte { _, _, e, _ := parseQuestion(q); return simpleError(q, e, 2) }, nil)
	if r := testServer(t, slow, broken).Handle(buildQuery(9, "example.org", typeA), "c"); be16(r, 6) != 1 {
		t.Fatal("a fast SERVFAIL beat the slower upstream's real answer")
	}
	// A name that really is broken must not also wait for a server known to be dead.
	dead, _ := fakeUpstream(t, silent, nil)
	s := testServer(t, dead, broken)
	s.health.fail("udp", dead)
	start := time.Now()
	r := s.Handle(buildQuery(9, "example.org", typeA), "c")
	if r[3]&0x0F != 2 || time.Since(start) > hedgeDelay {
		t.Errorf("rcode %d after %v, want a quick SERVFAIL", r[3]&0x0F, time.Since(start))
	}
}
