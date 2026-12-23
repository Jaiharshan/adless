package main

import (
	"errors"
	"net"
	"sort"
	"sync"
	"time"
)

const (
	hedgeDelay     = 300 * time.Millisecond  // silence after which the next upstream is asked too
	attemptTimeout = 2500 * time.Millisecond // how long one upstream may take to answer
	minCooldown    = 30 * time.Second        // how long a failed upstream is moved to the back
	maxCooldown    = 10 * time.Minute
)

var errBadReply = errors.New("invalid upstream reply")

// upstreamHealth remembers which upstreams stay silent, so a server that the
// network blocks costs one short delay now and then instead of one per lookup.
// A struggling server is only moved to the back of the queue, never dropped.
type upstreamHealth struct {
	mu sync.Mutex
	m  map[string]*healthState
}

type healthState struct {
	fails int
	until time.Time // deprioritised until then
}

// order returns ups with the deprioritised ones last, otherwise keeping the
// configured order, and how many are in good standing.
func (h *upstreamHealth) order(network string, ups []string) ([]string, int) {
	now := time.Now()
	out := append([]string(nil), ups...)
	h.mu.Lock()
	defer h.mu.Unlock()
	late := func(u string) bool {
		st := h.m[network+"|"+u]
		return st != nil && now.Before(st.until)
	}
	sort.SliceStable(out, func(i, j int) bool { return !late(out[i]) && late(out[j]) })
	healthy := 0
	for healthy < len(out) && !late(out[healthy]) {
		healthy++
	}
	return out, healthy
}

func (h *upstreamHealth) state(network, up string) *healthState {
	if h.m == nil {
		h.m = map[string]*healthState{}
	}
	k := network + "|" + up
	st := h.m[k]
	if st == nil {
		st = &healthState{}
		h.m[k] = st
	}
	return st
}

// suspect moves an upstream back while its slow attempt is still undecided.
func (h *upstreamHealth) suspect(network, up string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	st := h.state(network, up)
	if t := time.Now().Add(attemptTimeout); t.After(st.until) {
		st.until = t
	}
}

func (h *upstreamHealth) ok(network, up string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	*h.state(network, up) = healthState{}
}

func (h *upstreamHealth) fail(network, up string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	st := h.state(network, up)
	// Lookups that were in flight together count as one failure.
	if st.fails > 0 && time.Until(st.until) > attemptTimeout {
		return
	}
	d := minCooldown << st.fails
	if d >= maxCooldown {
		d = maxCooldown
	} else {
		st.fails++
	}
	st.until = time.Now().Add(d)
}

// forward resolves req upstream. A client that came in over TCP can take an
// answer of any size, so a truncated UDP reply is fetched again over TCP for it.
func (s *Server) forward(req []byte, qend int, tcp bool) []byte {
	s.cfg.mu.RLock()
	ups := append([]string(nil), s.cfg.Upstreams...)
	s.cfg.mu.RUnlock()

	resp := s.race("udp", ups, req, qend)
	if tcp && (resp == nil || isTruncated(resp)) {
		if full := s.race("tcp", ups, req, qend); full != nil {
			return full
		}
	}
	return resp
}

// race asks the best upstream first and brings in the next one whenever the
// current ones fail or stay silent for hedgeDelay. The first usable answer wins; an
// upstream's own error (SERVFAIL, REFUSED) is returned only if nobody does better.
func (s *Server) race(network string, ups []string, req []byte, qend int) []byte {
	ups, healthy := s.health.order(network, ups)
	if len(ups) == 0 {
		return nil
	}
	results := make(chan []byte, len(ups)) // buffered: late attempts never block
	next, pending := 0, 0
	start := func() {
		up := ups[next]
		next++
		pending++
		go func() {
			resp, err := s.exchange(network, up, req, qend)
			if err != nil {
				s.health.fail(network, up)
				results <- nil
				return
			}
			s.health.ok(network, up)
			results <- resp
		}()
	}
	start()
	hedge := time.NewTimer(hedgeDelay)
	defer hedge.Stop()
	var failure []byte
	// With an error in hand, do not also wait for servers known to be silent.
	more := func() bool { return next < len(ups) && (failure == nil || next < healthy) }
	for pending > 0 {
		select {
		case resp := <-results:
			pending--
			if resp != nil {
				if rcode := resp[3] & 0x0F; rcode != 2 && rcode != 5 {
					return resp
				}
				failure = resp
			}
			if more() {
				start()
				hedge.Reset(hedgeDelay)
			}
		case <-hedge.C:
			if more() {
				s.health.suspect(network, ups[next-1])
				start()
				hedge.Reset(hedgeDelay)
			}
		}
	}
	return failure
}

var bufPool = sync.Pool{New: func() any { b := make([]byte, 65535); return &b }}

// exchange performs one query against one upstream.
func (s *Server) exchange(network, up string, req []byte, qend int) ([]byte, error) {
	deadline := time.Now().Add(attemptTimeout)
	d := net.Dialer{Deadline: deadline}
	conn, err := d.Dial(network, up)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(deadline)

	if network == "tcp" {
		out := putBE16(make([]byte, 0, len(req)+2), uint16(len(req)))
		if _, err := conn.Write(append(out, req...)); err != nil {
			return nil, err
		}
		var l [2]byte
		if _, err := readFull(conn, l[:]); err != nil {
			return nil, err
		}
		resp := make([]byte, be16(l[:], 0))
		if _, err := readFull(conn, resp); err != nil {
			return nil, err
		}
		if !answers(resp, req, qend) {
			return nil, errBadReply
		}
		return resp, nil
	}

	if _, err := conn.Write(req); err != nil {
		return nil, err
	}
	bp := bufPool.Get().(*[]byte)
	defer bufPool.Put(bp)
	for {
		n, err := conn.Read(*bp)
		if err != nil {
			return nil, err
		}
		// Ignore stray or forged packets and keep waiting for the real answer.
		if answers((*bp)[:n], req, qend) {
			return append([]byte(nil), (*bp)[:n]...), nil
		}
	}
}

// answers reports whether resp is a reply to exactly the question in req: same
// transaction ID, name (ignoring case), type and class.
func answers(resp, req []byte, qend int) bool {
	if len(resp) < 12 || resp[0] != req[0] || resp[1] != req[1] || resp[2]&0x80 == 0 {
		return false
	}
	if be16(resp, 4) == 0 { // some servers omit the question on errors
		return resp[3]&0x0F != 0
	}
	if len(resp) < qend {
		return false
	}
	for i := 12; i < qend; i++ {
		a, b := resp[i], req[i]
		if i < qend-4 {
			a, b = lowerASCII(a), lowerASCII(b)
		}
		if a != b {
			return false
		}
	}
	return true
}

func lowerASCII(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + 32
	}
	return c
}

func isTruncated(msg []byte) bool { return len(msg) > 2 && msg[2]&0x02 != 0 }
