package main

import (
	"net"
	"strconv"
	"strings"
	"time"
)

// Server is the DNS filtering resolver. It parses just enough of each query to
// know the name and type, decides block or forward, and relays upstream traffic
// byte-for-byte so it stays correct without a full DNS record implementation.
type Server struct {
	cfg    *Config
	filter *Filter
	stats  *Stats
	AI     *Classifier // optional; nil disables the AI layer

	cache  answerCache
	health upstreamHealth
	sem    chan struct{} // caps concurrent query goroutines
	tcpSem chan struct{} // separate cap, so idle TCP connections cannot use up the UDP slots
}

func NewServer(cfg *Config, f *Filter, s *Stats) *Server {
	return &Server{
		cfg: cfg, filter: f, stats: s,
		sem:    make(chan struct{}, 2048), // bound concurrent goroutines under a flood
		tcpSem: make(chan struct{}, 256),
	}
}

// ---- wire-format helpers -------------------------------------------------

const (
	typeA    = 1
	typeAAAA = 28
)

func be16(b []byte, i int) uint16 { return uint16(b[i])<<8 | uint16(b[i+1]) }

func putBE16(b []byte, v uint16) []byte { return append(b, byte(v>>8), byte(v)) }

var qtypeNames = map[uint16]string{
	1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX",
	16: "TXT", 28: "AAAA", 33: "SRV", 35: "NAPTR", 65: "HTTPS", 64: "SVCB", 257: "CAA",
}

func qtypeName(t uint16) string {
	if n, ok := qtypeNames[t]; ok {
		return n
	}
	return "TYPE" + strconv.Itoa(int(t))
}

// parseQuestion returns the lowercased name, the qtype, and the byte offset just
// past the first question (where an answer section would begin).
func parseQuestion(msg []byte) (name string, qtype uint16, qend int, ok bool) {
	if len(msg) < 12 {
		return "", 0, 0, false
	}
	if be16(msg, 4) < 1 { // QDCOUNT
		return "", 0, 0, false
	}
	var sb strings.Builder
	off := 12
	for {
		if off >= len(msg) {
			return "", 0, 0, false
		}
		n := int(msg[off])
		if n == 0 {
			off++
			break
		}
		if n&0xC0 != 0 { // compression is not valid in a question
			return "", 0, 0, false
		}
		off++
		if off+n > len(msg) {
			return "", 0, 0, false
		}
		if sb.Len() > 0 {
			sb.WriteByte('.')
		}
		sb.Write(msg[off : off+n])
		off += n
	}
	if off+4 > len(msg) {
		return "", 0, 0, false
	}
	qtype = be16(msg, off)
	off += 4 // qtype + qclass
	return strings.ToLower(sb.String()), qtype, off, true
}

// buildBlocked makes a response to a blocked query. In "zero" mode A/AAAA get a
// null address; other types get an empty NOERROR. In "nxdomain" mode the name is
// reported as non-existent.
func buildBlocked(req []byte, qtype uint16, qend int, mode string) []byte {
	reqFlags := be16(req, 2)
	rd := reqFlags & 0x0100
	respFlags := uint16(0x8000) | rd | 0x0080 // QR + copy RD + RA
	var ancount uint16

	nxdomain := mode == "nxdomain"
	if nxdomain {
		respFlags |= 3 // RCODE = NXDOMAIN
	}

	var rdata []byte
	if !nxdomain {
		switch qtype {
		case typeA:
			rdata = []byte{0, 0, 0, 0}
			ancount = 1
		case typeAAAA:
			rdata = make([]byte, 16)
			ancount = 1
		}
	}

	out := make([]byte, 0, qend+32)
	out = append(out, req[0], req[1]) // ID
	out = putBE16(out, respFlags)
	out = putBE16(out, 1)              // QDCOUNT
	out = putBE16(out, ancount)        // ANCOUNT
	out = putBE16(out, 0)              // NSCOUNT
	out = putBE16(out, 0)              // ARCOUNT
	out = append(out, req[12:qend]...) // echo the question

	if ancount == 1 {
		out = append(out, 0xC0, 0x0C) // pointer to the question name
		out = putBE16(out, qtype)
		out = putBE16(out, 1)          // class IN
		out = append(out, 0, 0, 0, 10) // TTL 10s
		out = putBE16(out, uint16(len(rdata)))
		out = append(out, rdata...)
	}
	return out
}

// simpleError answers with just a response code. qend is the end of the question
// to echo, or 0 when the question could not be read.
func simpleError(req []byte, qend int, rcode uint16) []byte {
	if len(req) < 12 {
		return nil
	}
	out := make([]byte, 12, 12+len(req))
	copy(out, req[:4])
	flags := uint16(0x8000) | (be16(req, 2) & 0x7900) | 0x0080 | (rcode & 0x0F)
	out[2], out[3] = byte(flags>>8), byte(flags)
	if qend > 12 {
		out[5] = 1
		out = append(out, req[12:qend]...)
	}
	return out
}

// ---- query handling ------------------------------------------------------

// Handle processes one raw UDP query and returns the raw response to send back.
func (s *Server) Handle(req []byte, client string) []byte { return s.handle(req, client, false) }

func (s *Server) handle(req []byte, client string, tcp bool) []byte {
	if len(req) < 12 || req[2]&0x80 != 0 {
		return nil // too short, or itself a response: answering could start a loop
	}
	start := time.Now()
	name, qtype, qend, ok := parseQuestion(req)
	if !ok {
		return simpleError(req, 0, 1) // FORMERR
	}

	s.cfg.mu.RLock()
	enabled := s.cfg.Enabled
	mode := s.cfg.BlockMode
	s.cfg.mu.RUnlock()

	var aiFlag bool
	var aiScore float64
	if enabled {
		if blocked, rule := s.filter.Match(name); blocked {
			resp := buildBlocked(req, qtype, qend, mode)
			s.log(LogEntry{Domain: name, Type: qtypeName(qtype), Client: client, Blocked: true, Rule: rule}, start)
			return resp
		}
		// AI layer: only domains that no list already covers.
		if s.AI != nil {
			if block, flag, score := s.AI.Decide(name); block {
				resp := buildBlocked(req, qtype, qend, mode)
				s.log(LogEntry{Domain: name, Type: qtypeName(qtype), Client: client, Blocked: true, Rule: "ai", AI: true, Score: round2(score)}, start)
				return resp
			} else if flag {
				aiFlag, aiScore = true, round2(score)
			}
		}
	}

	size, edns, do := clientEDNS(req)
	key := cacheKey(req, name, qend, edns, do)
	resp := s.cache.get(key)
	cached := resp != nil
	if !cached {
		if resp = s.forward(req, qend, tcp); resp != nil {
			s.store(key, resp)
		}
	}
	s.log(LogEntry{Domain: name, Type: qtypeName(qtype), Client: client, Cached: cached, Flagged: aiFlag, Score: aiScore}, start)
	if resp == nil {
		return simpleError(req, qend, 2) // SERVFAIL
	}
	resp[0], resp[1] = req[0], req[1] // match the client's query ID
	if be16(resp, 4) == 1 && len(resp) >= qend {
		copy(resp[12:qend], req[12:qend]) // and its exact spelling of the name
		if !tcp && len(resp) > size {
			return truncateReply(resp, qend)
		}
	}
	return resp
}

func (s *Server) log(e LogEntry, start time.Time) {
	e.Time = start.UnixMilli()
	e.Ms = time.Since(start).Milliseconds()
	s.stats.Add(e)
}

func round2(f float64) float64 { return float64(int64(f*100+0.5)) / 100 }

func (s *Server) store(key string, resp []byte) {
	ttl := minTTL(resp)
	if ttl <= 0 {
		return // do not cache responses we could not read a TTL from
	}
	s.cfg.mu.RLock()
	max := s.cfg.CacheSeconds
	s.cfg.mu.RUnlock()
	if max <= 0 {
		max = 3600
	}
	if ttl > max {
		ttl = max
	}
	s.cache.put(key, resp, time.Duration(ttl)*time.Second)
}

func skipName(msg []byte, off int) int {
	for {
		if off < 0 || off >= len(msg) {
			return -1
		}
		n := int(msg[off])
		if n == 0 {
			return off + 1
		}
		if n&0xC0 == 0xC0 { // compression pointer ends the name
			return off + 2
		}
		if n&0xC0 != 0 {
			return -1
		}
		off += n + 1
	}
}

// ---- listeners -----------------------------------------------------------

func (s *Server) ListenUDP(addr string) (*net.UDPConn, error) {
	ua, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	conn, err := net.ListenUDP("udp", ua)
	if err != nil {
		return nil, err
	}
	go func() {
		buf := make([]byte, 65535)
		for {
			n, caddr, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if !lan.allows(caddr.AddrPort().Addr()) {
				continue // not from the local network
			}
			req := make([]byte, n)
			copy(req, buf[:n])
			handle := func(req []byte, caddr *net.UDPAddr) {
				resp := s.Handle(req, caddr.IP.String())
				if resp != nil {
					conn.WriteToUDP(resp, caddr)
				}
			}
			select {
			case s.sem <- struct{}{}: // spawn a goroutine while under the cap
				go func(req []byte, caddr *net.UDPAddr) {
					defer func() { <-s.sem }()
					handle(req, caddr)
				}(req, caddr)
			default: // at the cap — handle inline to apply backpressure
				handle(req, caddr)
			}
		}
	}()
	return conn, nil
}

func (s *Server) ListenTCP(addr string) (net.Listener, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			if !lan.allowsHostPort(conn.RemoteAddr().String()) {
				conn.Close()
				continue
			}
			select {
			case s.tcpSem <- struct{}{}:
				go func() {
					defer func() { <-s.tcpSem }()
					s.serveTCP(conn)
				}()
			default: // at the cap
				conn.Close()
			}
		}
	}()
	return ln, nil
}

func (s *Server) serveTCP(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	var lenbuf [2]byte
	if _, err := readFull(conn, lenbuf[:]); err != nil {
		return
	}
	msgLen := int(be16(lenbuf[:], 0))
	if msgLen == 0 || msgLen > 65535 {
		return
	}
	req := make([]byte, msgLen)
	if _, err := readFull(conn, req); err != nil {
		return
	}
	host, _, _ := net.SplitHostPort(conn.RemoteAddr().String())
	resp := s.handle(req, host, true)
	if resp == nil {
		return
	}
	out := putBE16(nil, uint16(len(resp)))
	out = append(out, resp...)
	conn.Write(out)
}

func readFull(conn net.Conn, b []byte) (int, error) {
	got := 0
	for got < len(b) {
		n, err := conn.Read(b[got:])
		if n > 0 {
			got += n
		}
		if err != nil {
			return got, err
		}
	}
	return got, nil
}

func itoa(i int) string { return strconv.Itoa(i) }
