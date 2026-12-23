package main

import (
	"strings"
	"sync"
	"time"
)

const (
	cacheMaxEntries = 20000
	cacheMaxBytes   = 16 << 20
	negativeMaxTTL  = 900 // seconds to remember "this name does not exist"
	typeSOA         = 6
	typeOPT         = 41
)

type cacheItem struct {
	msg    []byte
	stored time.Time
	expiry time.Time
}

// answerCache is a size-limited cache of upstream replies.
type answerCache struct {
	mu    sync.Mutex
	m     map[string]cacheItem
	bytes int
}

func itemSize(key string, it cacheItem) int { return len(key) + len(it.msg) + 128 }

// get returns a private copy of a live answer with its TTLs counted down.
func (c *answerCache) get(key string) []byte {
	now := time.Now()
	c.mu.Lock()
	it, ok := c.m[key]
	if ok && !now.Before(it.expiry) {
		c.remove(key)
		ok = false
	}
	c.mu.Unlock()
	if !ok {
		return nil
	}
	resp := append([]byte(nil), it.msg...)
	ageTTLs(resp, uint32(now.Sub(it.stored)/time.Second))
	return resp
}

func (c *answerCache) put(key string, msg []byte, ttl time.Duration) {
	now := time.Now()
	it := cacheItem{msg: append([]byte(nil), msg...), stored: now, expiry: now.Add(ttl)}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = map[string]cacheItem{}
	}
	c.remove(key)
	for len(c.m) > 0 && (len(c.m) >= cacheMaxEntries || c.bytes+itemSize(key, it) > cacheMaxBytes) {
		c.evict()
	}
	c.m[key] = it
	c.bytes += itemSize(key, it)
}

// evict drops the entry closest to expiry among a small random sample (Go map
// iteration starts at a random point), which is cheap and close enough to ideal.
func (c *answerCache) evict() {
	var victim string
	var soonest time.Time
	n := 0
	for k, it := range c.m {
		if n == 0 || it.expiry.Before(soonest) {
			victim, soonest = k, it.expiry
		}
		if n++; n == 8 {
			break
		}
	}
	c.remove(victim)
}

func (c *answerCache) remove(key string) {
	if it, ok := c.m[key]; ok {
		c.bytes -= itemSize(key, it)
		delete(c.m, key)
	}
}

func (c *answerCache) clear() {
	c.mu.Lock()
	c.m, c.bytes = nil, 0
	c.mu.Unlock()
}

// cacheKey separates everything that changes what the right answer looks like:
// name, type, class, and whether the client used EDNS, DNSSEC (DO) or CD.
func cacheKey(req []byte, name string, qend int, edns, do bool) string {
	var sb strings.Builder
	sb.WriteString(name)
	sb.WriteByte('|')
	sb.Write(req[qend-4 : qend])
	f := req[3] & 0x30 // AD and CD bits
	if edns {
		f |= 1
	}
	if do {
		f |= 2
	}
	sb.WriteByte(f)
	return sb.String()
}

// eachRecord walks every resource record. ttlOff is the offset of its TTL field
// and end the offset just past it. It returns false if the message is malformed.
func eachRecord(msg []byte, fn func(section int, rtype uint16, ttlOff, end int)) bool {
	if len(msg) < 12 {
		return false
	}
	off := 12
	for i := 0; i < int(be16(msg, 4)); i++ {
		if off = skipName(msg, off); off < 0 || off+4 > len(msg) {
			return false
		}
		off += 4
	}
	for section := 0; section < 3; section++ {
		for i := 0; i < int(be16(msg, 6+2*section)); i++ {
			if off = skipName(msg, off); off < 0 || off+10 > len(msg) {
				return false
			}
			end := off + 10 + int(be16(msg, off+8))
			if end > len(msg) {
				return false
			}
			fn(section, be16(msg, off), off+4, end)
			off = end
		}
	}
	return true
}

func be32(b []byte, i int) uint32 { return uint32(be16(b, i))<<16 | uint32(be16(b, i+2)) }

// minTTL returns how many seconds a reply may be cached, or 0 for "do not cache".
// Replies without the requested data ("no such name", "no such record") follow
// RFC 2308: the zone's SOA record says how long they stay true.
func minTTL(msg []byte) int {
	if len(msg) < 12 || isTruncated(msg) {
		return 0
	}
	rcode := msg[3] & 0x0F
	if rcode != 0 && rcode != 3 {
		return 0
	}
	best := int64(-1)
	lower := func(v int64) {
		if best < 0 || v < best {
			best = v
		}
	}
	negative := rcode == 3 || be16(msg, 6) == 0
	soa := false
	ok := eachRecord(msg, func(section int, rtype uint16, ttlOff, end int) {
		switch {
		case section == 0:
			lower(int64(be32(msg, ttlOff)))
		case section == 1 && negative && rtype == typeSOA && end-ttlOff >= 26:
			soa = true
			lower(int64(be32(msg, ttlOff)))
			lower(int64(be32(msg, end-4))) // SOA MINIMUM
			lower(negativeMaxTTL)
		}
	})
	if !ok || best < 0 || (negative && !soa) || best > 1<<31-1 {
		return 0
	}
	return int(best)
}

// ageTTLs lowers every TTL by the time the reply spent in the cache, so clients
// do not keep an address longer than its owner allows.
func ageTTLs(msg []byte, age uint32) {
	if age == 0 {
		return
	}
	eachRecord(msg, func(_ int, rtype uint16, ttlOff, _ int) {
		if rtype == typeOPT { // its "TTL" field carries flags
			return
		}
		ttl := be32(msg, ttlOff)
		if ttl > age {
			ttl -= age
		} else {
			ttl = 0
		}
		msg[ttlOff], msg[ttlOff+1], msg[ttlOff+2], msg[ttlOff+3] = byte(ttl>>24), byte(ttl>>16), byte(ttl>>8), byte(ttl)
	})
}

// clientEDNS reads the client's EDNS record: the largest UDP reply it accepts
// and whether it wants DNSSEC records.
func clientEDNS(req []byte) (size int, edns, do bool) {
	size = 512
	eachRecord(req, func(section int, rtype uint16, ttlOff, _ int) {
		if section == 2 && rtype == typeOPT {
			edns = true
			if n := int(be16(req, ttlOff-2)); n > size {
				size = n
			}
			do = req[ttlOff+2]&0x80 != 0
		}
	})
	return size, edns, do
}

// truncateReply cuts a reply down to its question with the TC bit set, telling
// the client to ask again over TCP.
func truncateReply(resp []byte, qend int) []byte {
	out := append([]byte(nil), resp[:qend]...)
	out[2] |= 0x02
	for i := 6; i < 12; i++ {
		out[i] = 0
	}
	return out
}
