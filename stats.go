package main

import (
	"sort"
	"sync"
	"time"
)

// LogEntry is one answered DNS query, kept for the dashboard's live log.
type LogEntry struct {
	Time    int64   `json:"time"` // unix millis
	Domain  string  `json:"domain"`
	Type    string  `json:"type"`
	Client  string  `json:"client"`
	Blocked bool    `json:"blocked"`
	Rule    string  `json:"rule,omitempty"`
	Cached  bool    `json:"cached"`
	AI      bool    `json:"ai,omitempty"`      // decided by the AI classifier
	Flagged bool    `json:"flagged,omitempty"` // AI-suspicious but not blocked
	Score   float64 `json:"score,omitempty"`   // AI probability, when AI looked at it
	Ms      int64   `json:"ms"`
}

// Stats is a thread-safe ring buffer of recent queries plus running totals.
// It keeps a bounded amount of memory, which matters on a small machine.
type Stats struct {
	mu   sync.Mutex
	ring []LogEntry
	size int
	next int
	full bool

	total     int64
	blocked   int64
	cached    int64
	aiBlocked int64
	aiFlagged int64

	topBlocked map[string]int64
	clients    map[string]int64
}

func NewStats(size int) *Stats {
	if size <= 0 {
		size = 5000
	}
	return &Stats{
		ring:       make([]LogEntry, size),
		size:       size,
		topBlocked: map[string]int64{},
		clients:    map[string]int64{},
	}
}

func (s *Stats) Add(e LogEntry) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ring[s.next] = e
	s.next = (s.next + 1) % s.size
	if s.next == 0 {
		s.full = true
	}
	s.total++
	if e.Blocked {
		s.blocked++
		countUpTo(s.topBlocked, e.Domain)
		if e.AI {
			s.aiBlocked++
		}
	}
	if e.Flagged {
		s.aiFlagged++
	}
	if e.Cached {
		s.cached++
	}
	if e.Client != "" {
		countUpTo(s.clients, e.Client)
	}
}

const maxCounted = 10000

// countUpTo stops adding new names at maxCounted but keeps counting known ones.
func countUpTo(m map[string]int64, name string) {
	if _, known := m[name]; known || len(m) < maxCounted {
		m[name]++
	}
}

// Recent returns up to n log entries, newest first.
func (s *Stats) Recent(n int) []LogEntry {
	s.mu.Lock()
	defer s.mu.Unlock()
	count := s.size
	if !s.full {
		count = s.next
	}
	if n > count || n <= 0 {
		n = count
	}
	out := make([]LogEntry, 0, n)
	for i := 0; i < n; i++ {
		idx := (s.next - 1 - i + s.size*2) % s.size
		out = append(out, s.ring[idx])
	}
	return out
}

type pair struct {
	Name  string `json:"name"`
	Count int64  `json:"count"`
}

// Summary is the headline data for the dashboard.
func (s *Stats) Summary() map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	pct := 0.0
	if s.total > 0 {
		pct = float64(s.blocked) * 100 / float64(s.total)
	}
	return map[string]any{
		"total":        s.total,
		"blocked":      s.blocked,
		"cached":       s.cached,
		"allowed":      s.total - s.blocked,
		"ai_blocked":   s.aiBlocked,
		"ai_flagged":   s.aiFlagged,
		"block_pct":    round1(pct),
		"top_blocked":  topN(s.topBlocked, 8),
		"top_clients":  topN(s.clients, 8),
		"server_time":  time.Now().UnixMilli(),
	}
}

func topN(m map[string]int64, n int) []pair {
	ps := make([]pair, 0, len(m))
	for k, v := range m {
		ps = append(ps, pair{k, v})
	}
	sort.Slice(ps, func(i, j int) bool {
		if ps[i].Count != ps[j].Count {
			return ps[i].Count > ps[j].Count
		}
		return ps[i].Name < ps[j].Name
	})
	if len(ps) > n {
		ps = ps[:n]
	}
	return ps
}

func round1(f float64) float64 { return float64(int64(f*10+0.5)) / 10 }
