package main

import (
	"bufio"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Filter holds the parsed blocklists and user rules and answers the one
// question the DNS server asks: should this domain be blocked?
type Filter struct {
	cfg *Config

	mu    sync.RWMutex
	block map[string]struct{} // domain -> blocked (matches the domain and subdomains)
	allow map[string]struct{} // domain -> never blocked

	rules    atomic.Int64 // number of active block rules, for the dashboard
	loadedAt atomic.Int64 // unix seconds of the last successful load
}

func NewFilter(cfg *Config) *Filter {
	return &Filter{cfg: cfg, block: map[string]struct{}{}, allow: map[string]struct{}{}}
}

// Match reports whether host should be blocked. An allow rule always wins.
// A rule for "example.com" also covers "ads.example.com".
func (f *Filter) Match(host string) (bool, string) {
	h := strings.TrimSuffix(strings.ToLower(host), ".")
	if h == "" {
		return false, ""
	}
	f.mu.RLock()
	defer f.mu.RUnlock()
	probe := h
	for {
		if _, ok := f.allow[probe]; ok {
			return false, ""
		}
		i := strings.IndexByte(probe, '.')
		if i < 0 {
			break
		}
		probe = probe[i+1:]
	}
	probe = h
	for {
		if _, ok := f.block[probe]; ok {
			return true, probe
		}
		i := strings.IndexByte(probe, '.')
		if i < 0 {
			break
		}
		probe = probe[i+1:]
	}
	return false, ""
}

// Allowed reports whether the domain (or a parent) is on the allowlist. The AI
// layer uses it so a user's allow rule is never second-guessed by a score.
func (f *Filter) Allowed(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(host), ".")
	f.mu.RLock()
	defer f.mu.RUnlock()
	for {
		if _, ok := f.allow[h]; ok {
			return true
		}
		i := strings.IndexByte(h, '.')
		if i < 0 {
			return false
		}
		h = h[i+1:]
	}
}

// RuleCount and LoadedAt feed the dashboard.
func (f *Filter) RuleCount() int64 { return f.rules.Load() }
func (f *Filter) LoadedAt() int64  { return f.loadedAt.Load() }

// Reload rebuilds the whole rule set from cached list files plus user rules.
// It never blocks DNS serving: it builds into fresh maps and swaps them in.
func (f *Filter) Reload() {
	block := map[string]struct{}{}
	allow := map[string]struct{}{}

	dir := filepath.Join(f.cfg.DataDir, "lists")
	f.cfg.mu.RLock()
	lists := append([]ListSource(nil), f.cfg.Lists...)
	userBlock := append([]string(nil), f.cfg.UserBlock...)
	userAllow := append([]string(nil), f.cfg.UserAllow...)
	f.cfg.mu.RUnlock()

	for _, l := range lists {
		if !l.Enabled {
			continue
		}
		file, err := os.Open(filepath.Join(dir, safeName(l.Name)+".txt"))
		if err != nil {
			continue
		}
		parseList(file, block, allow)
		file.Close()
	}
	for _, d := range userBlock {
		if d = normDomain(d); d != "" {
			block[d] = struct{}{}
		}
	}
	for _, d := range userAllow {
		if d = normDomain(d); d != "" {
			allow[d] = struct{}{}
		}
	}

	f.mu.Lock()
	f.block, f.allow = block, allow
	f.mu.Unlock()
	f.rules.Store(int64(len(block)))
	f.loadedAt.Store(time.Now().Unix())
	debug.FreeOSMemory() // the old rule set is large; hand it back right away
}

// Download fetches every enabled remote list to the cache dir, then reloads.
// Lists already cached are kept if a download fails, so an offline boot still works.
func (f *Filter) Download(client *http.Client) (int, []string) {
	dir := filepath.Join(f.cfg.DataDir, "lists")
	_ = os.MkdirAll(dir, 0o755)

	f.cfg.mu.RLock()
	lists := append([]ListSource(nil), f.cfg.Lists...)
	f.cfg.mu.RUnlock()

	ok := 0
	var problems []string
	for _, l := range lists {
		if !l.Enabled || l.URL == "" {
			continue
		}
		if err := fetchTo(client, l.URL, filepath.Join(dir, safeName(l.Name)+".txt")); err != nil {
			problems = append(problems, l.Name+": "+err.Error())
			continue
		}
		ok++
	}
	f.Reload()
	return ok, problems
}

// DownloadByName fetches a single list (used when a list is switched on so it
// takes effect at once instead of waiting for the next scheduled refresh), then
// rebuilds the rule set.
func (f *Filter) DownloadByName(client *http.Client, name string) {
	f.cfg.mu.RLock()
	var found *ListSource
	for i := range f.cfg.Lists {
		if f.cfg.Lists[i].Name == name {
			l := f.cfg.Lists[i]
			found = &l
			break
		}
	}
	f.cfg.mu.RUnlock()
	if found != nil && found.Enabled && found.URL != "" {
		dir := filepath.Join(f.cfg.DataDir, "lists")
		_ = os.MkdirAll(dir, 0o755)
		_ = fetchTo(client, found.URL, filepath.Join(dir, safeName(found.Name)+".txt"))
	}
	f.Reload()
}

func fetchTo(client *http.Client, url, dest string) error {
	resp, err := client.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return &httpError{resp.StatusCode}
	}
	tmp := dest + ".tmp"
	out, err := os.Create(tmp)
	if err != nil {
		return err
	}
	// Cap a single list at 64 MiB so a bad URL cannot fill the disk.
	_, err = io.Copy(out, io.LimitReader(resp.Body, 64<<20))
	out.Close()
	if err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dest)
}

type httpError struct{ code int }

func (e *httpError) Error() string { return "http status " + itoa(e.code) }

// parseList understands both hosts files (0.0.0.0 domain) and Adblock-style
// network rules (||domain^). Cosmetic and element-hiding rules are ignored
// because a DNS filter cannot act on them.
func parseList(r io.Reader, block, allow map[string]struct{}) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1024*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' || line[0] == '!' {
			continue
		}
		// Adblock allow rule: @@||domain^
		if strings.HasPrefix(line, "@@") {
			if d := adblockDomain(line[2:]); d != "" {
				allow[d] = struct{}{}
			}
			continue
		}
		// Adblock block rule: ||domain^
		if strings.HasPrefix(line, "||") {
			if d := adblockDomain(line); d != "" {
				block[d] = struct{}{}
			}
			continue
		}
		// Skip rules a DNS filter can't apply: regex, paths, element hiding.
		if strings.ContainsAny(line, "/*^$#") {
			continue
		}
		// Hosts format: "0.0.0.0 domain" / "127.0.0.1 domain", or a bare domain.
		fields := strings.Fields(line)
		switch {
		case len(fields) >= 2 && isIP(fields[0]):
			for _, host := range fields[1:] {
				if d := normDomain(host); d != "" {
					block[d] = struct{}{}
				}
			}
		case len(fields) == 1:
			if d := normDomain(fields[0]); d != "" {
				block[d] = struct{}{}
			}
		}
	}
}

func adblockDomain(rule string) string {
	rule = strings.TrimPrefix(rule, "||")
	// Keep only the host part, up to the first separator.
	if i := strings.IndexAny(rule, "^/$*?"); i >= 0 {
		rule = rule[:i]
	}
	return normDomain(rule)
}

// normDomain lowercases and validates a hostname, rejecting anything that is
// not a plain domain (so regexes and junk never enter the rule set).
func normDomain(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimPrefix(s, "*.")
	s = strings.TrimSuffix(s, ".")
	if s == "" || len(s) > 253 || !strings.Contains(s, ".") {
		return ""
	}
	switch s {
	case "localhost", "localhost.localdomain", "local", "broadcasthost", "ip6-localhost", "ip6-loopback":
		return ""
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_') {
			return ""
		}
	}
	return s
}

func isIP(s string) bool {
	if s == "0.0.0.0" || s == "127.0.0.1" || s == "::1" || s == "::" {
		return true
	}
	return false
}

func safeName(name string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(name) {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "list"
	}
	return b.String()
}
