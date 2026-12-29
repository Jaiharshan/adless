package main

import (
	_ "embed"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

//go:embed web/index.html
var indexHTML []byte

//go:embed web/app.js
var appJS []byte

// Web is the dashboard: a small JSON API plus one embedded HTML page and its JS.
type Web struct {
	cfg    *Config
	filter *Filter
	stats  *Stats
	srv    *Server
	auth   *Auth
	secure bool // served over HTTPS (sets the Secure cookie flag)
	mux    *http.ServeMux
}

func NewWeb(cfg *Config, f *Filter, s *Stats, srv *Server, auth *Auth, secure bool) *Web {
	w := &Web{cfg: cfg, filter: f, stats: s, srv: srv, auth: auth, secure: secure, mux: http.NewServeMux()}
	// Public: the shell page, its script, and the auth endpoints. The page holds
	// no secrets; all data lives behind the guarded APIs below.
	w.mux.HandleFunc("/", w.index)
	w.mux.HandleFunc("/app.js", w.appjs)
	w.mux.HandleFunc("/api/auth/status", w.authStatus)
	w.mux.HandleFunc("/api/auth/setup", w.authSetup)
	w.mux.HandleFunc("/api/auth/login", w.authLogin)
	w.mux.HandleFunc("/api/auth/logout", w.authLogout)
	// Everything that reads or changes state requires a valid session.
	w.mux.HandleFunc("/api/state", w.guard(w.state))
	w.mux.HandleFunc("/api/querylog", w.guard(w.querylog))
	w.mux.HandleFunc("/api/toggle", w.guard(w.toggle))
	w.mux.HandleFunc("/api/rules", w.guard(w.rules))
	w.mux.HandleFunc("/api/lists", w.guard(w.lists))
	w.mux.HandleFunc("/api/ai", w.guard(w.ai))
	w.mux.HandleFunc("/api/ai/feedback", w.guard(w.aiFeedback))
	w.mux.HandleFunc("/api/ai/retrain", w.guard(w.aiRetrain))
	return w
}

func (w *Web) ServeHTTP(rw http.ResponseWriter, r *http.Request) {
	if !lan.allowsHostPort(r.RemoteAddr) {
		http.Error(rw, "local network only", http.StatusForbidden)
		return
	}
	h := rw.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	// Strict CSP: scripts only from our own origin (no inline JS), which neutralises
	// any HTML/attribute injected via a crafted domain name in the query log.
	h.Set("Content-Security-Policy",
		"default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; "+
			"img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
	// CSRF: reject cross-origin state-changing requests (defence in depth on top of
	// the SameSite=Strict session cookie).
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		if o := r.Header.Get("Origin"); o != "" && !sameOrigin(o, r.Host) {
			http.Error(rw, "cross-origin request refused", http.StatusForbidden)
			return
		}
		r.Body = http.MaxBytesReader(rw, r.Body, maxBody)
	}
	w.mux.ServeHTTP(rw, r)
}

const maxBody = 64 << 10 // every API request is a small JSON object

// homeHost reports whether a Host header is an address or a home-network name.
// First-run setup needs no password, so without this a website could point its own
// domain at this machine (DNS rebinding) and create the admin account.
func homeHost(host string) bool {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.ToLower(strings.TrimSuffix(strings.Trim(host, "[]"), "."))
	if _, err := netip.ParseAddr(host); err == nil {
		return true
	}
	if host != "" && !strings.Contains(host, ".") {
		return true
	}
	for _, suffix := range []string{".local", ".lan", ".home", ".internal", ".home.arpa"} {
		if strings.HasSuffix(host, suffix) {
			return true
		}
	}
	return false
}

func sameOrigin(origin, host string) bool {
	if i := strings.Index(origin, "://"); i >= 0 {
		origin = origin[i+3:]
	}
	return strings.EqualFold(origin, host)
}

func (w *Web) guard(h http.HandlerFunc) http.HandlerFunc {
	return func(rw http.ResponseWriter, r *http.Request) {
		if !w.auth.valid(r) {
			http.Error(rw, "authentication required", http.StatusUnauthorized)
			return
		}
		h(rw, r)
	}
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (w *Web) index(rw http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(rw, r)
		return
	}
	rw.Header().Set("Content-Type", "text/html; charset=utf-8")
	rw.Write(indexHTML)
}

func (w *Web) appjs(rw http.ResponseWriter, r *http.Request) {
	rw.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	rw.Write(appJS)
}

// ---- auth endpoints ----

func (w *Web) authStatus(rw http.ResponseWriter, r *http.Request) {
	writeJSON(rw, map[string]any{
		"configured": w.cfg.authConfigured(),
		"authed":     w.auth.valid(r),
		"secure":     w.secure,
	})
}

func decodeCreds(r *http.Request) (user, pass string, ok bool) {
	var q struct {
		User string `json:"user"`
		Pass string `json:"pass"`
	}
	if json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&q) != nil {
		return "", "", false
	}
	return strings.TrimSpace(q.User), q.Pass, true
}

func (w *Web) authSetup(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(rw, "POST only", http.StatusMethodNotAllowed)
		return
	}
	if !homeHost(r.Host) {
		http.Error(rw, "open the dashboard by its IP address to create the account", http.StatusForbidden)
		return
	}
	if w.cfg.authConfigured() {
		http.Error(rw, "an admin account already exists", http.StatusConflict)
		return
	}
	user, pass, ok := decodeCreds(r)
	if !ok || user == "" || len(pass) < minPassLen {
		http.Error(rw, "username required; password must be at least 8 characters", http.StatusBadRequest)
		return
	}
	if !w.cfg.setFirstAuth(user, pass) {
		http.Error(rw, "an admin account already exists", http.StatusConflict)
		return
	}
	w.auth.issue(rw, w.secure)
	writeJSON(rw, map[string]any{"ok": true})
}

func (w *Web) authLogin(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(rw, "POST only", http.StatusMethodNotAllowed)
		return
	}
	user, pass, ok := decodeCreds(r) // read first: a slow sender must not hold the login lock
	if !ok {
		http.Error(rw, "bad json", http.StatusBadRequest)
		return
	}
	ip := clientIP(r)
	w.auth.loginMu.Lock()
	defer w.auth.loginMu.Unlock()
	if locked, d := w.auth.locked(ip); locked {
		rw.Header().Set("Retry-After", strconv.Itoa(int(d.Seconds())+1))
		http.Error(rw, "too many attempts — try again in "+d.Round(time.Second).String(), http.StatusTooManyRequests)
		return
	}
	if !w.cfg.checkLogin(user, pass) {
		w.auth.recordFail(ip)
		http.Error(rw, "invalid username or password", http.StatusUnauthorized)
		return
	}
	w.auth.recordSuccess(ip)
	w.auth.issue(rw, w.secure)
	writeJSON(rw, map[string]any{"ok": true})
}

func (w *Web) authLogout(rw http.ResponseWriter, r *http.Request) {
	w.auth.revoke(rw, r)
	writeJSON(rw, map[string]any{"ok": true})
}

func writeJSON(rw http.ResponseWriter, v any) {
	rw.Header().Set("Content-Type", "application/json")
	json.NewEncoder(rw).Encode(v)
}

func (w *Web) state(rw http.ResponseWriter, r *http.Request) {
	w.cfg.mu.RLock()
	lists := make([]map[string]any, 0, len(w.cfg.Lists))
	for _, l := range w.cfg.Lists {
		lists = append(lists, map[string]any{"name": l.Name, "url": l.URL, "enabled": l.Enabled, "group": l.Group, "desc": l.Desc})
	}
	w.cfg.mu.RUnlock()

	writeJSON(rw, map[string]any{
		"version": version,
		"config":  w.cfg.snapshotForAPI(),
		"stats":   w.stats.Summary(),
		"filter": map[string]any{
			"rules":     w.filter.RuleCount(),
			"loaded_at": w.filter.LoadedAt(),
			"lists":     lists,
		},
	})
}

func (w *Web) querylog(rw http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.URL.Query().Get("n"))
	if n <= 0 || n > 1000 {
		n = 100
	}
	writeJSON(rw, w.stats.Recent(n))
}

func (w *Web) toggle(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(rw, "POST only", http.StatusMethodNotAllowed)
		return
	}
	w.cfg.mu.Lock()
	w.cfg.Enabled = !w.cfg.Enabled
	enabled := w.cfg.Enabled
	w.cfg.mu.Unlock()
	w.cfg.Save()
	writeJSON(rw, map[string]any{"enabled": enabled})
}

type ruleReq struct {
	Action string `json:"action"` // add | remove
	Kind   string `json:"kind"`   // block | allow
	Domain string `json:"domain"`
}

func (w *Web) rules(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(rw, "POST only", http.StatusMethodNotAllowed)
		return
	}
	var req ruleReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(rw, "bad json", http.StatusBadRequest)
		return
	}
	d := normDomain(req.Domain)
	if d == "" {
		http.Error(rw, "not a valid domain", http.StatusBadRequest)
		return
	}
	w.cfg.mu.Lock()
	switch req.Kind {
	case "allow":
		w.cfg.UserAllow = editList(w.cfg.UserAllow, d, req.Action)
	default:
		w.cfg.UserBlock = editList(w.cfg.UserBlock, d, req.Action)
	}
	w.cfg.mu.Unlock()
	w.cfg.Save()
	w.filter.Reload()
	w.srv.ClearCache()
	// Teach the AI from the user's decision: adding a block rule is a "bad"
	// example, adding an allow rule is a "safe" one. Removing a rule teaches
	// nothing.
	if req.Action != "remove" && w.srv.AI != nil {
		w.srv.AI.Learn(d, req.Kind != "allow", "rule")
	}
	writeJSON(rw, map[string]any{"ok": true, "domain": d})
}

func editList(list []string, d, action string) []string {
	out := list[:0:0]
	found := false
	for _, x := range list {
		if x == d {
			found = true
			continue
		}
		out = append(out, x)
	}
	if action != "remove" && !found {
		out = append(out, d)
	}
	return out
}

type listReq struct {
	Action  string `json:"action"` // refresh | toggle
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
}

func (w *Web) lists(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(rw, "POST only", http.StatusMethodNotAllowed)
		return
	}
	var req listReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(rw, "bad json", http.StatusBadRequest)
		return
	}
	switch req.Action {
	case "toggle":
		w.cfg.mu.Lock()
		for i := range w.cfg.Lists {
			if w.cfg.Lists[i].Name == req.Name {
				w.cfg.Lists[i].Enabled = req.Enabled
			}
		}
		w.cfg.mu.Unlock()
		w.cfg.Save()
		if req.Enabled {
			// Fetch the newly enabled list so it takes effect now.
			go func(name string) {
				w.filter.DownloadByName(&http.Client{Timeout: 60 * time.Second}, name)
				w.srv.ClearCache()
			}(req.Name)
		} else {
			w.filter.Reload()
			w.srv.ClearCache()
		}
		writeJSON(rw, map[string]any{"ok": true})
	case "refresh":
		go func() {
			client := &http.Client{Timeout: 60 * time.Second}
			w.filter.Download(client)
			w.srv.ClearCache()
		}()
		writeJSON(rw, map[string]any{"ok": true, "started": true})
	default:
		http.Error(rw, "unknown action", http.StatusBadRequest)
	}
}

type aiReq struct {
	Enabled   *bool    `json:"enabled"`
	Mode      string   `json:"mode"`
	Threshold *float64 `json:"threshold"`
	Learn     *bool    `json:"learn"`
	AutoTrain *bool    `json:"autotrain"`
	TrainDays *int     `json:"train_days"`
}

func (w *Web) ai(rw http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		var req aiReq
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(rw, "bad json", http.StatusBadRequest)
			return
		}
		w.cfg.mu.Lock()
		if req.Enabled != nil {
			w.cfg.AIEnabled = *req.Enabled
		}
		if req.Mode == "flag" || req.Mode == "block" {
			w.cfg.AIMode = req.Mode
		}
		if req.Threshold != nil {
			w.cfg.AIThreshold = clamp(*req.Threshold, 0.5, 0.999)
		}
		if req.Learn != nil {
			w.cfg.AILearn = *req.Learn
		}
		if req.AutoTrain != nil {
			w.cfg.AIAutoTrain = *req.AutoTrain
		}
		if req.TrainDays != nil {
			d := *req.TrainDays
			if d < 1 {
				d = 1
			}
			w.cfg.AITrainDays = d
		}
		w.cfg.mu.Unlock()
		w.cfg.Save()
		w.srv.ClearCache()
	}
	writeJSON(rw, w.aiSnapshot())
}

func (w *Web) aiSnapshot() map[string]any {
	var metrics any
	ready := false
	feedback, training, last := 0, false, ""
	if w.srv.AI != nil {
		if m := w.srv.AI.MetaJSON(); len(m) > 0 {
			_ = json.Unmarshal(m, &metrics)
		}
		ready = w.srv.AI.Ready()
		feedback, training, last = w.srv.AI.Status()
	}
	w.cfg.mu.RLock()
	enabled, mode, thr := w.cfg.AIEnabled, w.cfg.AIMode, w.cfg.AIThreshold
	learn, autotrain, days := w.cfg.AILearn, w.cfg.AIAutoTrain, w.cfg.AITrainDays
	w.cfg.mu.RUnlock()
	return map[string]any{
		"ready":       ready,
		"enabled":     enabled,
		"mode":        mode,
		"threshold":   thr,
		"learn":       learn,
		"autotrain":   autotrain,
		"train_days":  days,
		"feedback":    feedback,
		"training":    training,
		"last_train":  last,
		"metrics":     metrics,
	}
}

type aiFeedbackReq struct {
	Domain string `json:"domain"`
	Bad    bool   `json:"bad"`
}

func (w *Web) aiFeedback(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(rw, "POST only", http.StatusMethodNotAllowed)
		return
	}
	if w.srv.AI == nil {
		http.Error(rw, "ai disabled", http.StatusServiceUnavailable)
		return
	}
	var req aiFeedbackReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(rw, "bad json", http.StatusBadRequest)
		return
	}
	d := normDomain(req.Domain)
	if d == "" {
		http.Error(rw, "not a valid domain", http.StatusBadRequest)
		return
	}
	score := w.srv.AI.Learn(d, req.Bad, "teach")
	// A "safe" correction also adds an allow rule so the domain is never blocked
	// again, even by a list; a "bad" correction adds a block rule.
	w.cfg.mu.Lock()
	if req.Bad {
		w.cfg.UserBlock = editList(w.cfg.UserBlock, d, "add")
	} else {
		w.cfg.UserAllow = editList(w.cfg.UserAllow, d, "add")
	}
	w.cfg.mu.Unlock()
	w.cfg.Save()
	w.filter.Reload()
	w.srv.ClearCache()
	writeJSON(rw, map[string]any{"ok": true, "domain": d, "score": score})
}

func (w *Web) aiRetrain(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(rw, "POST only", http.StatusMethodNotAllowed)
		return
	}
	if w.srv.AI == nil {
		http.Error(rw, "ai disabled", http.StatusServiceUnavailable)
		return
	}
	go w.srv.AI.Retrain()
	writeJSON(rw, map[string]any{"ok": true, "started": true})
}

func clamp(v, lo, hi float64) float64 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

// ClearCache drops every cached answer, used after a rule or list change so the
// new rules take effect immediately.
func (s *Server) ClearCache() { s.cache.clear() }

func init() {
	// Guard against an accidental trailing space breaking the embed path.
	if strings.TrimSpace(string(indexHTML)) == "" {
		indexHTML = []byte("<!doctype html><title>Adless</title><p>dashboard asset missing")
	}
}
