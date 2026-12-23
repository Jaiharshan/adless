package main

import (
	_ "embed"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"
)

//go:embed web/index.html
var indexHTML []byte

// Web is the dashboard: a small JSON API plus one embedded HTML page.
type Web struct {
	cfg    *Config
	filter *Filter
	stats  *Stats
	srv    *Server
	mux    *http.ServeMux
}

func NewWeb(cfg *Config, f *Filter, s *Stats, srv *Server) *Web {
	w := &Web{cfg: cfg, filter: f, stats: s, srv: srv, mux: http.NewServeMux()}
	w.mux.HandleFunc("/", w.index)
	w.mux.HandleFunc("/api/state", w.state)
	w.mux.HandleFunc("/api/querylog", w.querylog)
	w.mux.HandleFunc("/api/toggle", w.toggle)
	w.mux.HandleFunc("/api/rules", w.rules)
	w.mux.HandleFunc("/api/lists", w.lists)
	w.mux.HandleFunc("/api/ai", w.ai)
	w.mux.HandleFunc("/api/ai/feedback", w.aiFeedback)
	w.mux.HandleFunc("/api/ai/retrain", w.aiRetrain)
	return w
}

func (w *Web) ServeHTTP(rw http.ResponseWriter, r *http.Request) {
	rw.Header().Set("X-Content-Type-Options", "nosniff")
	w.mux.ServeHTTP(rw, r)
}

func (w *Web) index(rw http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(rw, r)
		return
	}
	rw.Header().Set("Content-Type", "text/html; charset=utf-8")
	rw.Write(indexHTML)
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
func (s *Server) ClearCache() {
	s.cache.Range(func(k, _ any) bool {
		s.cache.Delete(k)
		return true
	})
}

func init() {
	// Guard against an accidental trailing space breaking the embed path.
	if strings.TrimSpace(string(indexHTML)) == "" {
		indexHTML = []byte("<!doctype html><title>Adless</title><p>dashboard asset missing")
	}
}
