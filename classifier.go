package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"adless/ai"
)

// Classifier is the AI layer: it scores a domain and, guided by the config,
// decides whether to block it, merely flag it, or leave it alone. It never
// overrides the allowlist, and it suppresses a large set of popular sites so a
// confident-but-wrong score can't take down something people actually use.
//
// It also learns: every allow/block/teach decision is recorded as feedback and,
// when online learning is on, nudges the live model immediately; an optional
// scheduler (or the "Retrain now" button) rebuilds the whole model from fresh
// lists plus all accumulated feedback.
type Classifier struct {
	cfg    *Config
	filter *Filter
	dir    string // <data>/ai

	mu     sync.RWMutex
	model  *ai.Model
	benign map[string]struct{}
	meta   json.RawMessage

	fbMu     sync.Mutex
	feedback int    // number of feedback records on disk
	training bool   // a retrain is in progress
	lastT100 string // last retrain outcome (human readable)
}

// NewClassifier loads the model, benign list and metrics, preferring updated
// files in <data>/ai/ and falling back to the versions baked into the binary.
func NewClassifier(cfg *Config, filter *Filter) *Classifier {
	dir := filepath.Join(cfg.DataDir, "ai")
	_ = os.MkdirAll(dir, 0o755)
	c := &Classifier{cfg: cfg, filter: filter, dir: dir, benign: map[string]struct{}{}}

	if m, err := ai.Load(filepath.Join(dir, "model.bin")); err == nil {
		c.model = m
		log.Printf("ai: loaded model from %s", dir)
	} else if m, err := ai.DefaultModel(); err == nil {
		c.model = m
		log.Printf("ai: loaded built-in model")
	} else {
		log.Printf("ai: no usable model (%v) — AI filtering disabled", err)
	}

	if b, err := os.ReadFile(filepath.Join(dir, "benign.txt")); err == nil {
		c.benign = parseBenign(b)
	} else {
		c.benign = parseBenign(ai.DefaultBenign())
	}

	if b, err := os.ReadFile(filepath.Join(dir, "model.meta.json")); err == nil {
		c.meta = b
	} else {
		c.meta = ai.DefaultMeta()
	}

	c.feedback = countLines(c.feedbackPath())
	log.Printf("ai: benign suppression entries: %d, feedback records: %d", len(c.benign), c.feedback)
	return c
}

func parseBenign(data []byte) map[string]struct{} {
	m := map[string]struct{}{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		if d := ai.Normalize(sc.Text()); d != "" {
			m[d] = struct{}{}
		}
	}
	return m
}

func (c *Classifier) feedbackPath() string { return filepath.Join(c.dir, "feedback.jsonl") }

// Ready reports whether a model is loaded.
func (c *Classifier) Ready() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.model != nil
}

// MetaJSON returns the current model metrics as JSON (for the dashboard).
func (c *Classifier) MetaJSON() json.RawMessage {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.meta
}

// Status reports the self-learning state for the dashboard.
func (c *Classifier) Status() (feedback int, training bool, last string) {
	c.fbMu.Lock()
	defer c.fbMu.Unlock()
	return c.feedback, c.training, c.lastT100
}

// suppressed reports whether the domain, or any parent, is on the benign list.
func suppressed(benign map[string]struct{}, host string) bool {
	h := host
	for {
		if _, ok := benign[h]; ok {
			return true
		}
		i := strings.IndexByte(h, '.')
		if i < 0 {
			return false
		}
		h = h[i+1:]
	}
}

// Decide scores a domain and applies the configured policy.
//   - block: the AI is confident and the mode is "block"
//   - flag:  the AI is confident but the mode is "flag" (log only, still resolve)
//   - score: the raw probability, for the log
func (c *Classifier) Decide(name string) (block, flag bool, score float64) {
	c.mu.RLock()
	m := c.model
	benign := c.benign
	c.mu.RUnlock()
	if m == nil {
		return false, false, 0
	}

	c.cfg.mu.RLock()
	enabled := c.cfg.AIEnabled
	mode := c.cfg.AIMode
	thr := c.cfg.AIThreshold
	c.cfg.mu.RUnlock()
	if !enabled {
		return false, false, 0
	}

	h := ai.Normalize(name)
	if c.filter.Allowed(h) || suppressed(benign, h) {
		return false, false, 0
	}
	score = m.Score(h)
	if score < thr {
		return false, false, score
	}
	if mode == "block" {
		return true, false, score
	}
	return false, true, score
}

// Score returns the raw probability for a domain (for the "teach"/inspect UI).
func (c *Classifier) Score(name string) float64 {
	c.mu.RLock()
	m := c.model
	c.mu.RUnlock()
	if m == nil {
		return 0
	}
	return m.Score(name)
}

type fbRecord struct {
	T      int64   `json:"t"`
	Domain string  `json:"domain"`
	Label  float64 `json:"label"`
	Src    string  `json:"src"`
}

// Learn records a feedback decision and, if online learning is on, nudges the
// live model toward it immediately. bad=true means "this is an ad/threat",
// bad=false means "this is safe, stop blocking it". Returns the domain's score
// after learning.
func (c *Classifier) Learn(domain string, bad bool, source string) float64 {
	d := ai.Normalize(domain)
	if d == "" {
		return 0
	}
	label := 0.0
	if bad {
		label = 1
	}
	c.appendFeedback(fbRecord{T: time.Now().UnixMilli(), Domain: d, Label: label, Src: source})

	c.cfg.mu.RLock()
	learn := c.cfg.AILearn
	c.cfg.mu.RUnlock()

	c.mu.RLock()
	m := c.model
	c.mu.RUnlock()
	if m == nil {
		return 0
	}
	if !learn {
		return m.Score(d)
	}

	nm := m.Clone()
	sc := nm.Learn(d, label)
	c.mu.Lock()
	c.model = nm
	c.mu.Unlock()
	if err := nm.Save(filepath.Join(c.dir, "model.bin")); err != nil {
		log.Printf("ai: save learned model: %v", err)
	}
	return sc
}

func (c *Classifier) appendFeedback(r fbRecord) {
	c.fbMu.Lock()
	defer c.fbMu.Unlock()
	f, err := os.OpenFile(c.feedbackPath(), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		log.Printf("ai: feedback open: %v", err)
		return
	}
	defer f.Close()
	b, _ := json.Marshal(r)
	if _, err := f.Write(append(b, '\n')); err != nil {
		log.Printf("ai: feedback write: %v", err)
		return
	}
	c.feedback++
}

// loadFeedback reads the feedback log and returns one labelled example per
// domain (latest decision wins), for folding into a retrain.
func (c *Classifier) loadFeedback() []ai.Example {
	f, err := os.Open(c.feedbackPath())
	if err != nil {
		return nil
	}
	defer f.Close()
	latest := map[string]float64{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		var r fbRecord
		if json.Unmarshal(sc.Bytes(), &r) == nil && r.Domain != "" {
			latest[r.Domain] = r.Label
		}
	}
	out := make([]ai.Example, 0, len(latest))
	for d, l := range latest {
		out = append(out, ai.Example{Domain: d, Label: l})
	}
	return out
}

// Retrain rebuilds the whole model from fresh lists plus all accumulated
// feedback, then swaps it in. It is safe to call from the scheduler or the API;
// only one runs at a time. Heavy (downloads + training) — intended to be rare.
func (c *Classifier) Retrain() error {
	c.fbMu.Lock()
	if c.training {
		c.fbMu.Unlock()
		return nil // already running
	}
	c.training = true
	c.fbMu.Unlock()
	defer func() {
		c.fbMu.Lock()
		c.training = false
		c.fbMu.Unlock()
		debug.FreeOSMemory() // training data is large; hand it back right away
	}()

	extra := c.loadFeedback()
	log.Printf("ai: retrain starting (%d feedback examples) …", len(extra))
	res, err := ai.Train(ai.TrainOptions{
		RawDir:  filepath.Join(c.dir, "data", "raw"),
		Refresh: true, // learn from today's lists, not the first ones ever fetched
		Extra:   extra,
		Log:     func(s string) { log.Printf("ai/train: %s", s) },
	})
	if err != nil {
		c.setLast("retrain failed: " + err.Error())
		log.Printf("ai: retrain failed: %v", err)
		return err
	}

	if err := res.Model.Save(filepath.Join(c.dir, "model.bin")); err != nil {
		return err
	}
	_ = os.WriteFile(filepath.Join(c.dir, "benign.txt"), []byte(strings.Join(res.Benign, "\n")), 0o644)
	mb, _ := json.MarshalIndent(res.Meta, "", "  ")
	_ = os.WriteFile(filepath.Join(c.dir, "model.meta.json"), mb, 0o644)
	_ = ai.WriteLedger(c.dir, res.Ledger)

	benign := map[string]struct{}{}
	for _, d := range res.Benign {
		benign[d] = struct{}{}
	}
	c.mu.Lock()
	c.model = res.Model
	c.benign = benign
	c.meta = mb
	c.mu.Unlock()

	last := "retrained " + res.Meta.TrainedAt + " (AUC " + trimNum(res.Meta.AUC) + ")"
	if len(res.Stale) > 0 {
		last += ", used saved copy of " + strings.Join(res.Stale, ", ")
	}
	c.setLast(last)
	log.Printf("ai: retrain done — AUC %.4f, %d feedback folded in, %s",
		res.Meta.AUC, len(extra), res.Elapsed.Round(time.Millisecond))
	return nil
}

// DueForRetrain reports whether the model is older than the given number of days.
func (c *Classifier) DueForRetrain(days int) bool {
	c.mu.RLock()
	m := c.meta
	c.mu.RUnlock()
	var meta ai.Meta
	if json.Unmarshal(m, &meta) != nil || meta.TrainedAt == "" {
		return true
	}
	t, err := time.Parse(time.RFC3339, meta.TrainedAt)
	if err != nil {
		return true
	}
	return time.Since(t) >= time.Duration(days)*24*time.Hour
}

func (c *Classifier) setLast(s string) {
	c.fbMu.Lock()
	c.lastT100 = s
	c.fbMu.Unlock()
}

func countLines(path string) int {
	f, err := os.Open(path)
	if err != nil {
		return 0
	}
	defer f.Close()
	n := 0
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		if strings.TrimSpace(sc.Text()) != "" {
			n++
		}
	}
	return n
}

func trimNum(f float64) string {
	b, _ := json.Marshal(f)
	return string(b)
}
