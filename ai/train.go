package ai

// train.go holds the full training pipeline so that both the command-line
// trainer and the server's in-process self-learning scheduler build the model
// the exact same way. It downloads a benign top-sites list (Tranco) for negative
// examples and HaGeZi blocklists for positive examples, folds in any extra
// labelled examples (user feedback), trains a logistic regression with AdaGrad,
// evaluates on a held-out split, and returns the model plus its metrics.

import (
	"archive/zip"
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"math"
	"math/rand"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Source is one downloadable dataset.
type Source struct{ Name, URL, File string }

// BenignSource is the negative-examples dataset (popular, legitimate sites).
var BenignSource = Source{"Tranco Top-1M (benign)", "https://tranco-list.eu/top-1m.csv.zip", "tranco-top1m.csv.zip"}

// PositiveSources are the bad-examples datasets (ads, trackers, malware).
var PositiveSources = []Source{
	{"HaGeZi Multi PRO", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.txt", "hagezi-pro.txt"},
	{"HaGeZi Threat Intel Medium", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/tif.medium.txt", "hagezi-tif-medium.txt"},
}

// Example is a labelled domain (Label 1 = bad, 0 = good) used to fold user
// feedback into a retrain.
type Example struct {
	Domain string
	Label  float64
}

// Point is one decision-threshold's held-out metrics.
type Point struct {
	Thr       float64 `json:"threshold"`
	Acc       float64 `json:"accuracy"`
	Precision float64 `json:"precision"`
	Recall    float64 `json:"recall"`
	F1        float64 `json:"f1"`
	FPR       float64 `json:"false_positive_rate"`
}

// Meta is the human-readable summary written beside the model for the dashboard.
type Meta struct {
	FeatureVersion int     `json:"feature_version"`
	TrainedAt      string  `json:"trained_at"`
	TrainN         int     `json:"train_n"`
	TestN          int     `json:"test_n"`
	Positives      int     `json:"positives"`
	Negatives      int     `json:"negatives"`
	Feedback       int     `json:"feedback"`
	AUC            float64 `json:"auc"`
	Recommended    float64 `json:"recommended_threshold"`
	BenignListSize int     `json:"benign_list_size"`
	Points         []Point `json:"points"`
}

// LedgerRow is one download record for DOWNLOADS.md.
type LedgerRow struct{ Name, URL, Size, Path, SHA string }

// TrainOptions configures a training run.
type TrainOptions struct {
	RawDir  string       // where datasets are cached/downloaded
	Refresh bool         // download again even when a cached copy exists
	PosCap  int          // max positive examples (0 → 250000)
	NegCap  int          // max negative examples (0 → 250000)
	Epochs  int          // training passes (0 → 6)
	L2      float64      // L2 regularisation (0 → 1e-6)
	Seed    int64        // shuffle/split seed (0 → 1)
	Extra   []Example    // user feedback folded into the dataset
	Client  *http.Client // HTTP client (nil → 5-minute timeout)
	Log     func(string) // optional progress callback
	BenignN int          // size of the never-block suppression list (0 → 120000)
}

// TrainResult is everything a run produces; the caller decides where to save it.
type TrainResult struct {
	Model   *Model
	Meta    Meta
	Benign  []string
	Ledger  []LedgerRow
	Elapsed time.Duration
	Stale   []string // sources that could not be refreshed, so the cached copy was used
}

func (o TrainOptions) logf(format string, a ...any) {
	if o.Log != nil {
		o.Log(fmt.Sprintf(format, a...))
	}
}

// Train runs the whole pipeline and returns the trained model and its metrics.
func Train(opt TrainOptions) (*TrainResult, error) {
	if opt.RawDir == "" {
		opt.RawDir = "ai/data/raw"
	}
	if opt.PosCap == 0 {
		opt.PosCap = 250000
	}
	if opt.NegCap == 0 {
		opt.NegCap = 250000
	}
	if opt.Epochs == 0 {
		opt.Epochs = 6
	}
	if opt.L2 == 0 {
		opt.L2 = 1e-6
	}
	if opt.Seed == 0 {
		opt.Seed = 1
	}
	if opt.BenignN == 0 {
		opt.BenignN = 120000
	}
	if opt.Client == nil {
		opt.Client = &http.Client{Timeout: 5 * time.Minute}
	}
	if err := os.MkdirAll(opt.RawDir, 0o755); err != nil {
		return nil, err
	}

	var ledger []LedgerRow
	var stale []string
	get := func(s Source) (string, error) {
		dest, old, err := opt.dataset(s)
		if err != nil {
			return "", err
		}
		if old {
			stale = append(stale, s.Name)
		}
		sum, size := sha256File(dest)
		ledger = append(ledger, LedgerRow{s.Name, s.URL, human(size), filepath.ToSlash(dest), sum})
		return dest, nil
	}

	negFile, err := get(BenignSource)
	if err != nil {
		return nil, err
	}
	posFiles := make([]string, len(PositiveSources))
	for i, s := range PositiveSources {
		if posFiles[i], err = get(s); err != nil {
			return nil, err
		}
	}

	// ---- build labelled dataset ----
	posSet := map[string]struct{}{}
	for _, f := range posFiles {
		if err := readAdblock(f, posSet); err != nil {
			return nil, err
		}
	}
	// Fold in user feedback marked "bad".
	fbPos, fbNeg := map[string]struct{}{}, map[string]struct{}{}
	for _, e := range opt.Extra {
		d := clean(e.Domain)
		if d == "" {
			continue
		}
		if e.Label >= 0.5 {
			fbPos[d] = struct{}{}
			posSet[d] = struct{}{}
		} else {
			fbNeg[d] = struct{}{}
		}
	}
	opt.logf("positive domains: %d (+%d feedback)", len(posSet), len(fbPos))

	negDomains, err := readTranco(negFile, opt.NegCap+50000)
	if err != nil {
		return nil, err
	}
	opt.logf("benign domains read: %d", len(negDomains))

	rng := rand.New(rand.NewSource(opt.Seed))
	pos := keys(posSet)
	shuffle(rng, pos)
	if len(pos) > opt.PosCap {
		pos = pos[:opt.PosCap]
	}
	neg := make([]string, 0, opt.NegCap)
	for _, d := range negDomains {
		if _, bad := posSet[d]; bad {
			continue // a "top site" that's actually blocklisted — skip, don't mislabel
		}
		neg = append(neg, d)
		if len(neg) >= opt.NegCap {
			break
		}
	}
	// Fold in user feedback marked "good" (false positives to correct).
	for d := range fbNeg {
		if _, bad := posSet[d]; bad {
			continue
		}
		neg = append(neg, d)
	}
	opt.logf("dataset: %d positive, %d negative", len(pos), len(neg))

	type ex struct {
		ng  []uint32
		lex [LexN]float32
		y   float32
	}
	build := func(d string, y float32) ex {
		lf := Lexical(d)
		var lex [LexN]float32
		for i, v := range lf {
			lex[i] = float32(v)
		}
		set := make(map[uint32]struct{}, 48)
		Hashed(d, set)
		ng := make([]uint32, 0, len(set))
		for k := range set {
			ng = append(ng, k)
		}
		return ex{ng: ng, lex: lex, y: y}
	}
	data := make([]ex, 0, len(pos)+len(neg))
	for _, d := range pos {
		data = append(data, build(d, 1))
	}
	for _, d := range neg {
		data = append(data, build(d, 0))
	}
	shuffleEx := func(a []ex) { rng.Shuffle(len(a), func(i, j int) { a[i], a[j] = a[j], a[i] }) }
	shuffleEx(data)
	cut := len(data) * 85 / 100
	train, test := data[:cut], data[cut:]
	opt.logf("train %d / test %d, features=%d", len(train), len(test), Total)

	// ---- train (logistic regression, AdaGrad) ----
	w := make([]float64, Total)
	g2 := make([]float64, Total)
	bias, biasG2 := 0.0, 0.0
	const lr, eps = 0.3, 1e-8
	score := func(e ex) float64 {
		z := bias
		for i := 0; i < LexN; i++ {
			z += w[i] * float64(e.lex[i])
		}
		for _, idx := range e.ng {
			z += w[idx]
		}
		return sigmoid(z)
	}
	start := time.Now()
	for epoch := 1; epoch <= opt.Epochs; epoch++ {
		shuffleEx(train)
		loss := 0.0
		for _, e := range train {
			p := score(e)
			y := float64(e.y)
			loss += -(y*math.Log(p+1e-12) + (1-y)*math.Log(1-p+1e-12))
			grad := p - y
			biasG2 += grad * grad
			bias -= lr * grad / (math.Sqrt(biasG2) + eps)
			for i := 0; i < LexN; i++ {
				gi := grad*float64(e.lex[i]) + opt.L2*w[i]
				g2[i] += gi * gi
				w[i] -= lr * gi / (math.Sqrt(g2[i]) + eps)
			}
			for _, idx := range e.ng {
				gi := grad + opt.L2*w[idx]
				g2[idx] += gi * gi
				w[idx] -= lr * gi / (math.Sqrt(g2[idx]) + eps)
			}
		}
		opt.logf("epoch %d/%d  avg-loss %.4f", epoch, opt.Epochs, loss/float64(len(train)))
	}
	elapsed := time.Since(start)

	// ---- evaluate ----
	scores := make([]float64, len(test))
	labels := make([]float64, len(test))
	for i, e := range test {
		scores[i] = score(e)
		labels[i] = float64(e.y)
	}
	theAUC := auc(scores, labels)
	var points []Point
	recommended := 0.99
	for _, thr := range []float64{0.5, 0.9, 0.95, 0.97, 0.98, 0.99, 0.995} {
		points = append(points, metricsAt(scores, labels, thr))
	}
	for _, thr := range []float64{0.9, 0.95, 0.97, 0.98, 0.99, 0.995} {
		if metricsAt(scores, labels, thr).FPR <= 0.005 {
			recommended = thr
			break
		}
	}

	m := &Model{Bias: bias, W: make([]float32, Total), Version: FeatureVersion}
	for i, v := range w {
		m.W[i] = float32(v)
	}

	benignTop := negDomains
	if len(benignTop) > opt.BenignN {
		benignTop = benignTop[:opt.BenignN]
	}

	meta := Meta{
		FeatureVersion: FeatureVersion,
		TrainedAt:      time.Now().Format(time.RFC3339),
		TrainN:         len(train),
		TestN:          len(test),
		Positives:      len(pos),
		Negatives:      len(neg),
		Feedback:       len(opt.Extra),
		AUC:            round4(theAUC),
		Recommended:    recommended,
		BenignListSize: len(benignTop),
		Points:         points,
	}
	return &TrainResult{Model: m, Meta: meta, Benign: benignTop, Ledger: ledger, Elapsed: elapsed, Stale: stale}, nil
}

// WriteLedger writes DOWNLOADS.md into dir from a run's ledger rows.
func WriteLedger(dir string, rows []LedgerRow) error {
	var b strings.Builder
	b.WriteString("# Adless — download ledger\n\n")
	b.WriteString("Every external file the AI pipeline fetched, newest run below. Raw data lives in `data/raw/` beside this file.\n\n")
	b.WriteString(fmt.Sprintf("_Last run: %s_\n\n", time.Now().Format("2006-01-02 15:04 MST")))
	b.WriteString("| Dataset | URL | Size | Saved to | SHA-256 (first 16) |\n")
	b.WriteString("|---|---|---|---|---|\n")
	for _, r := range rows {
		sha := r.SHA
		if len(sha) > 16 {
			sha = sha[:16]
		}
		b.WriteString(fmt.Sprintf("| %s | `%s` | %s | %s | `%s` |\n", r.Name, r.URL, r.Size, r.Path, sha))
	}
	return os.WriteFile(filepath.Join(dir, "DOWNLOADS.md"), []byte(b.String()), 0o644)
}

// ---- data readers ----

func readAdblock(path string, out map[string]struct{}) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '!' || line[0] == '#' || strings.HasPrefix(line, "@@") {
			continue
		}
		if strings.HasPrefix(line, "||") {
			line = line[2:]
			if i := strings.IndexAny(line, "^/$*?"); i >= 0 {
				line = line[:i]
			}
			if d := clean(line); d != "" {
				out[d] = struct{}{}
			}
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && (fields[0] == "0.0.0.0" || fields[0] == "127.0.0.1") {
			if d := clean(fields[1]); d != "" {
				out[d] = struct{}{}
			}
		}
	}
	return sc.Err()
}

func readTranco(zipPath string, max int) ([]string, error) {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return nil, fmt.Errorf("open tranco zip: %w", err)
	}
	defer zr.Close()
	var csv *zip.File
	for _, f := range zr.File {
		if strings.HasSuffix(f.Name, ".csv") {
			csv = f
			break
		}
	}
	if csv == nil {
		return nil, fmt.Errorf("no csv inside tranco zip")
	}
	rc, err := csv.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	out := make([]string, 0, max)
	sc := bufio.NewScanner(rc)
	for sc.Scan() && len(out) < max {
		line := sc.Text()
		if i := strings.IndexByte(line, ','); i >= 0 {
			if d := clean(line[i+1:]); d != "" {
				out = append(out, d)
			}
		}
	}
	return out, sc.Err()
}

func clean(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimPrefix(s, "*.")
	s = strings.TrimSuffix(s, ".")
	if s == "" || len(s) > 253 || !strings.Contains(s, ".") {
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

// ---- metrics ----

func metricsAt(scores, labels []float64, thr float64) Point {
	var tp, fp, tn, fn int
	for i, s := range scores {
		pred := s >= thr
		switch {
		case pred && labels[i] == 1:
			tp++
		case pred && labels[i] == 0:
			fp++
		case !pred && labels[i] == 0:
			tn++
		default:
			fn++
		}
	}
	prec, rec := safeDiv(tp, tp+fp), safeDiv(tp, tp+fn)
	f1 := 0.0
	if prec+rec > 0 {
		f1 = 2 * prec * rec / (prec + rec)
	}
	return Point{
		Thr: thr, Acc: round4(safeDiv(tp+tn, tp+tn+fp+fn)),
		Precision: round4(prec), Recall: round4(rec), F1: round4(f1), FPR: round4(safeDiv(fp, fp+tn)),
	}
}

func auc(scores, labels []float64) float64 {
	type pair struct{ s, y float64 }
	ps := make([]pair, len(scores))
	for i := range scores {
		ps[i] = pair{scores[i], labels[i]}
	}
	sort.Slice(ps, func(i, j int) bool { return ps[i].s < ps[j].s })
	var rankSum, pos, neg float64
	i := 0
	for i < len(ps) {
		j := i
		for j < len(ps) && ps[j].s == ps[i].s {
			j++
		}
		avgRank := float64(i+j+1) / 2
		for k := i; k < j; k++ {
			if ps[k].y == 1 {
				rankSum += avgRank
			}
		}
		i = j
	}
	for _, p := range ps {
		if p.y == 1 {
			pos++
		} else {
			neg++
		}
	}
	if pos == 0 || neg == 0 {
		return 0
	}
	return (rankSum - pos*(pos+1)/2) / (pos * neg)
}

func round4(f float64) float64 { return math.Round(f*1e4) / 1e4 }
func safeDiv(a, b int) float64 {
	if b == 0 {
		return 0
	}
	return float64(a) / float64(b)
}

// ---- helpers ----

// minDomains is the least a real dataset holds. Anything smaller is an error page
// or a cut-off file, and must not replace a good copy.
const minDomains = 1000

// dataset returns the path of a source's file, downloading it when it is missing or
// a refresh is asked for. If a refresh fails, the cached copy is used and stale is true.
func (o TrainOptions) dataset(s Source) (path string, stale bool, err error) {
	path = filepath.Join(o.RawDir, s.File)
	fi, statErr := os.Stat(path)
	cached := statErr == nil && fi.Size() > 0
	if cached && !o.Refresh {
		o.logf("have %s (%s)", s.Name, human(fi.Size()))
		return path, false, nil
	}
	o.logf("downloading %s …", s.Name)
	fresh := path + ".new"
	defer os.Remove(fresh)
	if err = download(o.Client, s.URL, fresh); err == nil {
		err = checkDataset(fresh, s.File)
	}
	if err == nil {
		err = os.Rename(fresh, path)
	}
	if err != nil {
		if cached {
			o.logf("could not refresh %s (%v), using the saved copy", s.Name, err)
			return path, true, nil
		}
		return "", false, fmt.Errorf("download %s: %w", s.Name, err)
	}
	return path, false, nil
}

// checkDataset reports an error unless the file parses into enough domains.
func checkDataset(path, name string) error {
	n := 0
	if strings.HasSuffix(name, ".zip") {
		list, err := readTranco(path, minDomains)
		if err != nil {
			return err
		}
		n = len(list)
	} else {
		set := map[string]struct{}{}
		if err := readAdblock(path, set); err != nil {
			return err
		}
		n = len(set)
	}
	if n < minDomains {
		return fmt.Errorf("only %d domains in the file", n)
	}
	return nil
}

func download(client *http.Client, url, dest string) error {
	resp, err := client.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("http %d", resp.StatusCode)
	}
	tmp := dest + ".tmp"
	out, err := os.Create(tmp)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, resp.Body); err != nil {
		out.Close()
		return err
	}
	out.Close()
	return os.Rename(tmp, dest)
}

func sha256File(path string) (string, int64) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0
	}
	defer f.Close()
	h := sha256.New()
	n, _ := io.Copy(h, f)
	return hex.EncodeToString(h.Sum(nil)), n
}

func keys(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func shuffle(rng *rand.Rand, a []string) {
	rng.Shuffle(len(a), func(i, j int) { a[i], a[j] = a[j], a[i] })
}

func human(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KB", float64(n)/(1<<10))
	default:
		return fmt.Sprintf("%d B", n)
	}
}
