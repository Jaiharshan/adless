package ai

// online.go adds incremental learning: the server can nudge the model toward a
// single labelled example at runtime, so a user's "this is wrong" / "this is bad"
// correction takes effect immediately, without a full retrain.

// Clone returns a deep copy of the model. Online updates work on a clone and the
// classifier swaps it in atomically, so in-flight scoring never sees a half-
// updated model.
func (m *Model) Clone() *Model {
	w := make([]float32, len(m.W))
	copy(w, m.W)
	return &Model{Bias: m.Bias, W: w, Version: m.Version}
}

// learnStep applies one SGD step toward (domain → label). Returns the score it
// saw before the step, so the caller can stop once the example is on the right
// side of the decision boundary.
func (m *Model) learnStep(domain string, label, lr, l2 float64) float64 {
	d := Normalize(domain)
	if d == "" || len(m.W) != Total {
		return 0
	}
	lex := Lexical(d)
	set := make(map[uint32]struct{}, 48)
	Hashed(d, set)

	z := m.Bias
	for i := 0; i < LexN; i++ {
		z += float64(m.W[i]) * lex[i]
	}
	for idx := range set {
		z += float64(m.W[idx])
	}
	p := sigmoid(z)

	grad := p - label
	m.Bias -= lr * grad
	for i := 0; i < LexN; i++ {
		gi := grad*lex[i] + l2*float64(m.W[i])
		m.W[i] -= float32(lr * gi)
	}
	for idx := range set {
		gi := grad + l2*float64(m.W[idx])
		m.W[idx] -= float32(lr * gi)
	}
	return p
}

// Learn applies bounded SGD steps so a correction moves the score clear of the
// operational decision threshold (not merely across 0.5), while staying gentle
// enough not to wreck the rest of the model — the periodic retrain re-grounds
// everything from the full dataset plus this feedback. label is 1 (bad) or 0
// (good). It returns the final score.
func (m *Model) Learn(domain string, label float64) float64 {
	const lr, l2 = 0.1, 1e-6
	var p float64
	for i := 0; i < 40; i++ {
		p = m.learnStep(domain, label, lr, l2)
		// Stop once the live prediction sits well past any sensible threshold.
		if (label >= 0.5 && p >= 0.995) || (label < 0.5 && p <= 0.02) {
			break
		}
	}
	return m.Score(domain)
}
