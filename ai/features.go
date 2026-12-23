// Package ai is Adless's on-device domain classifier. It turns a domain name
// into a feature vector and scores it with a logistic-regression model, so the
// server can catch ad/tracker/malware domains that are not on any blocklist yet.
//
// The exact same feature code runs in training and at serving time, so a model
// trained here scores identically inside the DNS server. No external ML runtime
// is needed: inference is a hashed-feature dot product, microseconds per domain.
package ai

import (
	"hash/fnv"
	"math"
	"strings"
)

// Feature layout. Changing any of these is a new FeatureVersion and needs a
// retrain; the model file records the version and the server refuses a mismatch.
const (
	FeatureVersion = 1
	Dim            = 1 << 17 // hashed n-gram buckets (131072)
	LexN           = 12      // dense lexical features
	Total          = LexN + Dim
	ngramMin       = 3
	ngramMax       = 5
)

// Normalize lowercases a domain and strips a trailing dot.
func Normalize(domain string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
}

// Lexical returns the dense, human-meaningful features of a domain: things like
// length, how many digits, entropy and label structure — the signals that tell
// algorithmically-generated or sketchy domains apart from ordinary ones.
func Lexical(d string) [LexN]float64 {
	var f [LexN]float64
	if d == "" {
		return f
	}
	labels := strings.Split(d, ".")
	longest, digits, hyphens, vowels, letters := 0, 0, 0, 0, 0
	var counts [256]int
	for i := 0; i < len(d); i++ {
		c := d[i]
		counts[c]++
		switch {
		case c >= '0' && c <= '9':
			digits++
		case c == '-':
			hyphens++
		case c >= 'a' && c <= 'z':
			letters++
			switch c {
			case 'a', 'e', 'i', 'o', 'u':
				vowels++
			}
		}
	}
	for _, l := range labels {
		if len(l) > longest {
			longest = len(l)
		}
	}
	n := float64(len(d))
	tld := labels[len(labels)-1]

	f[0] = n / 40
	f[1] = float64(len(labels)) / 6
	f[2] = float64(longest) / 20
	f[3] = float64(digits) / n
	f[4] = float64(hyphens) / n
	f[5] = shannon(counts[:], len(d)) / 5
	if letters > 0 {
		f[6] = float64(vowels) / float64(letters)
	}
	f[7] = b2f(digits > 0)
	f[8] = float64(unique(counts[:])) / n
	f[9] = float64(len(tld)) / 8
	f[10] = b2f(hasDigitLetterMix(d))
	f[11] = 1 // bias term folded into lexical weights
	return f
}

// Hashed returns the set of hashed n-gram feature indices for a domain, each in
// the range [LexN, Total). Presence is binary (deduplicated), which is robust for
// short strings like domains.
func Hashed(d string, out map[uint32]struct{}) {
	for n := ngramMin; n <= ngramMax; n++ {
		if len(d) < n {
			continue
		}
		for i := 0; i+n <= len(d); i++ {
			h := fnvHash(d[i:i+n]) % Dim
			out[uint32(LexN)+h] = struct{}{}
		}
	}
}

func shannon(counts []int, total int) float64 {
	if total == 0 {
		return 0
	}
	h := 0.0
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / float64(total)
		h -= p * math.Log2(p)
	}
	return h
}

func unique(counts []int) int {
	u := 0
	for _, c := range counts {
		if c > 0 {
			u++
		}
	}
	return u
}

func hasDigitLetterMix(d string) bool {
	for i := 1; i < len(d); i++ {
		a, b := d[i-1], d[i]
		if (isDigit(a) && isAlpha(b)) || (isAlpha(a) && isDigit(b)) {
			return true
		}
	}
	return false
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }
func isAlpha(c byte) bool { return c >= 'a' && c <= 'z' }

func b2f(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

func fnvHash(s string) uint32 {
	h := fnv.New32a()
	h.Write([]byte(s))
	return h.Sum32()
}
