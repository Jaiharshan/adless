package ai

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"os"
)

// Model is a logistic-regression classifier over the lexical + hashed features.
// Weights are kept as float32 to halve the file and memory footprint.
type Model struct {
	Bias    float64
	W       []float32 // length == Total
	Version int
}

const magic = "AIM1"

// Score returns the probability [0,1] that a domain is unwanted (ad/tracker/
// malware). It allocates one small set per call and is safe for concurrent use
// because it only reads the model.
func (m *Model) Score(domain string) float64 {
	d := Normalize(domain)
	if d == "" || len(m.W) != Total {
		return 0
	}
	lex := Lexical(d)
	z := m.Bias
	for i := 0; i < LexN; i++ {
		z += float64(m.W[i]) * lex[i]
	}
	ng := make(map[uint32]struct{}, 48)
	Hashed(d, ng)
	for idx := range ng {
		z += float64(m.W[idx])
	}
	return sigmoid(z)
}

func sigmoid(z float64) float64 {
	if z < -35 {
		return 0
	}
	if z > 35 {
		return 1
	}
	return 1 / (1 + math.Exp(-z))
}

// Save writes the model in a compact binary format: magic, version, dims, bias,
// then float32 weights (little-endian).
func (m *Model) Save(path string) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	w := bufio.NewWriter(f)
	if _, err := w.WriteString(magic); err != nil {
		return err
	}
	for _, v := range []uint32{uint32(FeatureVersion), Dim, LexN, uint32(len(m.W))} {
		if err := binary.Write(w, binary.LittleEndian, v); err != nil {
			return err
		}
	}
	if err := binary.Write(w, binary.LittleEndian, m.Bias); err != nil {
		return err
	}
	if err := binary.Write(w, binary.LittleEndian, m.W); err != nil {
		return err
	}
	return w.Flush()
}

// Load reads a model from disk.
func Load(path string) (*Model, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return Read(f)
}

// Read parses a model from any reader (used for the embedded default too).
func Read(r io.Reader) (*Model, error) {
	br := bufio.NewReader(r)
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(br, hdr); err != nil {
		return nil, err
	}
	if string(hdr) != magic {
		return nil, fmt.Errorf("ai: not a model file")
	}
	var ver, dim, lex, n uint32
	for _, p := range []*uint32{&ver, &dim, &lex, &n} {
		if err := binary.Read(br, binary.LittleEndian, p); err != nil {
			return nil, err
		}
	}
	if ver != FeatureVersion || dim != Dim || lex != LexN || n != Total {
		return nil, fmt.Errorf("ai: model feature version mismatch (file v%d dim %d/%d) — retrain", ver, dim, lex)
	}
	m := &Model{W: make([]float32, n), Version: int(ver)}
	if err := binary.Read(br, binary.LittleEndian, &m.Bias); err != nil {
		return nil, err
	}
	if err := binary.Read(br, binary.LittleEndian, m.W); err != nil {
		return nil, err
	}
	return m, nil
}
