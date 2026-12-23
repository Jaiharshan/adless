package ai

import (
	"bytes"
	_ "embed"
)

// The trained model, benign suppression list and metrics are compiled into the
// binary so Adless ships ready to classify with nothing extra to deploy.

//go:embed models/model.bin
var defaultModel []byte

//go:embed models/benign.txt
var defaultBenign []byte

//go:embed models/model.meta.json
var defaultMeta []byte

// DefaultModel returns the embedded model.
func DefaultModel() (*Model, error) { return Read(bytes.NewReader(defaultModel)) }

// DefaultBenign returns the embedded benign suppression list (newline-separated).
func DefaultBenign() []byte { return defaultBenign }

// DefaultMeta returns the embedded training-metrics JSON.
func DefaultMeta() []byte { return defaultMeta }
