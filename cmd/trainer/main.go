// Command trainer builds Adless's domain-classifier model and writes it where
// the server embeds it. The training pipeline itself lives in package ai (so the
// running server can retrain in-process); this is just the command-line front end.
//
// Every download is recorded in ai/DOWNLOADS.md with its URL, size and SHA-256.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"

	"adless/ai"
)

func main() {
	rawDir := flag.String("raw", "ai/data/raw", "where downloaded datasets are stored")
	outDir := flag.String("out", "ai/models", "where the model is written")
	ledgerDir := flag.String("ledger", "ai", "where DOWNLOADS.md is written")
	refresh := flag.Bool("refresh", false, "download the datasets again even if they are already saved")
	posCap := flag.Int("pos", 250000, "max positive (bad) examples")
	negCap := flag.Int("neg", 250000, "max negative (benign) examples")
	epochs := flag.Int("epochs", 6, "training passes")
	l2 := flag.Float64("l2", 1e-6, "L2 regularization")
	seed := flag.Int64("seed", 1, "shuffle/split seed")
	flag.Parse()

	if err := os.MkdirAll(*outDir, 0o755); err != nil {
		log.Fatal(err)
	}

	res, err := ai.Train(ai.TrainOptions{
		RawDir:  *rawDir,
		Refresh: *refresh,
		PosCap:  *posCap,
		NegCap:  *negCap,
		Epochs:  *epochs,
		L2:      *l2,
		Seed:    *seed,
		Log:     func(s string) { log.Println(s) },
	})
	if err != nil {
		log.Fatalf("train: %v", err)
	}

	for _, p := range res.Meta.Points {
		fmt.Printf("thr %.3f | acc %.4f  precision %.4f  recall %.4f  F1 %.4f  false-positive-rate %.4f\n",
			p.Thr, p.Acc, p.Precision, p.Recall, p.F1, p.FPR)
	}
	fmt.Printf("AUC: %.4f   recommended threshold: %.3f   (trained in %s)\n",
		res.Meta.AUC, res.Meta.Recommended, res.Elapsed.Round(1e6))

	modelPath := filepath.Join(*outDir, "model.bin")
	if err := res.Model.Save(modelPath); err != nil {
		log.Fatalf("save model: %v", err)
	}
	fi, _ := os.Stat(modelPath)
	fmt.Printf("saved model -> %s (%.1f KB)\n", modelPath, float64(fi.Size())/1024)

	benignPath := filepath.Join(*outDir, "benign.txt")
	if err := os.WriteFile(benignPath, []byte(join(res.Benign)), 0o644); err != nil {
		log.Fatalf("save benign: %v", err)
	}
	fmt.Printf("saved benign suppression list -> %s (%d domains)\n", benignPath, len(res.Benign))

	mb, _ := json.MarshalIndent(res.Meta, "", "  ")
	_ = os.WriteFile(filepath.Join(*outDir, "model.meta.json"), mb, 0o644)

	if err := ai.WriteLedger(*ledgerDir, res.Ledger); err != nil {
		log.Printf("ledger: %v", err)
	}
}

func join(a []string) string {
	s := ""
	for i, x := range a {
		if i > 0 {
			s += "\n"
		}
		s += x
	}
	return s
}
