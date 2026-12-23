// Command score prints the AI model's score for one or more domains, using the
// model built into the binary. Handy for inspecting the classifier by hand.
package main

import (
	"fmt"
	"os"

	"adless/ai"
)

func main() {
	m, err := ai.DefaultModel()
	if err != nil {
		fmt.Fprintln(os.Stderr, "load model:", err)
		os.Exit(1)
	}
	if len(os.Args) < 2 {
		fmt.Println("usage: score <domain> [domain...]")
		return
	}
	for _, d := range os.Args[1:] {
		fmt.Printf("%6.2f%%  %s\n", m.Score(d)*100, d)
	}
}
