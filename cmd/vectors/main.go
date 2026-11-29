// Command vectors writes testdata/vectors.json.
package main

import (
	"encoding/json"
	"os"

	"github.com/frostyhand/spiffe-agent-delegation/internal/vectors"
)

func main() {
	b, err := vectors.Marshal(vectors.Build())
	if err != nil {
		panic(err)
	}
	if err := os.WriteFile("testdata/vectors.json", b, 0o644); err != nil {
		panic(err)
	}
	_ = json.Valid(b)
}
