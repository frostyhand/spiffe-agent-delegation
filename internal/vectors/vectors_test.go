package vectors

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"

	f "github.com/frostyhand/spiffe-agent-delegation/internal/fixture"
)

// Every freshly built case must produce exactly the outcome written by hand.
func TestVectorsMatchExpectations(t *testing.T) {
	for _, v := range Build() {
		if !reflect.DeepEqual(v.Got, v.Want) {
			t.Errorf("%s:\n got  %+v\n want %+v", v.Name, v.Got, v.Want)
		}
		if v.Kind == "exchange" && v.Want.OK && v.Issued == "" {
			t.Errorf("%s: no token issued", v.Name)
		}
	}
}

// The published file replays: each committed request or token gives the
// committed outcome, and each issued Txn-Token is reproduced byte for byte.
func TestPublishedVectorsReplay(t *testing.T) {
	b, err := os.ReadFile("../../testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Vectors []*Vector `json:"vectors"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Vectors) != len(Build()) {
		t.Fatalf("file has %d vectors, code builds %d: run go run ./cmd/vectors", len(doc.Vectors), len(Build()))
	}
	s := f.Service()
	for _, v := range doc.Vectors {
		committed := v.Issued
		v.Issued = ""
		run(s, v)
		if !reflect.DeepEqual(v.Got, v.Want) {
			t.Errorf("%s:\n got  %+v\n want %+v", v.Name, v.Got, v.Want)
		}
		if v.Issued != committed {
			t.Errorf("%s: issued token differs from the published one", v.Name)
		}
	}
}
