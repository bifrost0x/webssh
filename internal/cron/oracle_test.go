package cron

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/bifrost0x/webssh/internal/fault"
)

// The differential tests compare this package with app/automation_cron.py
// of the Python release: its answers for the cases below are recorded in
// testdata/python_vectors.jsonl.
const (
	vectorsFile = "python_vectors.jsonl"
	// digestAbove is the run count above which an answer keeps a digest
	// of the runs instead of the runs, which keeps the vectors small.
	digestAbove = 16
)

type request struct {
	Op      string `json:"op"`
	Expr    string `json:"expr"`
	Zone    string `json:"zone"`
	After   int64  `json:"after,omitempty"`
	AfterUS int64  `json:"after_us,omitempty"`
	N       int    `json:"n,omitempty"`
}

type answer struct {
	OK     bool    `json:"ok"`
	Error  string  `json:"error,omitempty"`
	Runs   []int64 `json:"runs,omitempty"`
	Count  int     `json:"count,omitempty"`
	Digest string  `json:"digest,omitempty"`
}

type vector struct {
	Req  request `json:"req"`
	Want answer  `json:"want"`
}

// compact replaces long run lists by their count and digest.
func (a answer) compact() answer {
	if len(a.Runs) <= digestAbove {
		return a
	}
	h := sha256.New()
	for _, r := range a.Runs {
		fmt.Fprintf(h, "%d\n", r)
	}
	a.Count, a.Digest, a.Runs = len(a.Runs), hex.EncodeToString(h.Sum(nil)), nil
	return a
}

// goAnswer answers a request with this package.
func goAnswer(req request) answer {
	fail := func(err error, runs []int64) answer {
		return answer{Error: string(fault.CodeOf(err)), Runs: runs}.compact()
	}
	s, err := Parse(req.Expr)
	if err != nil {
		return fail(err, nil)
	}
	loc, err := LoadZone(req.Zone)
	if err != nil {
		return fail(err, nil)
	}
	if req.Op == "parse" {
		return answer{OK: true}
	}
	after := time.Unix(req.After, req.AfterUS*1000)
	var runs []int64
	for range max(req.N, 1) {
		if after, err = s.Next(after, loc); err != nil {
			return fail(err, runs)
		}
		runs = append(runs, after.Unix())
	}
	return answer{OK: true, Runs: runs}.compact()
}

func same(a, b answer) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return bytes.Equal(x, y)
}

func TestPythonVectors(t *testing.T) {
	t.Parallel()
	cs := cases()
	vs := readVectors(t)
	if len(vs) != len(cs) {
		t.Fatalf("%d recorded vectors for %d cases", len(vs), len(cs))
	}
	for i, v := range vs {
		if v.Req != cs[i] {
			t.Fatalf("vector %d is %+v, case is %+v", i, v.Req, cs[i])
		}
		if got := goAnswer(v.Req); !same(got, v.Want) {
			t.Errorf("%+v:\n go     %+v\n python %+v", v.Req, got, v.Want)
		}
	}
}

func readVectors(t testing.TB) []vector {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", vectorsFile))
	if err != nil {
		t.Fatal(err)
	}
	var out []vector
	for line := range bytes.Lines(data) {
		var v vector
		if err := json.Unmarshal(line, &v); err != nil {
			t.Fatal(err)
		}
		out = append(out, v)
	}
	return out
}
