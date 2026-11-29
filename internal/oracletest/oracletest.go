// Package oracletest replays the recorded answers of the last Python
// release (3.3.1) for the differential tests. The release is frozen, so
// the recordings under each package's testdata never change; no test
// starts an interpreter. Only test files import it (architecture tests).
package oracletest

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"os"
	"testing"
)

// Header says where the answers of a recording come from.
type Header struct {
	Python   string `json:"python"`
	Source   string `json:"source"`
	Recorder string `json:"recorder"`
}

type entry struct {
	Request string         `json:"request_sha256"`
	Answer  jsontext.Value `json:"answer"`
}

type document struct {
	Oracle Header           `json:"oracle"`
	Cases  map[string]entry `json:"cases"`
}

// Recording is one file of recorded answers.
type Recording struct {
	path string
	doc  document
}

// Open reads the recording at path, relative to the package directory.
func Open(t testing.TB, path string) *Recording {
	t.Helper()
	raw, err := os.ReadFile(path) // #nosec G304 -- a recording under the package's testdata
	if err != nil {
		t.Fatalf("oracletest: %v", err)
	}
	r := &Recording{path: path}
	if err := json.Unmarshal(raw, &r.doc, json.RejectUnknownMembers(true)); err != nil {
		t.Fatalf("oracletest: %s: %v", path, err)
	}
	if r.doc.Oracle.Python == "" || r.doc.Oracle.Source == "" {
		t.Fatalf("oracletest: %s has no Python version or source in its header", path)
	}
	return r
}

// Header returns the header of the recording.
func (r *Recording) Header() Header { return r.doc.Oracle }

// Answer returns the recorded answer of the Python release to request
// under key. The request is everything the answer depends on; its digest
// must be the recorded one, so that a changed test input cannot be
// compared with an answer to another question.
func Answer[A any](t testing.TB, r *Recording, key string, request any) A {
	t.Helper()
	e, ok := r.doc.Cases[key]
	switch {
	case !ok:
		t.Fatalf("oracletest: %s has no answer for %q", r.path, key)
	case e.Request != requestDigest(t, request):
		t.Fatalf("oracletest: %s: the request for %q differs from the recorded one", r.path, key)
	}
	var a A
	if err := json.Unmarshal(e.Answer, &a); err != nil {
		t.Fatalf("oracletest: %s: answer for %q: %v", r.path, key, err)
	}
	return a
}

// requestDigest is the SHA-256 of the deterministic, compact encoding of
// request, as the recordings hold it. Nil maps and slices stay null.
func requestDigest(t testing.TB, request any) string {
	t.Helper()
	out, err := json.Marshal(request, json.Deterministic(true), json.FormatNilMapAsNull(true), json.FormatNilSliceAsNull(true))
	if err != nil {
		t.Fatalf("oracletest: encode: %v", err)
	}
	sum := sha256.Sum256(out)
	return hex.EncodeToString(sum[:])
}
