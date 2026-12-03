package pyjson

import (
	"encoding/json/jsontext"
	"errors"
	"math"
	"testing"
)

// The expected texts are what CPython's json.dumps and repr print.
func TestDump(t *testing.T) {
	t.Parallel()
	doc := jsontext.Value(`{"b":[1,2.50,-0,1E2],"a":"<é>&'"}`)
	for _, c := range []struct {
		o    DumpOptions
		want string
	}{
		{DumpOptions{}, `{"b": [1, 2.5, 0, 100.0], "a": "<\u00e9>&'"}`},
		{DumpOptions{Indent: 2}, "{\n  \"b\": [\n    1,\n    2.5,\n    0,\n    100.0\n  ],\n  \"a\": \"<\\u00e9>&'\"\n}"},
		{DumpOptions{SortKeys: true, Compact: true}, `{"a":"<\u00e9>&'","b":[1,2.5,0,100.0]}`},
		{DumpOptions{SortKeys: true, HTMLSafe: true}, `{"a": "\u003c\u00e9\u003e\u0026\u0027", "b": [1, 2.5, 0, 100.0]}`},
		{DumpOptions{RawNumbers: true, Compact: true}, `{"b":[1,2.50,-0,1E2],"a":"<\u00e9>&'"}`},
		{DumpOptions{Indent: 2, Depth: 1}, "{\n    \"b\": [\n      1,\n      2.5,\n      0,\n      100.0\n    ],\n    \"a\": \"<\\u00e9>&'\"\n  }"},
	} {
		got, err := Dump(doc, c.o)
		if err != nil || got != c.want {
			t.Errorf("Dump(%+v) = %q, %v; want %q", c.o, got, err, c.want)
		}
	}
	if got, _ := Dump(jsontext.Value(`[{},[]]`), DumpOptions{Indent: 2}); got != "[\n  {},\n  []\n]" {
		t.Errorf("empty containers: %q", got)
	}
}

func TestDumpRefuses(t *testing.T) {
	t.Parallel()
	if got, err := Dump(jsontext.Value(`[1e400,-1e400]`), DumpOptions{}); err != nil || got != "[Infinity, -Infinity]" {
		t.Errorf("overflow = %q, %v", got, err)
	}
	if _, err := Dump(jsontext.Value(`[1e400]`), DumpOptions{NoInfinity: true}); !errors.Is(err, ErrEncode) {
		t.Errorf("NoInfinity: %v", err)
	}
	if _, err := Dump(jsontext.Value(`[[]]`), DumpOptions{MaxDepth: 1}); err != nil {
		t.Errorf("MaxDepth 1, depth 1: %v", err)
	}
	if _, err := Dump(jsontext.Value(`[[[]]]`), DumpOptions{MaxDepth: 1}); !errors.Is(err, ErrEncode) {
		t.Errorf("MaxDepth 1, depth 2: %v", err)
	}
	if _, err := Dump(jsontext.Value(`{"a":1,"a":2}`), DumpOptions{}); !errors.Is(err, ErrEncode) {
		t.Errorf("duplicate names: %v", err)
	}
}

func TestFloatRepr(t *testing.T) {
	t.Parallel()
	for f, want := range map[float64]string{
		1e16: "1e+16", 1e15: "1000000000000000.0", 1e-5: "1e-05", 0.0001: "0.0001",
		123: "123.0", 2.5e-300: "2.5e-300", 5e-324: "5e-324", 1e22: "1e+22", 1.5: "1.5",
		0.30000000000000004: "0.30000000000000004", math.MaxFloat64: "1.7976931348623157e+308",
		-1.25e100: "-1.25e+100", 0: "0.0", math.Inf(1): "Infinity", math.Inf(-1): "-Infinity",
	} {
		if got := FloatRepr(f); got != want {
			t.Errorf("FloatRepr(%v) = %q, want %q", f, got, want)
		}
	}
	if got := FloatRepr(math.Copysign(0, -1)); got != "-0.0" {
		t.Errorf("FloatRepr(-0) = %q", got)
	}
	if got := FloatRepr(math.NaN()); got != "NaN" {
		t.Errorf("FloatRepr(NaN) = %q", got)
	}
	for text, want := range map[string]string{"-0": "0", "12345678901234567890123": "12345678901234567890123", "1e-400": "0.0", "-1e-400": "-0.0", "1.0": "1.0"} {
		if got := NumberRepr(text); got != want {
			t.Errorf("NumberRepr(%q) = %q, want %q", text, got, want)
		}
	}
}
