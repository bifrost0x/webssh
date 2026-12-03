package pyjson

import (
	"encoding/json/jsontext"
	"errors"
	"math"
	"slices"
	"strconv"
	"strings"
)

// ErrEncode marks a value Dump cannot write with the given options: a
// float that overflows under NoInfinity, nesting beyond MaxDepth, or a
// value that is not valid JSON.
var ErrEncode = errors.New("pyjson: value cannot be encoded")

// DumpOptions are the json.dumps arguments of the Python release, and
// the few ways WebSSH writes such text on its own. The zero value is
// json.dumps(v) with its defaults: ensure_ascii, the separators ", " and
// ": ", members in document order.
type DumpOptions struct {
	// Indent is indent=n: one item per line, n spaces per level, and ","
	// as item separator.
	Indent int
	// Compact is separators=(",", ":").
	Compact bool
	// SortKeys is sort_keys=True: member names by code point.
	SortKeys bool
	// HTMLSafe also writes <, >, & and ' as \u escapes, as the Jinja
	// filter tojson does.
	HTMLSafe bool
	// RawNumbers keeps number texts as stored instead of writing them as
	// Python prints the int or float json.loads makes of them.
	RawNumbers bool
	// NoInfinity is allow_nan=False: a float that overflows is an error
	// instead of Infinity.
	NoInfinity bool
	// MaxDepth, when positive, refuses values nested deeper; the outer
	// value is at depth 0.
	MaxDepth int
	// Depth is the nesting depth at which v sits in an indented
	// document: its inner lines are indented from there.
	Depth int
}

// Dump writes v as json.dumps(v) with the options. v must be strict JSON
// (Load output or built by this package).
func Dump(v jsontext.Value, o DumpOptions) (string, error) {
	var b strings.Builder
	if err := o.write(&b, v, o.Depth); err != nil {
		return "", err
	}
	return b.String(), nil
}

func (o DumpOptions) write(b *strings.Builder, v jsontext.Value, depth int) error {
	if o.MaxDepth > 0 && depth-o.Depth > o.MaxDepth {
		return ErrEncode
	}
	switch v.Kind() {
	case 'n', 't', 'f':
		b.Write(v)
	case '"':
		s, ok := unquote(v)
		if !ok {
			return ErrEncode
		}
		b.WriteString(quote(s, o.HTMLSafe))
	case '0':
		if o.RawNumbers {
			b.Write(v)
			return nil
		}
		text := NumberRepr(string(v))
		if o.NoInfinity && strings.HasSuffix(text, "Infinity") {
			return ErrEncode
		}
		b.WriteString(text)
	case '[':
		items, ok := Items(v)
		if !ok {
			return ErrEncode
		}
		if len(items) == 0 {
			b.WriteString("[]")
			return nil
		}
		b.WriteByte('[')
		for i, item := range items {
			o.separate(b, i, depth+1)
			if err := o.write(b, item, depth+1); err != nil {
				return err
			}
		}
		o.closeLine(b, depth)
		b.WriteByte(']')
	case '{':
		members, ok := Members(v)
		if !ok {
			return ErrEncode
		}
		if len(members) == 0 {
			b.WriteString("{}")
			return nil
		}
		if o.SortKeys {
			// UTF-8 byte order is code point order.
			slices.SortStableFunc(members, func(x, y Member) int { return strings.Compare(x.Name, y.Name) })
		}
		b.WriteByte('{')
		for i, m := range members {
			o.separate(b, i, depth+1)
			b.WriteString(quote(m.Name, o.HTMLSafe))
			if o.Compact {
				b.WriteByte(':')
			} else {
				b.WriteString(": ")
			}
			if err := o.write(b, m.Value, depth+1); err != nil {
				return err
			}
		}
		o.closeLine(b, depth)
		b.WriteByte('}')
	default:
		return ErrEncode
	}
	return nil
}

func (o DumpOptions) separate(b *strings.Builder, i, depth int) {
	switch {
	case o.Indent > 0:
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteByte('\n')
		b.WriteString(strings.Repeat(" ", o.Indent*depth))
	case i == 0:
	case o.Compact:
		b.WriteByte(',')
	default:
		b.WriteString(", ")
	}
}

func (o DumpOptions) closeLine(b *strings.Builder, depth int) {
	if o.Indent > 0 {
		b.WriteByte('\n')
		b.WriteString(strings.Repeat(" ", o.Indent*depth))
	}
}

// NumberRepr is the text json.dumps writes for a JSON number text after
// json.loads: an integer in its decimal form ("-0" is 0), a float as
// repr, Infinity or -Infinity for one that overflows. text must be a
// valid JSON number.
func NumberRepr(text string) string {
	if !strings.ContainsAny(text, ".eE") {
		if strings.TrimLeft(text, "-0") == "" {
			return "0"
		}
		return text
	}
	f, _ := strconv.ParseFloat(text, 64) // a range error comes with ±Inf
	return FloatRepr(f)
}

func unquote(v jsontext.Value) (string, bool) {
	dec := jsontext.NewDecoder(strings.NewReader(string(v)))
	tok, err := dec.ReadToken()
	if err != nil || tok.Kind() != '"' {
		return "", false
	}
	return tok.String(), true
}

// FloatRepr is repr() of a Python float as json.dumps writes it: the
// shortest digits that round-trip, positional for decimal exponents from
// -4 to 15 with at least one fractional digit, otherwise in exponent form
// with at least two exponent digits; NaN, Infinity and -Infinity for the
// special values.
func FloatRepr(f float64) string {
	switch {
	case math.IsNaN(f):
		return "NaN"
	case math.IsInf(f, 1):
		return "Infinity"
	case math.IsInf(f, -1):
		return "-Infinity"
	}
	e := strconv.FormatFloat(f, 'e', -1, 64) // [-]d[.ddd]e±XX
	sign := ""
	if e[0] == '-' {
		sign, e = "-", e[1:]
	}
	mantissa, expText, _ := strings.Cut(e, "e")
	exp, _ := strconv.Atoi(expText)
	if exp < -4 || exp >= 16 {
		return sign + e
	}
	digits := strings.Replace(mantissa, ".", "", 1)
	switch point := exp + 1; {
	case point <= 0:
		return sign + "0." + strings.Repeat("0", -point) + digits
	case point >= len(digits):
		return sign + digits + strings.Repeat("0", point-len(digits)) + ".0"
	default:
		return sign + digits[:point] + "." + digits[point:]
	}
}
