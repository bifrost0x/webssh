package commands

import (
	"strings"

	"github.com/bifrost0x/webssh/internal/pystr"
)

// lineKind says what a line of a step is to the shell.
type lineKind int

const (
	// lineCommand starts a command (or is blank or a comment).
	lineCommand lineKind = iota
	// lineContinued goes on with the line before it, after a backslash
	// at its end. A line inside quotes left open counts as lineCommand,
	// as in Python.
	lineContinued
	// lineDocument is the body or the terminator of a here-document.
	lineDocument
)

// hereDoc is a here-document operator whose body has not started yet.
type hereDoc struct {
	delimiter string
	stripTabs bool // <<-
}

// lineScan is the state of the shell syntax between lines.
type lineScan struct {
	single, double bool
	continued      bool // the line ended with an unquoted backslash
	arith          int  // depth of (( )) and $[ ], where << is a shift
	// command is set while the next word starts a simple command;
	// shiftCmd while the command is let or declare -i (typeset, local),
	// declCmd while it is declare, typeset or local before such an
	// option.
	command, shiftCmd, declCmd bool
	pending                    []hereDoc
}

// lineKinds classifies the lines of a step. It knows quotes, comments,
// backslash continuations, arithmetic and here-documents (<<, <<- and
// quoted delimiters).
//
// When a here-document has no terminator line, the "<<" is most likely
// not one: a shift in the arguments of let or declare -i where they are
// not quoted, which bash reads as a document but other shells may not.
// The step is then classified as plain lines, as before here-documents
// were known, so the separator goes on its last line and a failed line
// stops the chain however the shell reads it.
func lineKinds(lines []string) []lineKind {
	kinds := make([]lineKind, len(lines))
	st := lineScan{command: true}
	for i := 0; i < len(lines); i++ {
		if st.continued {
			kinds[i] = lineContinued
		} else if len(st.pending) > 0 && !st.single && !st.double {
			var ended bool
			if i, ended = st.skipDocuments(lines, kinds, i); !ended {
				return make([]lineKind, len(lines))
			}
			if i >= len(lines) {
				break
			}
		}
		st.scan([]rune(lines[i]))
	}
	if len(st.pending) > 0 && !st.single && !st.double {
		return make([]lineKind, len(lines))
	}
	return kinds
}

// skipDocuments marks the bodies and terminators of the pending
// here-documents from line i on and returns the first line after them,
// and false when a document has no terminator.
func (st *lineScan) skipDocuments(lines []string, kinds []lineKind, i int) (int, bool) {
	for _, d := range st.pending {
		ended := false
		for ; i < len(lines) && !ended; i++ {
			kinds[i] = lineDocument
			line := lines[i]
			if d.stripTabs {
				line = strings.TrimLeft(line, "\t")
			}
			ended = line == d.delimiter
		}
		if !ended {
			return i, false
		}
	}
	st.pending = nil
	return i, true
}

// scan reads one line and updates the state for the next.
func (st *lineScan) scan(r []rune) {
	wordStart := true
	if !st.continued {
		st.endCommand()
	}
	st.continued = false
	for j := 0; j < len(r); j++ {
		c := r[j]
		if wordStart && !st.single && !st.double && st.arith == 0 {
			st.word(r[j:])
		}
		switch {
		case st.single:
			st.single = c != '\''
		case st.double:
			if c == '\\' {
				st.continued = j == len(r)-1
				j++
			} else if c == '"' {
				st.double = false
			}
		case c == '\\':
			if j == len(r)-1 {
				st.continued = true
			}
			j++
			wordStart = false
		case c == '\'':
			st.single, wordStart = true, false
		case c == '"':
			st.double, wordStart = true, false
		case c == '#' && wordStart:
			return
		case c == '(' && j+1 < len(r) && r[j+1] == '(':
			st.arith++
			j++
			wordStart = true
		case c == ')' && j+1 < len(r) && r[j+1] == ')' && st.arith > 0:
			st.arith--
			j++
			wordStart = true
		case c == '$' && j+1 < len(r) && r[j+1] == '[':
			st.arith++
			j++
			wordStart = false
		case c == '[' && st.arith > 0:
			st.arith++
			wordStart = false
		case c == ']' && st.arith > 0:
			st.arith--
			wordStart = false
		case c == '<' && j+1 < len(r) && r[j+1] == '<' && st.arith == 0 && !st.shiftCmd:
			j = st.hereDoc(r, j+2) - 1
			wordStart = true
		case strings.ContainsRune(";&|(", c):
			st.endCommand()
			wordStart = true
		case pystr.IsSpace(c) || strings.ContainsRune(")<>", c):
			wordStart = true
		default:
			wordStart = false
		}
	}
}

// endCommand notes that the next word starts a new simple command.
func (st *lineScan) endCommand() {
	st.command, st.shiftCmd, st.declCmd = true, false, false
}

// word looks at the word that starts r: the name of a command whose
// arguments are arithmetic (let), or an integer option of declare,
// typeset or local.
func (st *lineScan) word(r []rune) {
	end := 0
	for end < len(r) && !pystr.IsSpace(r[end]) && !strings.ContainsRune(";&|()<>'\"\\$", r[end]) {
		end++
	}
	w := string(r[:end])
	switch {
	case w == "":
	case st.command:
		st.command = false
		st.shiftCmd = w == "let"
		st.declCmd = w == "declare" || w == "typeset" || w == "local"
	case st.declCmd && strings.HasPrefix(w, "-") && strings.ContainsRune(w, 'i'):
		st.shiftCmd = true
	}
}

// hereDoc reads the delimiter of a here-document operator whose "<<"
// ends before j and returns the position after it. A here-string (<<<)
// is skipped.
func (st *lineScan) hereDoc(r []rune, j int) int {
	if j < len(r) && r[j] == '<' {
		return j + 1
	}
	d := hereDoc{}
	if j < len(r) && r[j] == '-' {
		d.stripTabs = true
		j++
	}
	for j < len(r) && (r[j] == ' ' || r[j] == '\t') {
		j++
	}
	var word strings.Builder
	var quote rune
	for ; j < len(r); j++ {
		c := r[j]
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			} else {
				word.WriteRune(c)
			}
		case c == '\'' || c == '"':
			quote = c
		case c == '\\' && j+1 < len(r):
			j++
			word.WriteRune(r[j])
		case pystr.IsSpace(c) || strings.ContainsRune(";&|()<>", c):
			if word.Len() > 0 {
				d.delimiter = word.String()
				st.pending = append(st.pending, d)
			}
			return j
		default:
			word.WriteRune(c)
		}
	}
	if word.Len() > 0 && quote == 0 {
		d.delimiter = word.String()
		st.pending = append(st.pending, d)
	}
	return j
}
