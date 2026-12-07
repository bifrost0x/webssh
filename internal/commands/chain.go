package commands

import (
	"slices"
	"strings"

	"github.com/bifrost0x/webssh/internal/pystr"
)

// The rules in this file turn the steps of a set into one startup text
// the way app/command_set_manager.py does: the sudo prefix per line, a
// no-op for comment-only steps and the " && " between steps that neither
// a trailing comment nor a trailing ";" or "&" can swallow. Positions are
// counted in code points, as Python counts them.

// sudoBoundaries are the characters that may follow "sudo" when a line
// already starts with it (SUDO_TOKEN_BOUNDARIES).
const sudoBoundaries = " \t;&|()<>"

// prefixSudo is _prefix_commands_with_sudo: every line that starts a
// command and is not blank, a comment or already a sudo command gets
// "sudo " after its indentation. Unlike Python, continued lines and
// here-documents are left alone (lineKinds), and so is a line that starts
// with ")": it closes a group or substitution and starts no command.
func prefixSudo(value string) string {
	lines := strings.Split(value, "\n")
	kinds := lineKinds(lines)
	for i, line := range lines {
		if kinds[i] != lineCommand {
			continue
		}
		stripped := pystr.LStrip(line)
		leading := line[:len(line)-len(stripped)]
		already := stripped == "sudo" ||
			(strings.HasPrefix(stripped, "sudo") && len(stripped) > 4 && strings.ContainsRune(sudoBoundaries, rune(stripped[4])))
		if stripped == "" || strings.HasPrefix(stripped, "#") || strings.HasPrefix(stripped, ")") || already {
			continue
		}
		lines[i] = leading + "sudo " + stripped
	}
	return strings.Join(lines, "\n")
}

type position struct{ line, column int }

// shellTokens is _shell_token_positions: the column of the comment of
// each line and the positions of unquoted ";" and "&".
func shellTokens(value string) (comments map[int]int, semicolons, ampersands map[position]bool) {
	comments = map[int]int{}
	semicolons = map[position]bool{}
	ampersands = map[position]bool{}
	var single, double, escaped, comment bool
	wordStart := true
	line, column := 0, 0
	for _, c := range value {
		switch {
		case comment:
			if c == '\n' {
				comment = false
				wordStart = true
			}
		case escaped:
			escaped = false
			if c != '\n' {
				wordStart = false
			}
		case single:
			if c == '\'' {
				single = false
			}
		case double:
			if c == '"' {
				double = false
			} else if c == '\\' {
				escaped = true
			}
		case c == '\\':
			escaped = true
		case c == '\'':
			single = true
			wordStart = false
		case c == '"':
			double = true
			wordStart = false
		case c == '\n' || pystr.IsSpace(c):
			wordStart = true
		case c == ';':
			semicolons[position{line, column}] = true
			wordStart = true
		case c == '&':
			ampersands[position{line, column}] = true
			wordStart = true
		case strings.ContainsRune("|()<>", c):
			wordStart = true
		case c == '#' && wordStart:
			comment = true
			comments[line] = column
		default:
			wordStart = false
		}
		if c == '\n' {
			line++
			column = 0
		} else {
			column++
		}
	}
	return comments, semicolons, ampersands
}

// appendOperator is _append_operator. Unlike Python, it finds a final ";"
// or "&" also when blanks follow it: "a;  && b" is a syntax error.
func appendOperator(text []rune, line int, semicolons, ampersands map[position]bool) string {
	n := len(text)
	for n > 0 && pystr.IsSpace(text[n-1]) {
		n--
	}
	end := position{line, n - 1}
	switch {
	case semicolons[end]:
		return pystr.RStrip(string(text[:n-1])) + " &&"
	case ampersands[end]:
		return string(text[:n]) + " : &&"
	}
	return string(text) + " &&"
}

// prepareStep is _prepare_step_for_chaining: trailing blank lines go, an
// empty step is ":" and a comment-only step gets ":" before it.
func prepareStep(value string) string {
	lines := strings.Split(value, "\n")
	for len(lines) > 0 && pystr.Strip(lines[len(lines)-1]) == "" {
		lines = lines[:len(lines)-1]
	}
	if len(lines) == 0 {
		return ":"
	}
	trimmed := strings.Join(lines, "\n")
	for _, l := range lines {
		if pystr.Strip(l) != "" && !strings.HasPrefix(pystr.LStrip(l), "#") {
			return trimmed
		}
	}
	return ":\n" + trimmed
}

// appendSeparator is _append_step_separator: the " && " goes after the
// last command text, before a trailing comment. Unlike Python, a
// here-document at the end stays intact: the separator goes on the line
// of its operator, and the next step starts after the terminator.
func appendSeparator(value string) string {
	lines := strings.Split(value, "\n")
	kinds := lineKinds(lines)
	// Document lines are data: they take no part in the token scan.
	masked := slices.Clone(lines)
	for i, k := range kinds {
		if k == lineDocument {
			masked[i] = ""
		}
	}
	comments, semicolons, ampersands := shellTokens(strings.Join(masked, "\n"))
	last := len(lines) - 1
	for last > 0 && kinds[last] == lineDocument {
		last--
	}
	if _, ok := comments[last]; !ok {
		lines[last] = appendOperator([]rune(lines[last]), last, semicolons, ampersands)
		if last < len(lines)-1 {
			return strings.Join(lines, "\n") + "\n"
		}
		return strings.Join(lines, "\n") + " "
	}
	commandLine := -1
	var commandText []rune
	var commentText string
	hasComment := false
	for n := last; n >= 0; n-- {
		runes := []rune(masked[n])
		before := runes
		at, ok := comments[n]
		if ok {
			before = runes[:at]
		}
		if pystr.Strip(string(before)) != "" {
			commandLine = n
			commandText = []rune(pystr.RStrip(string(before)))
			if ok {
				commentText, hasComment = string(runes[at:]), true
			}
			break
		}
	}
	if commandLine < 0 {
		lines = append([]string{": &&"}, lines...)
	} else {
		lines[commandLine] = appendOperator(commandText, commandLine, semicolons, ampersands)
		if hasComment {
			lines[commandLine] += " " + commentText
		}
	}
	return strings.Join(lines, "\n") + "\n"
}

// chainSteps is the join of _resolve_loaded_command_set: the resolved
// steps, with sudo when asked, as one text.
func chainSteps(parts []string, sudo bool) string {
	prepared := make([]string, len(parts))
	for i, p := range parts {
		if sudo {
			p = prefixSudo(p)
		}
		prepared[i] = prepareStep(p)
	}
	var b strings.Builder
	for _, p := range prepared[:len(prepared)-1] {
		b.WriteString(appendSeparator(p))
	}
	b.WriteString(prepared[len(prepared)-1])
	return b.String()
}
