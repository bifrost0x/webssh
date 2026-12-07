package commands

import (
	"os/exec"
	"strings"
	"testing"
)

// Only lines that start a command get the sudo prefix: a continued line,
// a line inside quotes and the body and terminator of a here-document
// are arguments and data.
func TestSudoPrefixOnlyStartsCommands(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ name, in, want string }{
		{"plain", "apt-get update\napt-get upgrade -y", "sudo apt-get update\nsudo apt-get upgrade -y"},
		{"continuation", "apt-get install -y \\\n  curl \\\n  jq\nid", "sudo apt-get install -y \\\n  curl \\\n  jq\nsudo id"},
		{"escaped backslash ends the line", "echo a\\\\\nid", "sudo echo a\\\\\nsudo id"},
		{"backslash in a comment", "id # a \\\nwhoami", "sudo id # a \\\nsudo whoami"},
		{"backslash in single quotes", "echo 'a\\'\nid", "sudo echo 'a\\'\nsudo id"},
		{"open quote", "echo \"one \\\ntwo\"\nid", "sudo echo \"one \\\ntwo\"\nsudo id"},
		{"here-document", "tee /etc/x <<EOF\nline\n  EOF\nEOF\nid", "sudo tee /etc/x <<EOF\nline\n  EOF\nEOF\nsudo id"},
		{"tab-stripped here-document", "tee x <<-END\n\tline\n\tEND\nid", "sudo tee x <<-END\n\tline\n\tEND\nsudo id"},
		{"quoted delimiter", "tee x << 'EOF'\n$HOME\nEOF\nid", "sudo tee x << 'EOF'\n$HOME\nEOF\nsudo id"},
		{"double-quoted delimiter", "tee x <<\"E O\"\nline\nE O\nid", "sudo tee x <<\"E O\"\nline\nE O\nsudo id"},
		{"escaped delimiter", "tee x <<\\EOF\nline\nEOF\nid", "sudo tee x <<\\EOF\nline\nEOF\nsudo id"},
		{"two here-documents", "paste <<A /dev/stdin <<B\na\nA\nb\nB\nid", "sudo paste <<A /dev/stdin <<B\na\nA\nb\nB\nsudo id"},
		{"here-document after a continuation", "tee x \\\n  <<EOF\nline\nEOF\nid", "sudo tee x \\\n  <<EOF\nline\nEOF\nsudo id"},
		// Without a terminator line the step is taken as plain lines.
		{"unterminated here-document", "tee x <<EOF\nline", "sudo tee x <<EOF\nsudo line"},
		{"here-string", "cat <<<word\nid", "sudo cat <<<word\nsudo id"},
		{"shift", "echo $((1 << n))\nid", "sudo echo $((1 << n))\nsudo id"},
		{"arithmetic command", "(( x = 1<<2 ))\nid", "sudo (( x = 1<<2 ))\nsudo id"},
		{"old arithmetic expansion", "echo $[1<<2]\nid", "sudo echo $[1<<2]\nsudo id"},
		{"index in arithmetic", "echo $(( a[1]<<2 ))\nid", "sudo echo $(( a[1]<<2 ))\nsudo id"},
		{"let", "let x=1<<2\nid", "sudo let x=1<<2\nsudo id"},
		{"let after another command", "id; let y=1<<3\nwhoami", "sudo id; let y=1<<3\nsudo whoami"},
		{"declare -i", "declare -i x=1<<2\nid", "sudo declare -i x=1<<2\nsudo id"},
		{"local -ri", "local -ri x=1<<2\nid", "sudo local -ri x=1<<2\nsudo id"},
		{"declare without -i", "declare x <<EOF\nline\nEOF\nid", "sudo declare x <<EOF\nline\nEOF\nsudo id"},
		{"let as an argument", "echo let <<EOF\nline\nEOF\nid", "sudo echo let <<EOF\nline\nEOF\nsudo id"},
		{"quoted operator", "echo '<<EOF'\nid", "sudo echo '<<EOF'\nsudo id"},
		{"operator in a comment", "id # <<EOF\nwhoami", "sudo id # <<EOF\nsudo whoami"},
		{"closed substitution", "echo $(cat <<EOF\nx\nEOF\n)\nid", "sudo echo $(cat <<EOF\nx\nEOF\n)\nsudo id"},
		{"already sudo", "sudo id\n  # note\n\nid", "sudo id\n  # note\n\nsudo id"},
	} {
		if got := prefixSudo(c.in); got != c.want {
			t.Errorf("%s: prefixSudo(%q)\n got %q\nwant %q", c.name, c.in, got, c.want)
		}
	}
}

// The separator goes after the last command text of a step: a
// here-document body and its terminator stay as they are, so the next
// step starts after the terminator.
func TestChainKeepsHereDocumentsIntact(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name  string
		steps []string
		want  string
	}{
		{"here-document", []string{"cat <<EOF\nfirst\nEOF", "echo second"}, "cat <<EOF &&\nfirst\nEOF\necho second"},
		{"tab-stripped", []string{"cat <<-EOF\n\tfirst\n\tEOF", "echo second"}, "cat <<-EOF &&\n\tfirst\n\tEOF\necho second"},
		{"quoted delimiter", []string{"cat <<'EOF'\n$x; it's\nEOF", "echo second"}, "cat <<'EOF' &&\n$x; it's\nEOF\necho second"},
		{"trailing semicolon", []string{"cat <<EOF;\nfirst\nEOF", "echo second"}, "cat <<EOF &&\nfirst\nEOF\necho second"},
		{"comment", []string{"cat <<EOF # note\nfirst\nEOF", "echo second"}, "cat <<EOF && # note\nfirst\nEOF\necho second"},
		{"command after the body", []string{"cat <<EOF\nit's\nEOF\necho done # c", "echo second"}, "cat <<EOF\nit's\nEOF\necho done && # c\necho second"},
		{"continuation", []string{"echo a \\\n  b", "echo c"}, "echo a \\\n  b && echo c"},
		{"plain", []string{"echo a", "echo b"}, "echo a && echo b"},
		{"sudo", []string{"tee x <<EOF\nline\nEOF", "id"}, "sudo tee x <<EOF &&\nline\nEOF\nsudo id"},
		// A shift is no here-document: every line stays chained.
		{"let", []string{"let x=1<<2\nbackup_db\nverify_backup", "rm -rf /data/old"},
			"let x=1<<2\nbackup_db\nverify_backup && rm -rf /data/old"},
		{"sudo let", []string{"let x=1<<2\nbackup_db\nverify_backup", "rm -rf /data/old"},
			"sudo let x=1<<2\nsudo backup_db\nsudo verify_backup && sudo rm -rf /data/old"},
		{"old arithmetic expansion", []string{"x=$[1<<2]\nbackup_db", "rm -rf /data/old"}, "x=$[1<<2]\nbackup_db && rm -rf /data/old"},
		// Without a terminator line the step is chained as plain lines.
		{"unterminated here-document", []string{"cat <<EOF\nbackup_db", "rm -rf /data/old"}, "cat <<EOF\nbackup_db && rm -rf /data/old"},
		{"sudo unterminated", []string{"cat <<END\nbackup_db", "rm -rf /data/old"}, "sudo cat <<END\nsudo backup_db && sudo rm -rf /data/old"},
	} {
		if got := chainSteps(c.steps, strings.HasPrefix(c.name, "sudo")); got != c.want {
			t.Errorf("%s: chainSteps(%q)\n got %q\nwant %q", c.name, c.steps, got, c.want)
		}
	}
}

// The chained text runs the next step after a here-document, and only
// when the step with it succeeded.
func TestChainAfterHereDocumentRunsTheNextStep(t *testing.T) {
	t.Parallel()
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	for _, c := range []struct {
		first, want string
	}{
		{"cat <<EOF\nfirst\nEOF", "first\nsecond-ran\n"},
		{"cat <<-'EOF'\n\t$first\n\tEOF", "$first\nsecond-ran\n"},
		{"cat <<EOF; false\nfirst\nEOF", "first\n"},
	} {
		out := chainSteps([]string{c.first, "echo second-ran"}, false)
		got, _ := exec.Command(sh, "-c", out).CombinedOutput()
		if string(got) != c.want {
			t.Errorf("chained %q\nran %q, want %q", out, got, c.want)
		}
	}
}

func TestChainedHereDocumentHasNoSeparatorInside(t *testing.T) {
	t.Parallel()
	out := chainSteps([]string{"cat <<EOF\nEOF &&\nEOF", "id"}, false)
	if strings.Count(out, "&&") != 2 {
		t.Fatalf("separator added inside the document: %q", out)
	}
}

// Blanks after a final ";" or "&" do not hide it: "a;  && b" is a syntax
// error and no step would run. Escaped and quoted ones are text.
func TestChainAfterTrailingBlanks(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ step, want string }{
		{"echo a; ", "echo a && echo b"},
		{"echo a ;\t ", "echo a && echo b"},
		{"sleep 1 & ", "sleep 1 & : && echo b"},
		{"echo a ", "echo a  && echo b"},
		{"echo \\; ", "echo \\;  && echo b"},
		{"echo a;\\ ", "echo a;\\  && echo b"},
		{"echo ';' ", "echo ';'  && echo b"},
	} {
		if got := chainSteps([]string{c.step, "echo b"}, false); got != c.want {
			t.Errorf("chain %q: got %q, want %q", c.step, got, c.want)
		}
	}
}
