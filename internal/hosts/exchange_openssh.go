package hosts

import (
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"fmt"
	"strings"

	"github.com/bifrost0x/webssh/internal/pystr"
)

// knownHostsMessage is shown when an OpenSSH import is a known_hosts file.
const knownHostsMessage = "This is known_hosts host-key data, not an OpenSSH config. " +
	"Choose your SSH config file (usually ~/.ssh/config), or add hosts manually. " +
	"Host keys are not imported or trusted by this tool."

var errTooManyHosts = exchangeError("Import supports at most 100 hosts.")

// Preview is the result of reading an exchange document: one row per host
// and the warnings about the document as a whole.
type Preview struct {
	Records  []jsontext.Value
	Warnings []string
	rows     []record
}

// openSSHFields maps the four keywords the import understands.
var openSSHFields = map[string]string{"hostname": "host", "user": "username", "port": "port", "proxyjump": "jump_alias"}

// previewOpenSSH is _openssh. It never evaluates the configuration: only
// Host blocks with literal aliases and the keywords HostName, User, Port,
// ProxyJump and IdentityFile are read. Each such block becomes one row per
// alias. Patterns, Match blocks and settings outside a Host block are
// skipped and reported. A block with a keyword that could change routing,
// authentication or run local commands is blocked, and so is every host a
// skipped block with such a keyword may apply to; keywords that only tune a
// connection (openSSHIgnorable) are reported and not imported.
func previewOpenSSH(source string, selector selectorCheck) (Preview, error) {
	lines := pySplitLines(source)
	for _, line := range lines {
		if !strings.HasPrefix(pystr.LStrip(line), "#") && knownHostLine.MatchString(line) {
			return Preview{}, exchangeError(knownHostsMessage)
		}
	}
	sections, err := scanOpenSSH(lines)
	if err != nil {
		return Preview{}, err
	}
	var (
		rows     []previewRow
		warnings []string
		omitted  int
		skipped  []skippedBlock
	)
	for _, sec := range sections {
		if !sec.literal() {
			if w := sec.skippedWarning(); w != "" {
				if len(warnings) < openSSHMaxWarnings {
					warnings = append(warnings, w)
				} else {
					omitted++
				}
			}
			if sec.changesHosts() {
				skipped = append(skipped, skippedBlock{sec, sec.appliesWarning()})
			}
			continue
		}
		values, blocking, notes := sec.values()
		for _, alias := range sec.args {
			in := record{}
			in.set("name", jsonString(alias))
			for _, m := range values.members {
				in.set(m.name, m.value)
			}
			rec, err := exchangeRecord(in, selector)
			if err != nil {
				return Preview{}, err
			}
			row := newPreviewRow(rec)
			if jump := rec.text("jump_alias"); jump != "" && !exchangeAlias.MatchString(jump) {
				row.block("This jump-host expression is unsupported.")
			}
			for _, note := range notes {
				row.warn(note)
			}
			for _, note := range blocking {
				row.block(note)
			}
			rows = append(rows, row)
			if len(rows) > exchangeMaxRecords {
				return Preview{}, errTooManyHosts
			}
		}
	}
	if omitted > 0 {
		warnings = append(warnings, fmt.Sprintf("%d more skipped blocks are not listed.", omitted))
	}
	// OpenSSH applies a matching block wherever it stands in the file.
	matcher := newHostMatcher()
	for i := range rows {
		name := rows[i].text("name")
		for _, block := range skipped {
			// A blocked row that already says more were left out cannot
			// change any further.
			if rows[i].blocked && rows[i].omitted {
				break
			}
			if matcher.mayApply(block.section, name) {
				rows[i].block(block.warning)
			}
		}
	}
	count := map[string]int{}
	for _, row := range rows {
		count[aliasKey(row.text("name"))]++
	}
	records := make([]record, len(rows))
	for i := range rows {
		if count[aliasKey(rows[i].text("name"))] > 1 {
			rows[i].block("This host is defined in more than one Host block.")
		}
		records[i] = rows[i].finish()
	}
	return newPreview(records, warnings), nil
}

// skippedBlock is a skipped block that may change the hosts it applies
// to, with the warning those hosts get.
type skippedBlock struct {
	section openSSHSection
	warning string
}

// openSSHMaxRowWarnings and openSSHMaxWarnings bound the warnings of one
// row and of the document. A config with thousands of blocks would
// otherwise answer with one line per block and host.
const (
	openSSHMaxRowWarnings = 20
	openSSHMaxWarnings    = 100
)

const openSSHMoreRowWarnings = "More settings or blocks may change this host and are not listed."

// previewRow collects the warnings of one preview row; finish writes them
// into the record once.
type previewRow struct {
	record
	warnings []string
	blocked  bool
	omitted  bool
}

func newPreviewRow(rec record) previewRow {
	row := previewRow{record: rec}
	if v, ok := rec.get("warnings"); ok {
		_ = json.Unmarshal(v, &row.warnings)
	}
	if v, ok := rec.get("blocked"); ok {
		row.blocked = isTrue(v)
	}
	return row
}

func (r *previewRow) full() bool { return len(r.warnings) >= openSSHMaxRowWarnings }

// warn adds a warning without blocking the row.
func (r *previewRow) warn(warning string) {
	if r.full() {
		r.omitted = true
		return
	}
	r.warnings = append(r.warnings, warning)
}

// block marks the row blocked and adds warning.
func (r *previewRow) block(warning string) {
	r.blocked = true
	r.warn(warning)
}

func (r *previewRow) finish() record {
	warnings := r.warnings
	if r.omitted {
		warnings = append(warnings, openSSHMoreRowWarnings)
	}
	r.set("warnings", stringArray(warnings))
	r.set("blocked", jsonBool(r.blocked))
	return r.record
}

func newPreview(rows []record, warnings []string) Preview {
	p := Preview{Records: make([]jsontext.Value, len(rows)), Warnings: warnings, rows: rows}
	for i, r := range rows {
		p.Records[i] = r.encode()
	}
	if p.Warnings == nil {
		p.Warnings = []string{}
	}
	return p
}
