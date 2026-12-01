package hosts

import (
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"strings"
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
		if !strings.HasPrefix(strings.TrimLeftFunc(line, pyIsSpace), "#") && knownHostLine.MatchString(line) {
			return Preview{}, exchangeError(knownHostsMessage)
		}
	}
	sections, err := scanOpenSSH(lines)
	if err != nil {
		return Preview{}, err
	}
	var (
		rows     []record
		warnings []string
		skipped  []skippedBlock
	)
	for _, sec := range sections {
		if !sec.literal() {
			if w := sec.skippedWarning(); w != "" {
				warnings = append(warnings, w)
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
			row, err := exchangeRecord(in, selector)
			if err != nil {
				return Preview{}, err
			}
			if jump := row.text("jump_alias"); jump != "" && !exchangeAlias.MatchString(jump) {
				blockRow(&row, "This jump-host expression is unsupported.")
			}
			for _, note := range notes {
				appendRowWarning(&row, note)
			}
			for _, note := range blocking {
				blockRow(&row, note)
			}
			rows = append(rows, row)
			if len(rows) > exchangeMaxRecords {
				return Preview{}, errTooManyHosts
			}
		}
	}
	// OpenSSH applies a matching block wherever it stands in the file.
	matcher := newHostMatcher()
	for i := range rows {
		for _, block := range skipped {
			if matcher.mayApply(block.section, rows[i].text("name")) {
				blockRow(&rows[i], block.warning)
			}
		}
	}
	count := map[string]int{}
	for _, row := range rows {
		count[aliasKey(row.text("name"))]++
	}
	for i := range rows {
		if count[aliasKey(rows[i].text("name"))] > 1 {
			blockRow(&rows[i], "This host is defined in more than one Host block.")
		}
	}
	return newPreview(rows, warnings), nil
}

// skippedBlock is a skipped block that may change the hosts it applies
// to, with the warning those hosts get.
type skippedBlock struct {
	section openSSHSection
	warning string
}

// appendRowWarning adds warning to a row without blocking it.
func appendRowWarning(row *record, warning string) {
	var list []string
	if v, ok := row.get("warnings"); ok {
		_ = json.Unmarshal(v, &list)
	}
	row.set("warnings", stringArray(append(list, warning)))
}

// blockRow marks a preview row blocked and appends warning.
func blockRow(row *record, warning string) {
	row.set("blocked", jsonTrue)
	appendRowWarning(row, warning)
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
