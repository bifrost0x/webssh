package files

import "github.com/bifrost0x/webssh/internal/fault"

// WriteReason tells why a destination refused to take a file when the
// failure code alone does not (an SFTP server answers a read-only file
// system, a full disk and an exhausted quota with the same status). The
// values are a fixed set; no text of the server reaches a client.
type WriteReason string

// Reasons a backend reports in the details of a write failure.
const (
	ReasonReadOnly     WriteReason = "read_only"     // the file system is mounted read-only
	ReasonNoSpace      WriteReason = "no_space"      // no free space or inodes, or the quota is used up
	ReasonWriteRefused WriteReason = "write_refused" // the server refused the write without saying why
	ReasonNameRefused  WriteReason = "name_refused"  // the destination does not accept the file name
)

// detailReason is the details key of a WriteReason.
const detailReason = "reason"

// WithReason returns a copy of e that carries r in its details.
func WithReason(e *fault.Error, r WriteReason) *fault.Error {
	c := *e
	c.Details = map[string]any{detailReason: string(r)}
	for k, v := range e.Details {
		if k != detailReason {
			c.Details[k] = v
		}
	}
	return &c
}

// ReasonOf returns the WriteReason err carries, or "".
func ReasonOf(err error) WriteReason {
	r, _ := fault.DetailsOf(err)[detailReason].(string)
	switch w := WriteReason(r); w {
	case ReasonReadOnly, ReasonNoSpace, ReasonWriteRefused, ReasonNameRefused:
		return w
	}
	return ""
}
