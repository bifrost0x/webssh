package vault

import (
	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/principal"
)

// KeyAudit records changes of stored SSH keys in the security audit log
// with the key name and the client address, as the Python release did
// (KEY_UPLOAD, KEY_RENAME, KEY_REPLACE, KEY_DELETE). It never receives key
// material.
type KeyAudit interface {
	KeyUpload(username, keyName string, ok bool, ip string)
	KeyRename(username, oldName, newName, ip string)
	KeyReplace(username, key string, ok bool, ip string)
	KeyDelete(username, keyID, ip string)
}

// audited reports whether a refusal is an attempt worth a FAILED line. A
// missing step-up grant is the normal first half of the step-up exchange,
// not a failed change.
func audited(err error) bool {
	return fault.CodeOf(err) != fault.StepUpRequired
}

func (s *Service) auditUpload(p principal.Principal, name string, err error) {
	if s.audit != nil && audited(err) {
		s.audit.KeyUpload(p.Username, name, err == nil, p.AuditIP())
	}
}

func (s *Service) auditReplace(p principal.Principal, key string, err error) {
	if s.audit != nil && audited(err) {
		s.audit.KeyReplace(p.Username, key, err == nil, p.AuditIP())
	}
}
