package files

import "strings"

// Capability is one operation a source offers. The names are those of the
// source descriptor the page receives (capabilities[] in
// app/file_sources.py).
type Capability uint16

const (
	CapList Capability = 1 << iota
	CapRead
	CapWrite
	CapCreateFile
	CapChmod
	CapMkdir
	CapRename
	CapDelete
	CapPreview
	CapEdit
	CapRecursive
	CapRemoteTransfer
)

var capabilityNames = []struct {
	c    Capability
	name string
}{
	{CapList, "list"}, {CapRead, "read"}, {CapWrite, "write"},
	{CapCreateFile, "create-file"}, {CapChmod, "chmod"}, {CapMkdir, "mkdir"},
	{CapRename, "rename"}, {CapDelete, "delete"}, {CapPreview, "preview"},
	{CapEdit, "edit"}, {CapRecursive, "recursive"}, {CapRemoteTransfer, "remote-transfer"},
}

// Has reports whether every capability of want is in c.
func (c Capability) Has(want Capability) bool { return c&want == want }

// Names returns the wire names of c in catalog order.
func (c Capability) Names() []string {
	var out []string
	for _, n := range capabilityNames {
		if c.Has(n.c) {
			out = append(out, n.name)
		}
	}
	return out
}

func (c Capability) String() string { return strings.Join(c.Names(), ",") }

// CapAll is every capability but chmod: what SFTP and SMB offer by
// default. SFTP adds CapChmod when the admin switch is on and the server
// offers lsetstat@openssh.com.
const CapAll = CapList | CapRead | CapWrite | CapCreateFile | CapMkdir | CapRename |
	CapDelete | CapPreview | CapEdit | CapRecursive | CapRemoteTransfer

// NameChecker is a source that refuses some file names (SMB); a folder
// copy checks every name against it before it writes anything.
type NameChecker interface {
	ValidName(name string) bool
}

// Capabilities describes a source.
type Capabilities struct {
	Ops Capability
	// Replace lists the strategies Write supports for existing files, in
	// order of preference; empty when no safe replace exists.
	Replace []Strategy
	// SymlinkTargets: Write with FollowSymlink saves the link target (SFTP).
	SymlinkTargets bool
	// CaseInsensitive names compare case-folded (SMB): renames and the
	// subtree check use it.
	CaseInsensitive bool
	// RootWritable: the source root itself may be changed. An SMB share
	// root may not (only its children).
	RootWritable bool
	// ChmodOff: the source could change permissions, but the admin switch
	// sftp_chmod_enabled is off.
	ChmodOff bool
}

// Kind is the protocol of a backend.
type Kind string

const (
	KindSFTP  Kind = "sftp"
	KindSMB   Kind = "smb"
	KindLocal Kind = "local" // a directory of the server's own file system
)

// SourceKind is the kind part of a source id ("<kind>:<handle>").
type SourceKind string

const (
	SourceSFTPSession SourceKind = "sftp-session" // the SFTP subsystem of a terminal session
	SourceSFTPQuick   SourceKind = "sftp-quick"   // Quick SFTP, also from a saved host
	SourceSMBQuick    SourceKind = "smb-quick"    // an SMB share
	SourceLocal       SourceKind = "local"        // a local directory the administrator configured
)

// Security is what the page shows about the transport of a source.
type Security struct {
	Encrypted, HostKeyVerified, SecureNegotiate, Signed bool
}

// Descriptor is the public description of an open source.
type Descriptor struct {
	SourceID  string
	Kind      Kind
	Label     string // "<share> on <host>", the session name, …
	Endpoint  string
	Protocol  string // "SFTP", "SMB 3.1.1"
	Ephemeral bool
	Security  Security
	// Access is the probe of the source root when it was opened (SMB,
	// AccessProber); nil when the backend cannot tell.
	Access *Access
	// Notice is a code the page shows beside the source:
	// "local_unverified" or "local_partly_checked" for a local directory
	// whose check was not complete, so some folders cannot be changed.
	Notice string
	// Target names the account on the server ("user@host:port", the SMB
	// account, host and share) for the cleanup of temporary files a lost
	// connection left; it is never sent to the page.
	Target string
}

// AuditTarget returns the target fields of audit records about the source:
// source_kind, target_host and share. A local source is recorded by its
// configured id, never by its path.
func (d Descriptor) AuditTarget() (kind string, host string, share any) {
	switch d.Kind {
	case KindSMB:
		host = d.Endpoint
		if i := strings.LastIndexByte(d.Endpoint, '/'); i > 0 {
			return "smb", d.Endpoint[:i], d.Endpoint[i+1:]
		}
		return "smb", host, nil
	case KindLocal:
		return "local", "local", strings.TrimPrefix(d.Target, "local:")
	}
	return "sftp", d.Endpoint, nil
}
