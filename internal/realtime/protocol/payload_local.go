package protocol

// Payloads of the local sources (internal/files/local): directories of
// the server that the administrator shares with accounts or roles. The
// list names only the sources the account may open; opening one returns
// the descriptor of every file source.

// Message types of the local sources.
const (
	TypeFilesLocalList = "files.local.list"
	TypeFilesLocalOpen = "files.local.open"
)

// FilesLocalSource is one local source the account may open.
type FilesLocalSource struct {
	SourceID string `json:"source_id"`
	Name     string `json:"name"`
	ReadOnly bool   `json:"read_only"`
}

// FilesLocalSources is the result of files.local.list.
type FilesLocalSources struct {
	LocalSources []FilesLocalSource `json:"local_sources"`
}

// FilesLocalOpen opens a local source (open_local_source).
type FilesLocalOpen struct {
	SourceID  string `json:"source_id"`
	RequestID string `json:"request_id,omitzero"`
}

// FilesLocalOpened is the result of files.local.open.
type FilesLocalOpened struct {
	RequestID  string     `json:"request_id,omitzero"`
	FileSource FileSource `json:"file_source"`
}
