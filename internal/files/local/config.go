package local

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	json "encoding/json/v2"
)

// DefaultMarker is the name of the file that must exist in the root of a
// local source before WebSSH uses it: a directory whose mount is missing
// lacks it, so nothing is read from or written into the empty mount point.
const DefaultMarker = ".webssh-source"

// Bounds of the configuration file.
const (
	maxConfigBytes          = 1 << 20
	maxSources              = 64
	maxGrants               = 256
	defaultMaxOperations    = 8
	maxMaxOperations        = 64
	defaultOperationTimeout = 30 * time.Second
	maxOperationTimeout     = 600 * time.Second
	maxNameRunes            = 64
	maxGrantBytes           = 128
)

// Roles a source can be granted to.
const (
	RoleAdmin = "admin" // every administrator
	RoleUser  = "user"  // every account
)

var idPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)

// Definition is one local source of LOCAL_SOURCES_FILE, validated.
type Definition struct {
	// ID is the handle of the source id "local:<ID>".
	ID string
	// Name is shown to users; the path never is.
	Name string
	// Path is the absolute directory as configured.
	Path     string
	ReadOnly bool
	// Marker is the file name that must exist in the root; "" when the
	// administrator turned the check off with "require_marker": false.
	Marker string
	Grants Grants
	// MaxOperations bounds the file system calls in flight on this source
	// across all users; OperationTimeout bounds each of them.
	MaxOperations    int
	OperationTimeout time.Duration
	// FileMode and DirMode are the permission bits of new files and
	// folders; zero leaves them to the process umask.
	FileMode, DirMode fs.FileMode
}

// fileSource is one entry of the file as written.
type fileSource struct {
	ID                      string   `json:"id"`
	Name                    string   `json:"name"`
	Path                    string   `json:"path"`
	Mode                    string   `json:"mode"`
	Marker                  string   `json:"marker"`
	RequireMarker           *bool    `json:"require_marker"`
	Users                   []string `json:"users"`
	Roles                   []string `json:"roles"`
	MaxOperations           int      `json:"max_operations"`
	OperationTimeoutSeconds int      `json:"operation_timeout_seconds"`
	FileMode                string   `json:"file_mode"`
	DirMode                 string   `json:"dir_mode"`
}

type fileConfig struct {
	Sources []fileSource `json:"sources"`
}

// LoadFile reads and validates LOCAL_SOURCES_FILE. Every error names the
// file and the entry, so the start fails with a message the operator can
// act on; an unknown member, a duplicate id or a relative path is an
// error, never ignored.
func LoadFile(path string) ([]Definition, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("LOCAL_SOURCES_FILE must be an absolute path")
	}
	f, err := os.Open(path) // #nosec G304 -- the path is the operator's configuration
	if err != nil {
		return nil, fmt.Errorf("LOCAL_SOURCES_FILE: %w", err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("LOCAL_SOURCES_FILE: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("LOCAL_SOURCES_FILE is not a regular file")
	}
	if info.Mode().Perm()&0o002 != 0 {
		return nil, errors.New("LOCAL_SOURCES_FILE is writable by every user; remove the write bit for others")
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxConfigBytes+1))
	if err != nil {
		return nil, fmt.Errorf("LOCAL_SOURCES_FILE: %w", err)
	}
	if len(raw) > maxConfigBytes {
		return nil, errors.New("LOCAL_SOURCES_FILE is larger than 1 MiB")
	}
	defs, err := Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("LOCAL_SOURCES_FILE: %w", err)
	}
	return defs, nil
}

// Parse validates the JSON of a local sources file.
func Parse(raw []byte) ([]Definition, error) {
	var cfg fileConfig
	if err := json.Unmarshal(raw, &cfg, json.RejectUnknownMembers(true)); err != nil {
		return nil, fmt.Errorf("invalid JSON: %w", err)
	}
	if len(cfg.Sources) > maxSources {
		return nil, fmt.Errorf("more than %d sources", maxSources)
	}
	seen := map[string]bool{}
	out := make([]Definition, 0, len(cfg.Sources))
	for i, s := range cfg.Sources {
		d, err := s.definition()
		if err != nil {
			label := strconv.Itoa(i + 1)
			if idPattern.MatchString(s.ID) {
				label += " (" + s.ID + ")"
			}
			return nil, fmt.Errorf("source %s: %w", label, err)
		}
		folded := strings.ToLower(d.ID)
		if seen[folded] {
			return nil, fmt.Errorf("source %d: id %q is used twice", i+1, d.ID)
		}
		seen[folded] = true
		out = append(out, d)
	}
	return out, nil
}

func (s fileSource) definition() (Definition, error) {
	d := Definition{ID: s.ID, Name: strings.TrimSpace(s.Name), Path: s.Path, MaxOperations: defaultMaxOperations,
		OperationTimeout: defaultOperationTimeout}
	if !idPattern.MatchString(s.ID) {
		return d, errors.New(`"id" must be 1 to 64 letters, digits, "_" or "-", starting with a letter or digit`)
	}
	if d.Name == "" {
		d.Name = s.ID
	}
	if !validLabel(d.Name) {
		return d, errors.New(`"name" must be at most 64 characters without control characters`)
	}
	if !filepath.IsAbs(s.Path) || strings.ContainsRune(s.Path, 0) {
		return d, errors.New(`"path" must be an absolute path`)
	}
	d.Path = filepath.Clean(s.Path)
	switch s.Mode {
	case "", "read-only":
		d.ReadOnly = true
	case "read-write":
	default:
		return d, errors.New(`"mode" must be "read-only" or "read-write"`)
	}
	d.Marker = DefaultMarker
	if s.Marker != "" {
		d.Marker = s.Marker
	}
	if !validLeaf(d.Marker) {
		return d, errors.New(`"marker" must be a single file name`)
	}
	if s.RequireMarker != nil && !*s.RequireMarker {
		if s.Marker != "" {
			return d, errors.New(`"marker" is set but "require_marker" is false`)
		}
		d.Marker = ""
	}
	grants, err := parseGrants(s.Users, s.Roles)
	if err != nil {
		return d, err
	}
	d.Grants = grants
	if s.MaxOperations != 0 {
		if s.MaxOperations < 1 || s.MaxOperations > maxMaxOperations {
			return d, fmt.Errorf(`"max_operations" must be between 1 and %d`, maxMaxOperations)
		}
		d.MaxOperations = s.MaxOperations
	}
	if s.OperationTimeoutSeconds != 0 {
		limit := int(maxOperationTimeout / time.Second)
		if s.OperationTimeoutSeconds < 1 || s.OperationTimeoutSeconds > limit {
			return d, fmt.Errorf(`"operation_timeout_seconds" must be between 1 and %d`, limit)
		}
		d.OperationTimeout = time.Duration(s.OperationTimeoutSeconds) * time.Second
	}
	if d.FileMode, err = parseMode("file_mode", s.FileMode); err != nil {
		return d, err
	}
	if d.DirMode, err = parseMode("dir_mode", s.DirMode); err != nil {
		return d, err
	}
	return d, nil
}

// parseMode reads an octal permission string such as "0640". Only the
// nine permission bits are allowed: set-user-ID, set-group-ID and sticky
// are never set by WebSSH. Zero stands for an omitted mode (the umask
// decides), so "0000" is refused instead of being taken for it.
func parseMode(name, raw string) (fs.FileMode, error) {
	if raw == "" {
		return 0, nil
	}
	v, err := strconv.ParseUint(raw, 8, 32)
	if err != nil || v == 0 || v > 0o777 || len(raw) > 4 {
		return 0, fmt.Errorf(`%q must be octal permission bits between 0001 and 0777, such as "0640"`, name)
	}
	return fs.FileMode(v), nil
}

func validLabel(s string) bool {
	return utf8.ValidString(s) && utf8.RuneCountInString(s) <= maxNameRunes && !strings.ContainsFunc(s, unicode.IsControl)
}

func validLeaf(name string) bool {
	return name != "" && name != "." && name != ".." && len(name) <= 255 && utf8.ValidString(name) &&
		!strings.ContainsAny(name, "/\x00") && !strings.ContainsFunc(name, unicode.IsControl)
}
