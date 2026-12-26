package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// legacySecretKeyFile is the secret file of installations from before
// DATA_DIR could be moved; entrypoint.sh refuses to start when it
// disagrees with the one in DATA_DIR.
const legacySecretKeyFile = "/app/data/secret_key" // #nosec G101 -- a file location, not a credential

// maxExportedSecret is the longest SECRET_KEY entrypoint.sh can pass to the
// Python process: Linux limits one environment string, "SECRET_KEY=" and
// the terminating NUL included, to 131072 bytes (MAX_ARG_STRLEN).
const maxExportedSecret = 131072 - len("SECRET_KEY=") - 1

// ResolveDataDir applies the DATA_DIR rule of entrypoint.sh: the default
// is /app/data, a relative path is refused, and the path is resolved with
// Python's os.path.realpath, which keeps parts that do not exist yet.
func ResolveDataDir(lookup LookupFunc) (string, error) {
	return resolveDataDir(osFS{}, lookup)
}

func resolveDataDir(fsys fileSystem, lookup LookupFunc) (string, error) {
	dir, _ := lookup("DATA_DIR")
	if dir == "" {
		dir = defaultDataDir
	}
	if !strings.HasPrefix(dir, "/") {
		return "", configError("DATA_DIR", "DATA_DIR must be an absolute path.")
	}
	// The shell reads the result through $(...), which drops trailing line
	// feeds.
	return strings.TrimRight(pyRealpath(fsys, dir), "\n"), nil
}

// SecretResolution is the application secret as entrypoint.sh resolves it.
type SecretResolution struct {
	Key    Secret
	Source SecretSource
	// File is DATA_DIR/secret_key.
	File string
	// external says that the key was read from SECRET_KEY_FILE.
	external bool
}

// entrypointPlaceholder is the placeholder test of entrypoint.sh: lower
// case (ASCII, as tr does) and every ASCII white space removed.
func entrypointPlaceholder(v string) bool {
	norm := strings.Map(func(r rune) rune {
		switch r {
		case ' ', '\t', '\n', '\v', '\f', '\r':
			return -1
		}
		if r >= 'A' && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return r
	}, v)
	return norm == "" || secretPlaceholders[norm]
}

// resolveSecretKey applies the SECRET_KEY rule of entrypoint.sh to the
// prepared data directory: a SECRET_KEY that is not a placeholder wins;
// otherwise DATA_DIR/secret_key is read, or created with a new random
// secret (legacy is the path of the Python release's key file). Load then
// applies the checks of config.py to the result.
func resolveSecretKey(fsys fileSystem, create func(path string, data []byte) error, legacy, dataDir string, lookup LookupFunc) (SecretResolution, []Warning, error) {
	var warns []Warning
	env, _ := lookup("SECRET_KEY")
	file := dataDir + "/secret_key"
	external, _ := lookup("SECRET_KEY_FILE")
	// The secret an installation already uses stays in use: releases up to
	// 3.6.4 ignored SECRET_KEY_FILE, and its data depends on the other one.
	inUse, used := "", []byte(nil)
	switch {
	case external == "":
	case !entrypointPlaceholder(env):
		inUse = "SECRET_KEY"
	case isRegularFile(fsys, file):
		inUse = file
	case isRegularFile(fsys, legacy):
		inUse = legacy
	default:
		key, err := externalSecret(fsys, external)
		if err != nil {
			return SecretResolution{}, nil, err
		}
		return SecretResolution{Key: NewSecret([]byte(key)), Source: SecretFromEnvironment, File: file, external: true}, nil, nil
	}
	if inUse != "" {
		if inUse != "SECRET_KEY" {
			raw, _ := readSecretFile(fsys, inUse)
			used = fileSecret(raw)
		}
		msg := "not used: the secret in " + inUse + " stays in use. "
		if used != nil && conflictingSecretFile(fsys, external, string(used)) {
			msg += "The file SECRET_KEY_FILE names holds another one. If the start stops because the secret does not match the database, " + inUse + " is the wrong one, for example created while SECRET_KEY_FILE was not set: remove it while WebSSH is stopped"
		} else {
			msg += "To switch, put the same secret into the file SECRET_KEY_FILE names and remove " + inUse + " while WebSSH is stopped"
		}
		warns = append(warns, Warning{Kind: WarnSecret, Variable: "SECRET_KEY_FILE", Message: msg})
	}
	if !entrypointPlaceholder(env) {
		if conflictingSecretFile(fsys, file, env) {
			warns = append(warns, Warning{Kind: WarnSecret, Variable: "SECRET_KEY", Message: "the secret in " + file + " differs from SECRET_KEY; SECRET_KEY is used, the file only once SECRET_KEY is removed. Remove the file while WebSSH is stopped if it does not belong to the data"})
		}
		return SecretResolution{Key: NewSecret([]byte(env)), Source: SecretFromEnvironment, File: file}, warns, nil
	}
	if env != "" {
		warns = append(warns, Warning{Kind: WarnSecret, Variable: "SECRET_KEY", Message: "the value is a placeholder and counts as not set; the secret in " + file + " is used"})
	}
	res := SecretResolution{Source: SecretFromFile, File: file}
	if file != legacy && isRegularFile(fsys, legacy) {
		if !isRegularFile(fsys, file) {
			return res, warns, configError("DATA_DIR", fmt.Sprintf("a legacy secret exists at %s but DATA_DIR is %s. Copy that file to %s with mode 600 before starting WebSSH.", legacy, dataDir, file))
		}
		a, errA := readSecretFile(fsys, legacy)
		b, errB := readSecretFile(fsys, file)
		if errA != nil || errB != nil || !bytes.Equal(a, b) {
			return res, warns, configError("DATA_DIR", "conflicting secret_key files exist under /app/data and DATA_DIR.")
		}
	}
	if isRegularFile(fsys, file) {
		raw, err := readSecretFile(fsys, file)
		if err != nil {
			return res, warns, fmt.Errorf("config: read %s: %w", file, err)
		}
		key := fileSecret(raw)
		if len(key) > maxExportedSecret {
			return res, warns, configError("SECRET_KEY", file+" is too large to be used as SECRET_KEY")
		}
		res.Key = NewSecret(key)
		warns = append(warns, Warning{Kind: WarnSecret, Message: "Loaded persisted SECRET_KEY from " + file, Routine: RoutineInfo})
		return res, warns, nil
	}
	key, err := randomSecret()
	if err != nil {
		return res, warns, fmt.Errorf("config: generate SECRET_KEY: %w", err)
	}
	if err := create(file, []byte(key+"\n")); errors.Is(err, errNoSecret) {
		return res, warns, configError("SECRET_KEY", "neither SECRET_KEY nor "+file+" is set; set SECRET_KEY to the secret the Python release used")
	} else if err != nil {
		return res, warns, configError("SECRET_KEY", fmt.Sprintf("could not write %s -- mount a writable volume on %s.", file, dataDir))
	}
	res.Key = NewSecret([]byte(key))
	warns = append(warns, Warning{Kind: WarnSecret, Message: "Generated a new SECRET_KEY and persisted it to " + file + ". Keep " + dataDir + " persistent (a volume under Docker) and in every backup; the stored keys and passwords need this file.", Routine: RoutineInfo})
	if existing := existingData(fsys, dataDir); existing != "" {
		warns = append(warns, Warning{Kind: WarnSecret, Variable: "SECRET_KEY", Message: "a new secret was generated although " + existing + " exists; data encrypted with the previous secret cannot be read. If the start stops, set SECRET_KEY or SECRET_KEY_FILE as before and remove " + file})
	}
	return res, warns, nil
}

// fileSecret is the secret a secret file holds: $(cat file) drops NUL
// bytes and every trailing line feed; a carriage return stays part of the
// secret.
func fileSecret(raw []byte) []byte {
	return bytes.TrimRight(bytes.ReplaceAll(raw, []byte{0}, nil), "\n")
}

// externalSecret reads the secret SECRET_KEY_FILE names: a file outside
// the data directory, such as a Docker or Kubernetes secret, so that the
// secret is neither in the environment nor next to the data it protects.
// It takes the place of SECRET_KEY when an installation has neither that
// nor DATA_DIR/secret_key. Whatever is wrong with it stops the
// start: falling back to a generated secret would leave the stored keys
// and passwords unreadable.
func externalSecret(fsys fileSystem, path string) (string, error) {
	if !strings.HasPrefix(path, "/") {
		return "", configError("SECRET_KEY_FILE", "SECRET_KEY_FILE must be an absolute path.")
	}
	unreadable := func(err error) error {
		// The path is named once, not again by the error of the call.
		if pathErr, ok := errors.AsType[*fs.PathError](err); ok {
			err = pathErr.Err
		}
		return configError("SECRET_KEY_FILE", fmt.Sprintf("could not read %s: %v", path, err))
	}
	info, err := fsys.Stat(path)
	switch {
	case err != nil:
		return "", unreadable(err)
	case !info.Mode().IsRegular():
		return "", configError("SECRET_KEY_FILE", path+" is not a regular file")
	case info.Size() > int64(maxExportedSecret):
		return "", configError("SECRET_KEY_FILE", path+" is too large to be used as SECRET_KEY")
	}
	raw, err := readSecretFile(fsys, path)
	if err != nil {
		return "", unreadable(err)
	}
	key := string(fileSecret(raw))
	if entrypointPlaceholder(key) {
		return "", configError("SECRET_KEY_FILE", path+" holds no secret")
	}
	return key, nil
}

// conflictingSecretFile reports a readable secret file that holds another
// secret than env. An unreadable file is left to the start that needs it.
func conflictingSecretFile(fsys fileSystem, file, env string) bool {
	if !isRegularFile(fsys, file) {
		return false
	}
	raw, err := readSecretFile(fsys, file)
	return err == nil && !bytes.Equal(fileSecret(raw), []byte(env))
}

// isRegularFile is the shell test [ -f path ]: the path, links followed,
// is a regular file.
func isRegularFile(fsys fileSystem, path string) bool {
	info, err := fsys.Stat(path)
	return err == nil && info.Mode().IsRegular()
}

func readSecretFile(fsys fileSystem, path string) ([]byte, error) {
	return fsys.ReadFile(path)
}

func existingData(fsys fileSystem, dataDir string) string {
	for _, name := range []string{"app.db", "go"} {
		p := filepath.Join(dataDir, name)
		if _, err := fsys.Lstat(p); err == nil {
			return p
		}
	}
	return ""
}

// createSecretFile publishes a new secret file with mode 0600. The
// content is written and synced under a temporary name first and then
// linked to path, so no process ever reads a partial secret; the link
// fails if path exists in any form, so nothing is replaced and no link is
// followed (the shell redirection of entrypoint.sh did both).
func createSecretFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".secret_key-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := tmp.Chmod(0o600); err != nil {
		return errors.Join(err, tmp.Close())
	}
	if _, err := io.Copy(tmp, bytes.NewReader(data)); err != nil {
		return errors.Join(err, tmp.Close())
	}
	if err := tmp.Sync(); err != nil {
		return errors.Join(err, tmp.Close())
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Link(tmpName, path); err != nil {
		return err
	}
	return syncDir(dir)
}

func syncDir(dir string) (err error) {
	d, err := os.Open(dir) // #nosec G304 -- DATA_DIR
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, d.Close()) }()
	return d.Sync()
}

// Overlay returns the environment as entrypoint.sh hands it to the Python
// process: DATA_DIR resolved, SECRET_KEY taken from the file when it came
// from there, and WEBSSH_SECRET_KEY_SOURCE set.
func (r SecretResolution) Overlay(dataDir string, lookup LookupFunc) LookupFunc {
	return func(name string) (string, bool) {
		switch name {
		case "DATA_DIR":
			return dataDir, true
		case secretSourceVariable:
			return string(r.Source), true
		case "SECRET_KEY":
			if r.Source == SecretFromFile || r.external {
				return string(r.Key.value), true
			}
		}
		return lookup(name)
	}
}

// Bootstrap runs the startup sequence of the container: resolve DATA_DIR,
// let prepare create and restrict the directory (internal/platform), resolve
// the secret, then Load.
func Bootstrap(lookup LookupFunc, prepare func(dataDir string) error) (Config, []Warning, error) {
	return bootstrap(lookup, prepare, createSecretFile)
}

// errNoSecret is the refusal of BootstrapReadOnly when neither SECRET_KEY
// nor DATA_DIR/secret_key holds a secret.
var errNoSecret = errors.New("no secret to read")

// BootstrapReadOnly is Bootstrap for commands that must not write to
// DATA_DIR (`webssh migrate --dry-run`): check only inspects the
// directory, and a missing secret is a configuration error instead of a
// newly generated DATA_DIR/secret_key.
func BootstrapReadOnly(lookup LookupFunc, check func(dataDir string) error) (Config, []Warning, error) {
	return bootstrap(lookup, check, func(string, []byte) error { return errNoSecret })
}

func bootstrap(lookup LookupFunc, prepare func(dataDir string) error, create func(path string, data []byte) error) (Config, []Warning, error) {
	dataDir, err := ResolveDataDir(lookup)
	if err != nil {
		return Config{}, nil, err
	}
	if prepare != nil {
		if err := prepare(dataDir); err != nil {
			return Config{}, nil, err
		}
	}
	sec, warns, err := resolveSecretKey(osFS{}, create, legacySecretKeyFile, dataDir, lookup)
	if err != nil {
		return Config{}, warns, err
	}
	c, more, err := Load(sec.Overlay(dataDir, lookup))
	return c, append(warns, more...), err
}
