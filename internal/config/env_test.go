package config

import (
	"maps"
	"slices"
	"strings"
	"testing"
)

// pythonAnswer is what config.py of the Python release reported for one
// environment.
type pythonAnswer struct {
	Error            string         `json:"error,omitempty"`
	ErrorType        string         `json:"error_type,omitempty"`
	View             map[string]any `json:"view,omitempty"`
	SecurityWarnings []string       `json:"security_warnings,omitempty"`
	SecretKey        string         `json:"secret_key,omitempty"`
	Explicit         []string       `json:"explicit,omitempty"`
	Printed          []string       `json:"printed,omitempty"`
}

type envCase struct {
	Env    map[string]string `json:"env"`
	Python pythonAnswer      `json:"python"`
}

// testSecret is a synthetic SECRET_KEY; "-test-only" keeps secret
// scanners from taking it for a credential.
const testSecret = "0123456789abcdef0123456789abcdef-test-only"

// generatedSecret stands in a recorded answer for the random SECRET_KEY
// the Python release generates without one (DEBUG), so that recordings
// carry no random key material and stay byte-identical when recorded
// again.
const generatedSecret = "<generated>"

func baseEnv() map[string]string {
	return map[string]string{"SECRET_KEY": testSecret, "DATA_DIR": "/app/data"}
}

// pythonOnlyErrors are messages of the Python release that Go words
// differently: urlsplit raises a ValueError without a configuration prefix.
func exactPythonError(a pythonAnswer) bool {
	return strings.HasPrefix(a.Error, "CONFIGURATION ERROR") || strings.HasPrefix(a.Error, "SECURITY ERROR") || strings.Contains(a.Error, "COOKIE_NAME")
}

func lookupMap(env map[string]string) LookupFunc {
	return func(name string) (string, bool) {
		v, ok := env[name]
		return v, ok
	}
}

// compareEnv checks one environment against the Python answer.
func compareEnv(t *testing.T, env map[string]string, py pythonAnswer) bool {
	t.Helper()
	c, warns, view, err := load(lookupMap(env))
	fail := func(format string, args ...any) bool {
		t.Errorf("env %q: "+format, append([]any{env}, args...)...)
		return false
	}
	// Python refuses a limit for one user above its own global default.
	if _, set := env["QUOTA_QUICK_CONNECTION_GLOBAL"]; !set && strings.Contains(py.Error, "QUOTA_QUICK_CONNECTION_PER_USER must be below") {
		return true
	}
	if py.Error != "" {
		if err == nil {
			return fail("Python fails with %q, Go starts", py.Error)
		}
		if exactPythonError(py) && err.Error() != py.Error {
			return fail("Go error %q, Python %q", err, py.Error)
		}
		return true
	}
	if err != nil {
		return fail("Go fails with %q, Python starts", err)
	}
	for key, want := range py.View {
		got, ok := view[key]
		if !ok {
			return fail("Go has no value for %s", key)
		}
		if canonicalJSON(got) != canonicalJSON(want) {
			return fail("%s: Go %s, Python %s", key, canonicalJSON(got), canonicalJSON(want))
		}
	}
	for key := range view {
		if _, ok := py.View[key]; !ok {
			return fail("Go reports %s, Python has no such constant", key)
		}
	}
	var printed, security []string
	for _, w := range warns {
		switch w.Kind {
		case WarnPython:
			printed = append(printed, "WARNING: "+w.Message)
		case WarnInfo:
			printed = append(printed, "INFO: "+w.Message)
		case WarnSecurity:
			security = append(security, w.Message)
		}
	}
	slices.Sort(printed)
	pyPrinted := slices.Sorted(slices.Values(py.Printed))
	if canonicalJSON(nonNil(printed)) != canonicalJSON(nonNil(pyPrinted)) {
		return fail("printed: Go %q, Python %q", printed, py.Printed)
	}
	if canonicalJSON(nonNil(security)) != canonicalJSON(nonNil(py.SecurityWarnings)) {
		return fail("security warnings: Go %q, Python %q", security, py.SecurityWarnings)
	}
	var explicit []string
	for _, name := range py.Explicit {
		if _, known := variables[name]; known {
			explicit = append(explicit, name)
		}
	}
	gotExplicit := slices.Sorted(maps.Keys(c.explicit))
	if canonicalJSON(nonNil(gotExplicit)) != canonicalJSON(nonNil(explicit)) {
		return fail("explicit: Go %q, Python %q", gotExplicit, explicit)
	}
	if py.SecretKey == generatedSecret {
		if c.SecretSource != SecretEphemeral {
			return fail("Python generates a SECRET_KEY, Go takes it from %s", c.SecretSource)
		}
	} else if c.SecretSource != SecretEphemeral && string(c.SecretKey.value) != py.SecretKey {
		return fail("SECRET_KEY differs")
	}
	return true
}

func nonNil(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}

// decidedDefaults are defaults that differ from config.py on purpose:
// 3.5.2 raised the transfer limits to 5 GiB, 3.5.7 the directory
// snapshots of the instance to 32, and the file workspace that opens a
// host with one click the quick connections. They apply to every recorded
// environment that does not set the variable.
var decidedDefaults = map[string]string{
	"MAX_UPLOAD_SIZE":           "5368709120",
	"MAX_DOWNLOAD_SIZE":         "5368709120",
	"MAX_ZIP_DOWNLOAD_SIZE":     "5368709120",
	"QUOTA_TEMP_BYTES_PER_USER": "5368709120",
	"QUOTA_TEMP_BYTES_GLOBAL":   "10737418240",

	"REMOTE_LISTING_SNAPSHOT_MAX_STATES": "32",

	"QUOTA_QUICK_CONNECTION_PER_USER": "10",
	"QUOTA_QUICK_CONNECTION_GLOBAL":   "30",
}

// The checked-in file holds the view of the default environment on its
// first line and then one case per line with only the entries that differ
// from it.
const envVectorFile = "python_env.jsonl"

// TestPythonEnvVectors loads every checked-in environment with Go and
// compares values, errors and warnings with config.py.
func TestPythonEnvVectors(t *testing.T) {
	cases := readJSONLines[envCase](t, envVectorFile)
	if len(cases) < 500 {
		t.Fatalf("only %d vectors", len(cases))
	}
	def := cases[0].Python.View
	failures := 0
	for _, c := range cases {
		if c.Python.Error == "" {
			full := maps.Clone(def)
			maps.Copy(full, c.Python.View)
			for name, value := range decidedDefaults {
				if _, set := c.Env[name]; !set {
					full[name] = value
				}
			}
			c.Python.View = full
		}
		if !compareEnv(t, c.Env, c.Python) {
			if failures++; failures > 20 {
				t.Fatal("too many mismatches")
			}
		}
	}
}
