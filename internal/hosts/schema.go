package hosts

import (
	"slices"

	"github.com/bifrost0x/webssh/internal/store"
)

// Schema is the hosts schema (entity E19, E20, E21, A06, A11).
//
// A saved host, jump host or SOCKS5 proxy is one row per record, in the
// order of the user's list (position). Every field the Python release
// knows has a column of its own holding the field's JSON value, or NULL
// when the record does not have the field: legacy values keep their exact
// type and integers of any size survive. Members Python tolerated but does
// not name go to legacy_extra; field_order is the member order of the
// record, so a saved host is sent exactly as it was stored and a field
// this release does not know survives every change. Record IDs are not
// unique keys: the Python stores never enforced that, and the first record
// with an ID wins, as there.
func Schema() store.Schema {
	return store.Schema{Owner: "hosts", Migrations: []store.Migration{{
		Version: 1,
		SQL: `CREATE TABLE hosts_profiles (
	user_id INTEGER NOT NULL CHECK (user_id > 0),
	position INTEGER NOT NULL CHECK (position >= 0),
	field_order TEXT NOT NULL,
	legacy_extra TEXT NOT NULL,
	"id" TEXT, "name" TEXT, "host" TEXT, "port" TEXT, "username" TEXT,
	"auth_type" TEXT, "key_id" TEXT, "jump_host_id" TEXT, "socks_proxy_id" TEXT,
	"startup_mode" TEXT, "startup_commands" TEXT, "command_id" TEXT,
	"command_set_id" TEXT, "parameters_override" TEXT, "use_tmux" TEXT,
	"herdr" TEXT, "use_herdr" TEXT, "group" TEXT, "favorite" TEXT,
	"created_at" TEXT, "updated_at" TEXT, "sort_order" TEXT,
	"platform_icon" TEXT, "detected_platform" TEXT, "greeting_platform" TEXT,
	"detected_services" TEXT, "services_checked_at" TEXT,
	"detected_maintenance" TEXT, "detected_family" TEXT, "detected_os_id" TEXT,
	"detected_os_version" TEXT, "detected_virt" TEXT,
	"detected_container_access" TEXT, "detected_guests" TEXT,
	"detected_graphical" TEXT, "detection_state" TEXT,
	"platform_checked_at" TEXT, "role_override" TEXT,
	"authenticated_greeting" TEXT,
	PRIMARY KEY (user_id, position)
) STRICT;
CREATE INDEX hosts_profiles_by_id ON hosts_profiles (user_id, "id");
CREATE TABLE hosts_jump_hosts (
	user_id INTEGER NOT NULL CHECK (user_id > 0),
	position INTEGER NOT NULL CHECK (position >= 0),
	field_order TEXT NOT NULL,
	legacy_extra TEXT NOT NULL,
	"id" TEXT, "name" TEXT, "host" TEXT, "port" TEXT, "username" TEXT,
	"auth_type" TEXT, "key_id" TEXT, "created_at" TEXT,
	PRIMARY KEY (user_id, position)
) STRICT;
CREATE TABLE hosts_socks_proxies (
	user_id INTEGER NOT NULL CHECK (user_id > 0),
	position INTEGER NOT NULL CHECK (position >= 0),
	field_order TEXT NOT NULL,
	legacy_extra TEXT NOT NULL,
	"id" TEXT, "name" TEXT, "host" TEXT, "port" TEXT, "username" TEXT,
	"auth_type" TEXT, "remote_dns" TEXT, "created_at" TEXT,
	PRIMARY KEY (user_id, position)
) STRICT;
CREATE TABLE hosts_workspace_presets (
	user_id INTEGER PRIMARY KEY CHECK (user_id > 0),
	presets TEXT NOT NULL
) STRICT`,
	}, {
		// The per-host opt-in for the legacy SSH algorithms. The
		// Python release has no such field: it offered them to every host.
		Version: 2,
		SQL: `ALTER TABLE hosts_profiles ADD COLUMN "legacy_algorithms" TEXT;
ALTER TABLE hosts_jump_hosts ADD COLUMN "legacy_algorithms" TEXT`,
	}}}
}

// Column sets of the record tables, in table order. The profile fields are
// _PROFILE_FIELDS of app/profile_manager.py, the SOCKS fields
// _SOCKS_PROXY_FIELDS of app/socks_proxy_manager.py, the jump-host fields
// those add_jump_host writes. legacy_algorithms, runs_webssh,
// require_post_quantum, key_exchange (key_exchange.go), guests (guests.go)
// and network_cards (network_cards.go) are the fields of the Go release that Python does not know.
//
// runs_webssh (3.4.3), require_post_quantum, key_exchange, guests and
// network_cards have no column: they are kept in legacy_extra, which 3.4.2 reads and writes back
// unchanged, so the hosts schema stays at the version 3.4.2 knows and an image-only
// return to 3.4.2 keeps the fields (ADR 0012). A release that does not
// know require_post_quantum keeps it but does not enforce it. A field
// added later goes the same way unless the schema is allowed to move past
// the previous release.
var (
	profileFields = []string{
		"id", "name", "host", "port", "username", "auth_type", "key_id",
		"jump_host_id", "socks_proxy_id", "startup_mode", "startup_commands",
		"command_id", "command_set_id", "parameters_override", "use_tmux",
		"herdr", "use_herdr", "group", "favorite", "created_at", "updated_at",
		"sort_order", "platform_icon", "detected_platform", "greeting_platform",
		"detected_services", "services_checked_at", "detected_maintenance",
		"detected_family", "detected_os_id", "detected_os_version",
		"detected_virt", "detected_container_access", "detected_guests",
		"detected_graphical", "detection_state", "platform_checked_at",
		"role_override", "authenticated_greeting", "legacy_algorithms", "runs_webssh",
		"require_post_quantum", keyExchangeField, guestsField, macsField,
	}
	// extraProfileFields are the known profile fields stored in
	// legacy_extra instead of a column of their own.
	extraProfileFields = []string{"runs_webssh", "require_post_quantum", keyExchangeField, guestsField, macsField}
	jumpFields         = []string{"id", "name", "host", "port", "username", "auth_type", "key_id", "created_at", "legacy_algorithms"}
	socksFields        = []string{"id", "name", "host", "port", "username", "auth_type", "remote_dns", "created_at"}
)

// table is one record table and its known fields.
type table struct {
	name   string
	fields []string
}

var (
	profileTable = table{"hosts_profiles", slices.DeleteFunc(slices.Clone(profileFields), func(f string) bool {
		return slices.Contains(extraProfileFields, f)
	})}
	jumpTable  = table{"hosts_jump_hosts", jumpFields}
	socksTable = table{"hosts_socks_proxies", socksFields}
)
