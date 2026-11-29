package legacy

import (
	"context"
	"os"
	"path/filepath"
)

// keptEntity is an entity a build without its area leaves in the legacy
// data (KEEP-IN-PLACE), with the area that migrates it.
type keptEntity struct {
	entity, phase string
	count         func(ctx context.Context, src *Source) (int, error)
}

func pendingEntities(backupTempDir string) []keptEntity {
	return []keptEntity{
		{"E03", "ldap", identityCount("ldap")},
		{"E05", "oidc", identityCount("oidc")},
		{"E15", "schedules", func(ctx context.Context, src *Source) (int, error) {
			return countTable(ctx, src, "automation_schedules")
		}},
		{"E22", "smb", storeItems("smb_shares")},
		{"E26", "commands", storeItems("commands")},
		{"E27", "commands", storeItems("command_sets")},
		{"E29", "automation", storeItems("automation")},
		{"E30", "credentials", storeFiles("automation_vault")},
		{"E31", "automation", storeItems("automation_runs")},
		{"E32", "credentials", storeItems("credentials")},
		{"E37", "ldap", func(_ context.Context, src *Source) (int, error) {
			return countRuntimeFiles(src, ".ldap-revocation-fences"), nil
		}},
		{"E39", "backup", func(_ context.Context, src *Source) (int, error) { return backupOperations(backupTempDir, src) }},
		{"A10", "backup", func(_ context.Context, src *Source) (int, error) { return restoreStatusFiles(backupTempDir, src) }},
	}
}

func identityCount(provider string) func(context.Context, *Source) (int, error) {
	return func(ctx context.Context, src *Source) (int, error) {
		ids, err := src.ExternalIdentities(ctx)
		n := 0
		for _, e := range ids {
			if e.Provider == provider {
				n++
			}
		}
		return n, err
	}
}

// storeItems counts the records of one per-user store over all accounts.
// A store Python cannot read stops the migration, as it would show the
// store as damaged.
func storeItems(store string) func(context.Context, *Source) (int, error) {
	return func(ctx context.Context, src *Source) (int, error) {
		rows, err := src.AccountRows(ctx)
		if err != nil {
			return 0, err
		}
		n := 0
		for _, a := range rows {
			doc, found, err := userStore(src, a.ID, store)
			if err != nil {
				return 0, err
			}
			if found {
				n += doc.records(storeListKey(store))
			}
		}
		return n, nil
	}
}

// storeListKey is the list key of the per-user store named store.
func storeListKey(store string) string {
	for _, spec := range userStores {
		if spec.name == store {
			return spec.listKey
		}
	}
	return ""
}

// storeFiles counts the accounts that have the store.
func storeFiles(store string) func(context.Context, *Source) (int, error) {
	return func(ctx context.Context, src *Source) (int, error) {
		rows, err := src.AccountRows(ctx)
		if err != nil {
			return 0, err
		}
		n := 0
		for _, a := range rows {
			_, found, err := userStore(src, a.ID, store)
			if err != nil {
				return 0, err
			}
			if found {
				n++
			}
		}
		return n, nil
	}
}

// backupOperations counts the entries of this installation's namespace
// below BACKUP_TEMP_DIR (operations, snapshots, restore leftovers).
func backupOperations(backupTempDir string, src *Source) (int, error) {
	ns, ok := backupNamespace(backupTempDir, src)
	if !ok {
		return 0, nil
	}
	entries, err := os.ReadDir(ns)
	if err != nil {
		return 0, nil //nolint:nilerr // a missing or unreadable namespace holds nothing to count
	}
	return len(entries), nil
}

// restoreStatusFiles is 1 when the namespace holds a restore status file.
// An unfinished restore has already stopped the migration (A10).
func restoreStatusFiles(backupTempDir string, src *Source) (int, error) {
	ns, ok := backupNamespace(backupTempDir, src)
	if !ok {
		return 0, nil
	}
	if _, err := os.Lstat(filepath.Join(ns, "restore-status.json")); err == nil {
		return 1, nil
	}
	return 0, nil
}

func backupNamespace(backupTempDir string, src *Source) (string, bool) {
	if backupTempDir == "" {
		return "", false
	}
	ns, err := BackupNamespace(backupTempDir, src.root.Name())
	return ns, err == nil
}
