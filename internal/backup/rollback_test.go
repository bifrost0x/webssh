package backup

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/bifrost0x/webssh/internal/keyring"
)

// crashAt runs an activation that ends at a checkpoint like a killed
// process.
func crashAt(t *testing.T, in *Installation, p string) {
	t.Helper()
	crashed := func() (crash bool) {
		defer func() { crash = recover() != nil }()
		_, _ = activate(in.DataDir, time.Now, func(at string) {
			if at == p {
				panic("crash")
			}
		})
		return false
	}()
	if !crashed {
		t.Fatalf("checkpoint %s not reached", p)
	}
}

func assertRolledBack(t *testing.T, in *Installation) {
	t.Helper()
	goDir := filepath.Join(in.DataDir, keyring.GoDirName)
	j, err := ReadJournal(goDir)
	if err != nil || j.State != RestoreFailed {
		t.Fatalf("journal %+v, %v", j, err)
	}
	if got := marks(t, filepath.Join(goDir, keyring.DatabaseName)); len(got) != 1 || got[0] != "live" {
		t.Fatalf("database after rollback: %v", got)
	}
	_, live, err := keyring.MaterialLocation(in.DataDir, false)
	if err != nil || !bytes.Equal(live, in.Material) {
		t.Fatalf("material after rollback: %v", err)
	}
	assertNoLeftovers(t, in.DataDir)
}

// A crash at any point of a rollback ends, after the next start, in the
// original state, whether or not the cause of the failure is gone by then.
func TestRollbackCrashAtEveryPoint(t *testing.T) {
	t.Parallel()
	for _, p := range []string{PointRollbackStarted, PointRestoredAside, PointDatabaseBack, PointRollbackDone} {
		for name, repaired := range map[string]bool{"cause persists": false, "cause gone": true} {
			t.Run(p+"/"+name, func(t *testing.T) {
				t.Parallel()
				in := installation(t, testSecret, "live")
				st, material, _ := stageForeign(t, in, "broken")
				if err := os.WriteFile(st.Material, []byte("short"), 0o600); err != nil {
					t.Fatal(err)
				}
				crashAt(t, in, p)
				if repaired {
					if err := os.WriteFile(st.Material, material, 0o600); err != nil {
						t.Fatal(err)
					}
				}
				if j, err := Activate(in.DataDir, time.Now); err == nil || j.State != RestoreFailed {
					t.Fatalf("%+v, %v", j, err)
				}
				assertRolledBack(t, in)
			})
		}
	}
}

// A rollback whose outcome cannot be recorded is finished by the next
// start, not taken for a completed restore.
func TestRollbackWithoutJournal(t *testing.T) {
	t.Parallel()
	in := installation(t, testSecret, "live")
	st, _, _ := stageForeign(t, in, "broken")
	if err := os.WriteFile(st.Material, []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	// A directory in the place of the temporary file fails the write.
	block := filepath.Join(in.DataDir, keyring.GoDirName, ".restore-status.tmp")
	if err := os.MkdirAll(filepath.Join(block, "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := Activate(in.DataDir, time.Now); err == nil {
		t.Fatal("the journal was written")
	}
	if !exists(st.Dir) {
		t.Fatal("the staging directory is gone while the journal says in progress")
	}
	if err := os.RemoveAll(block); err != nil {
		t.Fatal(err)
	}
	if j, err := Activate(in.DataDir, time.Now); err == nil || j.State != RestoreFailed {
		t.Fatalf("%+v, %v", j, err)
	}
	assertRolledBack(t, in)
}

// An activation that stops between the side files and the database puts
// the side files back beside it.
func TestRollbackReturnsSideFiles(t *testing.T) {
	t.Parallel()
	in := installation(t, testSecret, "live")
	st, _, _ := stageForeign(t, in, "broken")
	db := filepath.Join(in.DataDir, keyring.GoDirName, keyring.DatabaseName)
	for _, s := range []string{"-wal", "-shm"} {
		if err := os.WriteFile(db+s, []byte("side"+s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// A directory in the place of the second side file fails its move.
	if err := os.MkdirAll(filepath.Join(st.Dir, previousDBName+"-shm", "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := Activate(in.DataDir, time.Now); err == nil {
		t.Fatal("the activation succeeded")
	}
	if got, err := os.ReadFile(db + "-wal"); err != nil || string(got) != "side-wal" {
		t.Fatalf("side file after rollback: %q, %v", got, err)
	}
}

// A failed restore into an installation without a database leaves none, at
// every crash point.
func TestRollbackWithoutPreviousDatabase(t *testing.T) {
	t.Parallel()
	for _, p := range []string{"", PointRollbackStarted, PointRestoredAside, PointRollbackDone} {
		t.Run("crash at "+p, func(t *testing.T) {
			t.Parallel()
			in := installation(t, testSecret, "live")
			st, _, _ := stageForeign(t, in, "broken")
			db := filepath.Join(in.DataDir, keyring.GoDirName, keyring.DatabaseName)
			if err := os.Remove(db); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(st.Material, []byte("short"), 0o600); err != nil {
				t.Fatal(err)
			}
			if p != "" {
				crashAt(t, in, p)
			}
			if j, err := Activate(in.DataDir, time.Now); err == nil || j.State != RestoreFailed {
				t.Fatalf("%+v, %v", j, err)
			}
			if exists(db) {
				t.Fatal("the restored database stayed in place")
			}
			assertNoLeftovers(t, in.DataDir)
		})
	}
}

// An earlier release left no markers. A rollback it had started, with the
// previous database still aside or already back, is continued.
func TestRollbackOfAnEarlierRelease(t *testing.T) {
	t.Parallel()
	for name, back := range map[string]bool{"previous database aside": false, "previous database back": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			in := installation(t, testSecret, "live")
			st, _, _ := stageForeign(t, in, "broken")
			db := filepath.Join(in.DataDir, keyring.GoDirName, keyring.DatabaseName)
			prev := filepath.Join(st.Dir, previousDBName)
			moves := [][2]string{{db, prev}, {filepath.Join(st.Dir, keyring.DatabaseName), filepath.Join(st.Dir, failedDBName)}}
			if back {
				moves = append(moves, [2]string{prev, db})
			}
			for _, m := range moves {
				if err := os.Rename(m[0], m[1]); err != nil {
					t.Fatal(err)
				}
			}
			if j, err := Activate(in.DataDir, time.Now); err == nil || j.State != RestoreFailed {
				t.Fatalf("%+v, %v", j, err)
			}
			assertRolledBack(t, in)
		})
	}
}

// It also removed the staging directory when it could not record the
// outcome of its rollback; the installation must still start.
func TestRollbackOfAnEarlierReleaseWithoutStaging(t *testing.T) {
	t.Parallel()
	in := installation(t, testSecret, "live")
	st, _, _ := stageForeign(t, in, "broken")
	if err := discardStaged(st); err != nil {
		t.Fatal(err)
	}
	if j, err := Activate(in.DataDir, time.Now); err == nil || j.State != RestoreFailed {
		t.Fatalf("%+v, %v", j, err)
	}
	assertRolledBack(t, in)
}

// The removal of the staging directory after a rollback of an earlier
// release was interrupted: the live database is the original one.
func TestRollbackOfAnEarlierReleasePartlyRemoved(t *testing.T) {
	t.Parallel()
	in := installation(t, testSecret, "live")
	st, _, _ := stageForeign(t, in, "broken")
	if err := os.Remove(filepath.Join(st.Dir, keyring.DatabaseName)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(st.Material, []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	if j, err := Activate(in.DataDir, time.Now); err == nil || j.State != RestoreFailed {
		t.Fatalf("%+v, %v", j, err)
	}
	assertRolledBack(t, in)
}

// A copy of the previous material that was cut off is written again.
func TestInterruptedCopyIsNotTrusted(t *testing.T) {
	t.Parallel()
	in := installation(t, testSecret, "live")
	st, _, _ := stageForeign(t, in, "broken")
	previous := previousMaterialPath(in.MaterialPath, "broken")
	if err := os.WriteFile(previous+".tmp", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	crashAt(t, in, PointPreviousMaterial)
	if kept, err := os.ReadFile(previous); err != nil || !bytes.Equal(kept, in.Material) || exists(previous+".tmp") {
		t.Fatalf("copy of the previous material: %d bytes, %v", len(kept), err)
	}
	if err := os.WriteFile(st.Material, []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	if j, err := Activate(in.DataDir, time.Now); err == nil || j.State != RestoreFailed {
		t.Fatalf("%+v, %v", j, err)
	}
	assertRolledBack(t, in)
}
