package tokenstore

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestSaveThenLoad_roundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "t.tokens.json")
	in := Tokens{AccessToken: "at", RefreshToken: "rt", IDToken: "it"}
	if err := Save(path, in); err != nil {
		t.Fatalf("save: %v", err)
	}
	out, err := Load(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if out != in {
		t.Fatalf("round-trip mismatch: %+v != %+v", out, in)
	}
}

func TestSave_writes0600(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "t.tokens.json")
	if err := Save(path, Tokens{AccessToken: "at"}); err != nil {
		t.Fatalf("save: %v", err)
	}
	fi, _ := os.Stat(path)
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("want 0600, got %o", fi.Mode().Perm())
	}
}

func TestLoad_refusesInsecurePerms(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "t.tokens.json")
	if err := Save(path, Tokens{AccessToken: "at"}); err != nil {
		t.Fatalf("save: %v", err)
	}
	// Loosen perms to group/world readable.
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("Load must refuse a token file with perms looser than 0600")
	}
}

func TestSave_overwritesPreexistingLoosePermsTo0600(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "t.tokens.json")
	// Pre-create the target with world/group-readable perms.
	if err := os.WriteFile(path, []byte(`{"access_token":"old"}`), 0o644); err != nil {
		t.Fatalf("precreate: %v", err)
	}
	if err := Save(path, Tokens{AccessToken: "new"}); err != nil {
		t.Fatalf("save: %v", err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("Save must enforce 0600 even when file pre-existed; got %o", fi.Mode().Perm())
	}
	// And the new content must be loadable (and readable, since now 0600).
	out, err := Load(path)
	if err != nil {
		t.Fatalf("load after overwrite: %v", err)
	}
	if out.AccessToken != "new" {
		t.Fatalf("want new content, got %+v", out)
	}
}

func TestSave_leavesNoTempFileBehind(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "t.tokens.json")
	if err := Save(path, Tokens{AccessToken: "at"}); err != nil {
		t.Fatalf("save: %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != "t.tokens.json" {
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("Save must leave only the target file; got %v", names)
	}
}

// The directory sync after the rename is best-effort by design: Windows cannot
// flush a directory handle. This pins that contract on Unix by removing read
// permission from the directory, which is exactly what makes opening it fail
// while still permitting the create and rename Save needs.
func TestSave_succeedsWhenDirectorySyncIsImpossible(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("directory permissions do not gate opening a directory on Windows")
	}
	if os.Geteuid() == 0 {
		t.Skip("running as root bypasses the permission check this test relies on")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "t.tokens.json")
	// Write+execute only: Save can create the temp file and rename it, but
	// syncDir's os.Open must fail.
	if err := os.Chmod(dir, 0o300); err != nil {
		t.Fatalf("chmod dir: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) }) // let t.TempDir clean up
	if _, err := os.Open(dir); err == nil {
		t.Skip("directory is still openable; the filesystem does not enforce these perms")
	}
	if err := Save(path, Tokens{AccessToken: "at"}); err != nil {
		t.Fatalf("Save must not fail when the directory cannot be synced: %v", err)
	}
}
