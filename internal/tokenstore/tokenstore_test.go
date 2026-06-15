package tokenstore

import (
	"os"
	"path/filepath"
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
