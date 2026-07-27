// Package tokenstore persists OAuth tokens to a 0600 file. It refuses to read
// a token file whose permissions are looser than 0600 (fail-closed).
//
// Production note: an OS keychain (macOS Keychain / Windows Credential Manager
// / Linux Secret Service) is the stronger choice. This file-based 0600 store is
// a deliberate, documented trade-off for a self-contained, cross-platform demo.
package tokenstore

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// Tokens is the persisted credential set.
type Tokens struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	IDToken      string `json:"id_token"`
}

// Save writes tokens to path with 0600 permissions, atomically and durably. It
// writes to a temp file in the same directory (created 0600), flushes it, and
// renames it into place, so the result is always 0600 even if path already
// existed with looser perms, and no crash leaves a partially-written token file.
//
// Two flushes, not one. The rename is atomic on its own, which is what stops a
// reader from ever seeing half a file, but atomic is not the same as durable:
// after a power cut the kernel may have published the rename while the bytes it
// points at are still in the page cache. Syncing the file makes the bytes
// durable; syncing the directory makes the rename that publishes them durable.
// The directory sync is best-effort because Windows cannot flush a directory
// handle -- there the file sync still holds and the rename falls back to
// whatever the filesystem orders on its own.
func Save(path string, t Tokens) error {
	b, err := json.Marshal(t)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".tokens-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	// CreateTemp makes the file 0600 already; be explicit in case of umask quirks.
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	syncDir(dir)
	return nil
}

// syncDir flushes the directory entry created by the rename above. It is
// deliberately best-effort: on Windows a directory handle cannot be flushed and
// Sync returns an error, and a failure here costs durability of the rename, not
// the integrity of the file the rename already published.
func syncDir(dir string) {
	d, err := os.Open(dir)
	if err != nil {
		return
	}
	_ = d.Sync()
	_ = d.Close()
}

// Load reads tokens from path, refusing files with permissions looser than 0600.
func Load(path string) (Tokens, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return Tokens{}, err
	}
	if perm := fi.Mode().Perm(); perm&0o077 != 0 {
		return Tokens{}, fmt.Errorf("refusing to read token file with insecure perms %o (want 0600)", perm)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return Tokens{}, err
	}
	var t Tokens
	if err := json.Unmarshal(b, &t); err != nil {
		return Tokens{}, err
	}
	return t, nil
}
