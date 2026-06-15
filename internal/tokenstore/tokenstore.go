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

// Save writes tokens to path with 0600 permissions, atomically. It writes to a
// temp file in the same directory (created 0600) and renames it into place, so
// the result is always 0600 even if path already existed with looser perms, and
// a crash never leaves a partially-written token file.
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
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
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
