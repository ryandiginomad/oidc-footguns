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
)

// Tokens is the persisted credential set.
type Tokens struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	IDToken      string `json:"id_token"`
}

// Save writes tokens to path with 0600 permissions.
func Save(path string, t Tokens) error {
	b, err := json.Marshal(t)
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o600)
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
