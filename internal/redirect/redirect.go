// Package redirect validates redirect URIs against an exact-match allowlist.
// Exact match only: prefix/substring matching is bypassable and forbidden.
package redirect

// Allowlist holds the set of permitted redirect URIs.
type Allowlist struct {
	set map[string]struct{}
}

// NewAllowlist builds an Allowlist from the given exact URIs.
func NewAllowlist(uris []string) *Allowlist {
	s := make(map[string]struct{}, len(uris))
	for _, u := range uris {
		s[u] = struct{}{}
	}
	return &Allowlist{set: s}
}

// Allowed reports whether uri is an exact member of the allowlist.
func (a *Allowlist) Allowed(uri string) bool {
	if uri == "" {
		return false
	}
	_, ok := a.set[uri]
	return ok
}
