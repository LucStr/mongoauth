package rbac

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/LucStr/pgauth/pkg/rar"
)

// Profile is one of the fixed kinds of access a connection can have: "read" on every served
// database, or "write:<db>" on one.
type Profile string

// Read is the profile that reads every served database.
const Read Profile = "read"

const writePrefix = "write:"

// Write is the profile that writes db.
func Write(db string) Profile { return Profile(writePrefix + db) }

// Database is the database p writes; ok is false for Read.
func (p Profile) Database() (db string, ok bool) { return strings.CutPrefix(string(p), writePrefix) }

// ParseProfile checks the spelling of a profile name, not whether its database is served.
func ParseProfile(s string) (Profile, error) {
	p := Profile(s)
	if p == Read {
		return p, nil
	}
	if db, ok := p.Database(); ok {
		if _, err := rar.ClickHouse.Identifier(db + "/*"); err == nil {
			return p, nil
		}
	}
	return "", fmt.Errorf("profile %q must be read or write:<database>", s)
}

// Profiles are the profiles that serving databases gives, Read first.
func Profiles(databases []string) []Profile {
	out := []Profile{Read}
	for _, db := range databases {
		out = append(out, Write(db))
	}
	return out
}

// needs is the access a connection on p has, which a holder must have completely.
func (p Profile) needs() []rar.Row {
	if db, ok := p.Database(); ok {
		return []rar.Row{{Identifier: db + "/*", Actions: rar.Write}}
	}
	return []rar.Row{{Identifier: "*", Actions: rar.Read}}
}

var (
	ErrNoBinding   = errors.New("no binding grants it")
	ErrTokenRows   = errors.New("the token's authorization_details do not grant it")
	errEnforceable = errors.New("mongoauth can enforce only read or write on * and write on <db>/*")
)

// Enforceable reports why no profile matches row: a MongoDB user is fixed per profile, so a
// collection, a single verb or reading some databases cannot be told apart upstream.
func Enforceable(row rar.Row) error {
	if row.Identifier == "*" && (row.Actions == rar.Read || row.Actions == rar.Write) ||
		strings.HasSuffix(row.Identifier, "/*") && row.Actions == rar.Write {
		return nil
	}
	return fmt.Errorf("%s %s: %w", row.Identifier, row.Actions, errEnforceable)
}

// Allows returns nil when the bindings' rows and the token's rows both cover p completely, more
// specific rows included; otherwise ErrNoBinding or ErrTokenRows with what is missing.
func Allows(p Profile, bound, token []rar.Row) error {
	if rar.Covers(rar.Resolve(bound, token), p.needs()) == nil {
		return nil
	}
	if rar.Covers(bound, p.needs()) != nil {
		return ErrNoBinding
	}
	for _, row := range token {
		if err := Enforceable(row); err != nil && relevant(p, row) {
			return fmt.Errorf("%w: %w", ErrTokenRows, err)
		}
	}
	return fmt.Errorf("%w: %w", ErrTokenRows, rar.Covers(token, p.needs()))
}

// relevant reports whether row touches what p gives, so its refusal explains p's.
func relevant(p Profile, row rar.Row) bool {
	db, ok := p.Database()
	return !ok || row.Identifier == "*" || strings.HasPrefix(row.Identifier, db+"/")
}

// Allowed are the profiles of served that Allows lets through, in order.
func Allowed(served []Profile, bound, token []rar.Row) []Profile {
	return slices.DeleteFunc(slices.Clone(served), func(p Profile) bool { return Allows(p, bound, token) != nil })
}
