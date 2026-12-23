package rbac

import (
	"fmt"
	"slices"
	"strings"

	"github.com/LucStr/pgauth/pkg/rar"
)

// Policy is a checked set of roles and bindings, ready to answer access questions.
type Policy struct {
	roles    map[string]*Role
	bindings []*Binding
}

// Compile checks names, role references and, unless databases is nil, that every row names a
// database serve serves; the list is only in the credentials file, which lint never opens.
func Compile(res *Resources, databases []string) (*Policy, Errors) {
	var errs Errors
	p := &Policy{roles: map[string]*Role{}}
	for _, r := range res.Roles {
		if prev, ok := p.roles[r.Name]; ok {
			errs = append(errs, Error{r.Pos, fmt.Sprintf("duplicate %s %s, first defined at %s", RoleKind, r.Name, prev.Pos)})
			continue
		}
		if r.Name != "" {
			p.roles[r.Name] = r
		}
		for _, row := range r.Rows {
			db, _, named := strings.Cut(row.Identifier, "/")
			if databases != nil && named && !slices.Contains(databases, db) {
				errs = append(errs, Error{r.Pos, fmt.Sprintf("row %s names a database that is not served", row.Identifier)})
			}
		}
	}
	seen := map[string]*Binding{}
	for _, b := range res.Bindings {
		if prev, ok := seen[b.Name]; ok && b.Name != "" {
			errs = append(errs, Error{b.Pos, fmt.Sprintf("duplicate %s %s, first defined at %s", BindingKind, b.Name, prev.Pos)})
			continue
		}
		seen[b.Name] = b
		if b.RoleRef != "" && p.roles[b.RoleRef] == nil {
			errs = append(errs, Error{b.RoleRefPos, fmt.Sprintf("roleRef %s names no %s", b.RoleRef, RoleKind)})
		}
		p.bindings = append(p.bindings, b)
	}
	if len(errs) > 0 {
		return nil, errs
	}
	return p, nil
}

// Who is the holder a binding is matched against.
type Who struct {
	User   string
	Groups []string
	// FoldUser compares User subjects case-insensitively (Unicode simple case folding).
	FoldUser bool
}

func (b *Binding) matches(who Who) bool {
	for _, s := range b.Subjects {
		switch {
		case s.Kind == "Group" && slices.Contains(who.Groups, s.Name):
			return true
		case s.Kind != "User" || who.User == "":
		case s.Name == who.User, who.FoldUser && strings.EqualFold(s.Name, who.User):
			return true
		}
	}
	return false
}

// Size reports the number of roles and bindings, for logs.
func (p *Policy) Size() (roles, bindings int) { return len(p.roles), len(p.bindings) }

// Rows are the union of the rows who's bindings give, and those bindings' names in file order.
func (p *Policy) Rows(who Who) (rows []rar.Row, bindings []string) {
	var sets [][]rar.Row
	for _, b := range p.bindings {
		if role := p.roles[b.RoleRef]; role != nil && len(role.Rows) > 0 && b.matches(who) {
			sets = append(sets, role.Rows)
			bindings = append(bindings, b.Name)
		}
	}
	return rar.Union(sets...), bindings
}
