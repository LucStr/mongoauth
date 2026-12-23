package rbac

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/LucStr/pgauth/pkg/rar"
)

var databases = []string{"catalog", "orders"}

const header = "apiVersion: mongoauth.dev/v1alpha1\n"

// twoRoles are the roles the store tests bind: read and write everywhere.
const twoRoles = header + "kind: MongoRole\nmetadata: {name: all.read}\nspec: {rows: [{identifier: '*', actions: [read]}]}\n---\n" +
	header + "kind: MongoRole\nmetadata: {name: all.write}\nspec: {rows: [{identifier: '*', actions: [write]}]}\n---\n"

func role(name, rows string) string {
	return header + "kind: MongoRole\nmetadata: {name: " + name + "}\nspec: {rows: [" + rows + "]}\n---\n"
}

func binding(name, role, subject string) string {
	return header + "kind: MongoRoleBinding\nmetadata: {name: " + name + "}\nspec: {roleRef: {kind: MongoRole, name: " + role + "}, subjects: [" + subject + "]}\n---\n"
}

func TestLint(t *testing.T) {
	const cannot = "mongoauth can enforce only read or write on * and write on <db>/*"
	tests := []struct {
		name      string
		yaml      string
		databases []string // nil: as lint, which does not know them
		want      []string // each a substring of one error, in order; empty = valid
	}{
		{"enforceable rows", role("x", `{identifier: "*", actions: [read]}, {identifier: orders/*, actions: [write]}, {identifier: catalog/*, actions: [read, append, modify, remove]}`) +
			role("admin", `{identifier: "*", actions: [write]}`) + role("nobody", "") + binding("b", "x", "{kind: Group, name: g}"), databases, nil},
		{"a collection", role("x", "{identifier: orders/items, actions: [write]}"), nil, []string{"orders/items [read,append,modify,remove]: " + cannot}},
		{"one verb", role("x", "{identifier: orders/*, actions: [append]}"), nil, []string{"orders/* [append]: " + cannot}},
		{"reading one database", role("x", "{identifier: orders/*, actions: [read]}"), nil, []string{"orders/* [read]: " + cannot}},
		{"an exclusion", role("x", `{identifier: "*", actions: [write]}, {identifier: orders/*, actions: []}`), nil, []string{"orders/* []: " + cannot}},
		{"one verb everywhere", role("x", `{identifier: "*", actions: [append]}`), nil, []string{"* [append]: " + cannot}},
		{"a database that is not served", role("x", "{identifier: billing/*, actions: [write]}"), databases, []string{"row billing/* names a database that is not served"}},
		{"the same without the list", role("x", "{identifier: billing/*, actions: [write]}"), nil, nil},
		{"malformed rows", role("x", "{identifier: a/b/c, actions: [read]}, {identifier: '*', actions: [Read]}, {identifier: '*', actions: [read], tables: [x]}"), nil,
			[]string{"bad identifier", `unknown action "Read"`, "unknown field spec.rows[].tables"}},
		{"the same row twice", role("x", "{identifier: '*', actions: [read]}, {identifier: '*', actions: [write]}"), nil, []string{"duplicate identifier: *"}},
		{"named roles are not a thing here", header + "kind: MongoRole\nmetadata: {name: x}\nspec: {rows: [], roles: []}\n", nil, []string{"unknown field spec.roles"}},
		{"no built-in roles", binding("x", "orders.write", "{kind: User, name: a}"), databases, []string{"roleRef orders.write names no MongoRole"}},
		{"duplicate names", role("x", "") + role("x", "") + binding("b", "x", "{kind: User, name: a}") + binding("b", "x", "{kind: User, name: a}"), nil,
			[]string{"duplicate MongoRole x, first defined at a.yaml:1", "duplicate MongoRoleBinding b"}},
		{"bad subject kind", role("x", "") + binding("b", "x", "{kind: ServiceAccount, name: a}"), nil, []string{"must be User or Group"}},
		{"wrong apiVersion and kind", "apiVersion: chauth.dev/v1alpha1\nkind: ChRole\nmetadata: {name: x}\nspec: {}\n", nil,
			[]string{"a.yaml:1: apiVersion must be mongoauth.dev/v1alpha1", "a.yaml:2: kind must be MongoRole or MongoRoleBinding"}},
		{"a field given twice", header + "kind: MongoRole\nmetadata: {name: x}\nspec:\n  rows: []\n  rows: [{identifier: '*', actions: [write]}]\n", nil, []string{"a.yaml:6: field spec.rows is given twice"}},
		{"an alias for an action", header + "kind: MongoRole\nmetadata: {name: &write read}\nspec: {rows: [{identifier: '*', actions: [*write]}]}\n", nil, []string{"actions must be plain strings", "* []: " + cannot}},
		{"an alias for a key", header + "kind: MongoRole\nmetadata: {name: &rows x}\nspec: {*rows : []}\n", nil, []string{"spec has a key that is not a plain string", "spec.rows is required"}},
		{"an action that is no string", role("x", "{identifier: '*', actions: [read, 1]}"), nil, []string{"actions must be plain strings"}},
		{"a name that is no string", header + "kind: MongoRole\nmetadata: {name: true}\nspec: {rows: []}\n", nil, []string{"metadata.name must be a non-empty string"}},
		{"empty file", "# nothing\n---\n", nil, []string{"a.yaml:1: file has no MongoRole or MongoRoleBinding"}},
		{"broken YAML", header + "kind: MongoRole\nmetadata: {name: x\n", nil, []string{"a.yaml:2: yaml: line 2:"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Load([]File{{Name: "a.yaml", Data: []byte(tt.yaml)}}, tt.databases)
			var got []string
			if err != nil {
				got = strings.Split(err.Error(), "\n")
			}
			if len(got) != len(tt.want) {
				t.Fatalf("errors:\n%s\nwant %d matching %q", strings.Join(got, "\n"), len(tt.want), tt.want)
			}
			for i := range got {
				if !strings.Contains(got[i], tt.want[i]) {
					t.Errorf("error %d = %q, want it to contain %q", i, got[i], tt.want[i])
				}
			}
		})
	}
}

// TestAllowed: a profile opens only when bindings and token both cover it completely.
func TestAllowed(t *testing.T) {
	row := func(id string, a rar.Actions) rar.Row { return rar.Row{Identifier: id, Actions: a} }
	const none rar.Actions = 0
	admin, viewer := []rar.Row{row("*", rar.Write)}, []rar.Row{row("*", rar.Read)}
	tests := []struct {
		name         string
		bound, token []rar.Row
		want         string
		read         error // why read is refused
	}{
		{"read", viewer, viewer, "read", nil},
		{"write needs both", viewer, admin, "read", nil},
		{"write", admin, admin, "read write:catalog write:orders", nil},
		{"a run", admin, []rar.Row{row("*", rar.Read), row("orders/*", rar.Write)}, "read write:orders", nil},
		{"bindings add up", rar.Union(viewer, []rar.Row{row("orders/*", rar.Write)}), admin, "read write:orders", nil},
		{"one database only", admin, []rar.Row{row("orders/*", rar.Write)}, "write:orders", ErrTokenRows},
		{"every served database is not *", admin, []rar.Row{row("orders/*", rar.Write), row("catalog/*", rar.Write)}, "write:catalog write:orders", ErrTokenRows},
		{"a collection taken out", admin, []rar.Row{row("*", rar.Write), row("orders/secret", none)}, "write:catalog", ErrTokenRows},
		{"a database below read", admin, []rar.Row{row("*", rar.Read), row("orders/*", rar.Append)}, "", ErrTokenRows},
		{"nothing in the token", admin, nil, "", ErrTokenRows},
		{"no binding", nil, admin, "", ErrNoBinding},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got []string
			for _, p := range Allowed(Profiles(databases), tt.bound, tt.token) {
				got = append(got, string(p))
			}
			if strings.Join(got, " ") != tt.want {
				t.Errorf("allowed %v, want %s", got, tt.want)
			}
			if err := Allows(Read, tt.bound, tt.token); !errors.Is(err, tt.read) {
				t.Errorf("read: %v, want %v", err, tt.read)
			}
		})
	}
}

func TestParseProfile(t *testing.T) {
	for s, ok := range map[string]bool{"read": true, "write:orders": true, "write:": false, "write": false, "": false, "write:*": false, "write:a/b": false, "write:a b": false, "Read": false} {
		if _, err := ParseProfile(s); (err == nil) != ok {
			t.Errorf("%q: %v", s, err)
		}
	}
}

// TestRows: only matching bindings count, and a holder without a group is matched by none.
func TestRows(t *testing.T) {
	p, err := Load([]File{{Name: "a.yaml", Data: []byte(twoRoles + binding("team", "all.read", "{kind: Group, name: team}") +
		binding("alice", "all.write", "{kind: User, name: alice@example.com}"))}}, databases)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		who      Who
		rows     int
		bindings []string
	}{
		{Who{User: "alice@example.com", Groups: []string{"team"}}, 1, []string{"team", "alice"}},
		{Who{User: "bob@example.com", Groups: []string{"team"}}, 1, []string{"team"}},
		{Who{User: "bob@example.com"}, 0, nil},
		{Who{User: "team", Groups: []string{""}}, 0, nil},
		{Who{}, 0, nil},
	}
	for _, tt := range tests {
		rows, bindings := p.Rows(tt.who)
		if len(rows) != tt.rows || !slices.Equal(bindings, tt.bindings) {
			t.Errorf("%+v: %v %v", tt.who, rows, bindings)
		}
	}
}

func TestUserMatching(t *testing.T) {
	b := &Binding{Subjects: []Subject{{Kind: "User", Name: "Tom_Mitchell@example.com"}}}
	tests := []struct {
		user string
		fold bool
		want bool
	}{
		{"Tom_Mitchell@example.com", false, true},
		{"tom_mitchell@example.com", false, false},
		{"tom_mitchell@example.com", true, true},
		{"TOM_MITCHELL@EXAMPLE.COM", true, true},
		{"tom.mitchell@example.com", true, false},
	}
	for _, tt := range tests {
		if got := b.matches(Who{User: tt.user, FoldUser: tt.fold}); got != tt.want {
			t.Errorf("user %q fold %v: match = %v, want %v", tt.user, tt.fold, got, tt.want)
		}
	}
}

func TestReloadWaitsForFilesToSettle(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bindings.yaml")
	write := func(user string) {
		b := twoRoles + header + "kind: MongoRoleBinding\nmetadata: {name: alice}\nspec:\n  roleRef: {kind: MongoRole, name: all.read}\n" +
			"  subjects: [{kind: User, name: " + user + "}]\n"
		if err := os.WriteFile(path, []byte(b), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	store := NewStore(databases, slog.New(slog.NewTextHandler(io.Discard, nil)))
	write("first@example.com")

	// The file changes between the two reads: not settled, nothing to load yet.
	store.sleep = func(time.Duration) { write("second@example.com") }
	if _, settled, err := store.readSettled(dir); err != nil || settled {
		t.Fatalf("settled = %v, err %v; want a changing file left for the next tick", settled, err)
	}

	store.sleep = func(time.Duration) {}
	files, settled, err := store.readSettled(dir)
	if err != nil || !settled {
		t.Fatalf("settled = %v, err %v; want two identical reads to settle", settled, err)
	}
	if err := store.Update(files); err != nil {
		t.Fatal(err)
	}
	if l := levelOf(store.Policy(), "second@example.com"); l != "read" {
		t.Fatalf("level = %q, want read from the settled file", l)
	}
}

func TestLastValidWins(t *testing.T) {
	dir := t.TempDir()
	// Replace the file atomically, as a ConfigMap update does: an in-place write can be read while
	// empty, and an empty set is valid, so the watcher would load "no bindings" in between.
	write := func(content string) {
		tmp := filepath.Join(dir, ".bindings.tmp")
		if err := os.WriteFile(tmp, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmp, filepath.Join(dir, "bindings.yaml")); err != nil {
			t.Fatal(err)
		}
	}
	bindTo := func(role string) string {
		return twoRoles + header + "kind: MongoRoleBinding\nmetadata: {name: alice}\nspec:\n  roleRef: {kind: MongoRole, name: " + role +
			"}\n  subjects: [{kind: User, name: alice@example.com}]\n"
	}
	level := func(s *Store) string {
		if s.Policy() == nil {
			return ""
		}
		return levelOf(s.Policy(), "alice@example.com")
	}
	waitFor := func(what string, ok func() bool) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for !ok() {
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for %s", what)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	store := NewStore(databases, slog.New(slog.NewTextHandler(io.Discard, nil)))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	write(bindTo("missing"))
	go store.WatchDir(ctx, dir, 20*time.Millisecond)
	waitFor("the first invalid set to be rejected", func() bool { return store.Status().Rejected != nil })
	if store.Status().Loaded || store.Policy() != nil {
		t.Fatal("an invalid first set must leave serve without rules")
	}

	write(bindTo("all.read"))
	waitFor("the valid set to load", func() bool { return store.Status().Loaded && store.Status().Rejected == nil })
	if level(store) != "read" {
		t.Fatalf("level = %q, want read", level(store))
	}

	write("")
	waitFor("the emptied file to be rejected", func() bool { return store.Status().Rejected != nil })
	if level(store) != "read" {
		t.Fatalf("after emptying the file: level %v, want the previous set (read) still live", level(store))
	}
	write(bindTo("all.read"))
	waitFor("the restored set to clear the rejection", func() bool { return store.Status().Rejected == nil })

	write(bindTo("all.write") + "  extra: field\n")
	waitFor("the bad change to be rejected", func() bool { return store.Status().Rejected != nil })
	if !store.Status().Loaded || level(store) != "read" {
		t.Fatalf("after a rejected change: loaded %v, level %v; want the previous set (read) still live", store.Status().Loaded, level(store))
	}

	write(bindTo("all.write"))
	waitFor("the fixed set to load", func() bool { return store.Status().Rejected == nil })
	if level(store) != "write" {
		t.Fatalf("level = %q, want write", level(store))
	}
}

// TestRulesDirGone: a missing, unreadable or emptied directory is a rejected load, at startup and
// at reload; the last valid set stays live.
func TestRulesDirGone(t *testing.T) {
	valid := twoRoles + header + "kind: MongoRoleBinding\nmetadata: {name: alice}\nspec:\n  roleRef: {kind: MongoRole, name: all.read}\n" +
		"  subjects: [{kind: User, name: alice@example.com}]\n"
	tests := []struct {
		name     string
		breakDir func(dir string) error
	}{
		{"missing", os.RemoveAll},
		{"unreadable", func(dir string) error { return os.Chmod(dir, 0) }},
		{"no rule files", func(dir string) error {
			if err := os.Remove(filepath.Join(dir, "rules.yaml")); err != nil {
				return err
			}
			return os.WriteFile(filepath.Join(dir, "kustomization.yaml"), []byte("resources: []\n"), 0o600)
		}},
	}
	for _, tt := range tests {
		for _, phase := range []string{"startup", "reload"} {
			t.Run(tt.name+" at "+phase, func(t *testing.T) {
				dir := filepath.Join(t.TempDir(), "rbac")
				if err := os.Mkdir(dir, 0o700); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
				if err := os.WriteFile(filepath.Join(dir, "rules.yaml"), []byte(valid), 0o600); err != nil {
					t.Fatal(err)
				}
				store := NewStore(databases, slog.New(slog.NewTextHandler(io.Discard, nil)))
				store.Settle = 0
				if phase == "startup" {
					if err := tt.breakDir(dir); err != nil {
						t.Fatal(err)
					}
				}
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				go store.WatchDir(ctx, dir, 10*time.Millisecond)
				if phase == "reload" {
					waitUntil(t, func() bool { return store.Status().Loaded })
					if err := tt.breakDir(dir); err != nil {
						t.Fatal(err)
					}
				}
				waitUntil(t, func() bool { return store.Status().Rejected != nil })
				st := store.Status()
				if phase == "startup" && (st.Loaded || store.Policy() != nil) {
					t.Fatal("serve has rules from a directory that holds none")
				}
				if phase == "reload" && (!st.Loaded || levelOf(store.Policy(), "alice@example.com") != "read") {
					t.Fatal("the last valid set was replaced")
				}
			})
		}
	}
	if _, err := ReadDir(t.TempDir()); err == nil || !strings.Contains(err.Error(), "holds no *.yaml rule file") {
		t.Errorf("ReadDir of an empty directory: %v", err)
	}
}

// levelOf is what user's bindings give everywhere: "", read or write.
func levelOf(p *Policy, user string) string {
	rows, _ := p.Rows(Who{User: user})
	switch {
	case Allows(Write("orders"), rows, rows) == nil:
		return "write"
	case Allows(Read, rows, rows) == nil:
		return "read"
	}
	return ""
}

func waitUntil(t *testing.T, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !ok(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
	}
}
