package main

import (
	"os"
	"path/filepath"
	"testing"
)

// TestLint: lint works where the files the config names do not exist, as in a CI job.
func TestLint(t *testing.T) {
	dir := func(content string) string {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "roles.yaml"), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	role := func(row string) string {
		return dir("apiVersion: mongoauth.dev/v1alpha1\nkind: MongoRole\nmetadata: {name: x}\nspec: {rows: [" + row + "]}\n")
	}
	const cfg = "../../examples/config.yaml"
	tests := []struct {
		name string
		args []string
		want int
	}{
		{"examples without config", []string{"../../examples/rbac"}, 0},
		{"examples with config", []string{"--config", cfg, "../../examples/rbac"}, 0},
		{"a database lint cannot know", []string{"--config", cfg, role("{identifier: unknown/*, actions: [write]}")}, 0},
		{"a row serve cannot enforce", []string{"--config", cfg, role("{identifier: orders/items, actions: [read]}")}, 1},
		{"a broken config", []string{"--config", "../../examples/connect.yaml", "../../examples/rbac"}, 1},
		{"missing directory", []string{"../../examples/missing"}, 1},
		{"directory without rule files", []string{t.TempDir()}, 1},
		{"no directory", nil, 2},
	}
	for _, tt := range tests {
		if got := lint(tt.args); got != tt.want {
			t.Errorf("%s: lint %v = %d, want %d", tt.name, tt.args, got, tt.want)
		}
	}
}
