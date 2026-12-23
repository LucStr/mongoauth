package main

import (
	"encoding/xml"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestServiceFiles: paths with spaces and markup survive in both service definitions, on every OS.
func TestServiceFiles(t *testing.T) {
	const exe, cfg, logs = "/Users/a b/bin/mongoauth", "/Users/a b/R&D <x>/connect.yaml", "/Users/a b/Library/Logs/x.log"
	d := xml.NewDecoder(strings.NewReader(launchdPlist(exe, cfg, logs)))
	var texts []string
	for {
		tok, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("the plist is not XML: %v", err)
		}
		if c, ok := tok.(xml.CharData); ok && strings.TrimSpace(string(c)) != "" {
			texts = append(texts, string(c))
		}
	}
	want := []string{"Label", "dev.mongoauth.connect", "ProgramArguments", exe, "connect", "--config", cfg, "RunAtLoad", "KeepAlive", "StandardErrorPath", logs}
	if !slices.Equal(texts, want) {
		t.Errorf("plist %q, want %q", texts, want)
	}
	if unit := systemdUnit(exe, cfg); !strings.Contains(unit, `ExecStart="`+exe+`" connect --config "`+cfg+`"`) {
		t.Errorf("unit:\n%s", unit)
	}
}

// TestService: install restarts what already runs, and an uninstall that cannot stop the service says
// so and leaves its file.
func TestService(t *testing.T) {
	previous := runCommand
	defer func() { runCommand = previous }()
	tests := []struct {
		goos, action, fails string // fails is the verb that returns an error; missing: print finds no agent
		installed           bool
		want                string // the verbs run, in order
		ok, file            bool   // file: the definition exists afterwards
	}{
		{"linux", "install", "", true, "daemon-reload enable restart", true, true},
		{"linux", "install", "restart", false, "daemon-reload enable restart", false, true},
		{"linux", "uninstall", "", true, "disable daemon-reload", true, false},
		{"linux", "uninstall", "disable", true, "disable", false, true},
		{"linux", "uninstall", "", false, "", true, false},
		{"darwin", "install", "", true, "print bootout bootstrap", true, true},
		{"darwin", "install", "missing", false, "print bootstrap", true, true},
		{"darwin", "uninstall", "missing", true, "print", true, false},
		{"darwin", "uninstall", "print", true, "print", false, true},
		{"darwin", "uninstall", "", true, "print bootout", true, false},
		{"darwin", "uninstall", "bootout", true, "print bootout", false, true},
		{"windows", "install", "", false, "", false, false},
	}
	for _, tt := range tests {
		home := t.TempDir()
		file := filepath.Join(home, ".config", "systemd", "user", unitName)
		if tt.goos == "darwin" {
			file = filepath.Join(home, "Library", "LaunchAgents", serviceLabel+".plist")
		}
		if tt.installed {
			if err := writeFile(file, "old"); err != nil {
				t.Fatal(err)
			}
		}
		var verbs []string
		runCommand = func(_ string, args ...string) error {
			verb := strings.TrimSpace(strings.Join(args[:min(2, len(args))], " "))
			verb = strings.Fields(strings.TrimPrefix(verb, "--user "))[0]
			verbs = append(verbs, verb)
			if verb == "print" && tt.fails == "missing" {
				return errors.New(`exit status 113: Could not find service "x" in domain for user gui: 501`)
			}
			if verb == tt.fails {
				return errors.New("failed")
			}
			return nil
		}
		err := service(tt.goos, tt.action, "/bin/mongoauth", "/c.yaml", home)
		_, statErr := os.Stat(file)
		if got := strings.Join(verbs, " "); got != tt.want || (err == nil) != tt.ok || (statErr == nil) != tt.file {
			t.Errorf("%s %s, %q failing: ran %q, err %v, file kept %v", tt.goos, tt.action, tt.fails, got, err, statErr == nil)
		}
	}
}
