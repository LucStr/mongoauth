package connect

import (
	"encoding/xml"
	"io"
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
