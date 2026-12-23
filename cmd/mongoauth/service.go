package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

const (
	serviceLabel       = "dev.mongoauth.connect"
	unitName           = "mongoauth-connect.service"
	serviceDescription = "mongoauth connect: local MongoDB access through mongoauth"
)

// serviceCmd runs `mongoauth service install|uninstall [--config file]`, which installs `mongoauth
// connect` as a launchd agent on macOS or a systemd user unit on Linux.
func serviceCmd(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: mongoauth service install|uninstall [--config file]")
	}
	fs := flag.NewFlagSet("service "+args[0], flag.ExitOnError)
	path := fs.String("config", "", "connect.yaml the service uses")
	_ = fs.Parse(args[1:])
	cfg, err := configPath(*path)
	if err != nil {
		return err
	}
	if cfg, err = filepath.Abs(cfg); err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		return err
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	return service(runtime.GOOS, args[0], exe, cfg, home)
}

func service(goos, action, exe, cfg, home string) error {
	domain := "gui/" + strconv.Itoa(os.Getuid())
	plist := filepath.Join(home, "Library", "LaunchAgents", serviceLabel+".plist")
	unit := filepath.Join(home, ".config", "systemd", "user", unitName)
	// launchctl cannot stop an agent that is not loaded, which is no failure.
	bootout := func() error {
		if err := runCommand("launchctl", "print", domain+"/"+serviceLabel); err != nil {
			if strings.Contains(err.Error(), "Could not find service") {
				return nil
			}
			return err
		}
		return runCommand("launchctl", "bootout", domain+"/"+serviceLabel)
	}
	switch goos + " " + action {
	case "darwin install":
		logFile := filepath.Join(home, "Library", "Logs", "mongoauth-connect.log")
		if err := writeFile(plist, launchdPlist(exe, cfg, logFile)); err != nil {
			return err
		}
		if err := bootout(); err != nil {
			return err
		}
		if err := runCommand("launchctl", "bootstrap", domain, plist); err != nil {
			return err
		}
		fmt.Printf("installed %s; logs in %s\n", plist, logFile)
	case "darwin uninstall":
		if err := bootout(); err != nil {
			return err
		}
		return removeFile(plist)
	case "linux install":
		if err := writeFile(unit, systemdUnit(exe, cfg)); err != nil {
			return err
		}
		// restart, since enable --now leaves a running unit on its old binary and config.
		for _, args := range [][]string{{"daemon-reload"}, {"enable", unitName}, {"restart", unitName}} {
			if err := runCommand("systemctl", append([]string{"--user"}, args...)...); err != nil {
				return err
			}
		}
		fmt.Printf("installed %s; logs: journalctl --user -u mongoauth-connect\n", unit)
	case "linux uninstall":
		if _, err := os.Stat(unit); os.IsNotExist(err) {
			return nil
		}
		if err := runCommand("systemctl", "--user", "disable", "--now", unitName); err != nil {
			return err
		}
		if err := removeFile(unit); err != nil {
			return err
		}
		return runCommand("systemctl", "--user", "daemon-reload")
	default:
		return fmt.Errorf("mongoauth service %s is not supported on %s", action, goos)
	}
	return nil
}

func launchdPlist(exe, cfg, logFile string) string {
	esc := func(s string) string {
		return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
	}
	return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>` + serviceLabel + `</string>
  <key>ProgramArguments</key>
  <array><string>` + esc(exe) + `</string><string>connect</string><string>--config</string><string>` + esc(cfg) + `</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardErrorPath</key><string>` + esc(logFile) + `</string>
</dict>
</plist>
`
}

func systemdUnit(exe, cfg string) string {
	return `[Unit]
Description=` + serviceDescription + `

[Service]
ExecStart=` + strconv.Quote(exe) + ` connect --config ` + strconv.Quote(cfg) + `
Restart=on-failure

[Install]
WantedBy=default.target
`
}

func writeFile(path, content string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(content), 0o644)
}

func removeFile(path string) error {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// runCommand is replaced by tests.
var runCommand = func(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}
