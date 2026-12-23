package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"

	"github.com/LucStr/mongoauth/internal/connect"
)

const defaultCallbackPort = 8250

// configPath picks connect.yaml: --config, then $MONGOAUTH_CONFIG, then the user config directory.
func configPath(flagValue string) (string, error) {
	if flagValue != "" {
		return flagValue, nil
	}
	if env := os.Getenv("MONGOAUTH_CONFIG"); env != "" {
		return env, nil
	}
	dir, err := os.UserConfigDir()
	return filepath.Join(dir, "mongoauth", "connect.yaml"), err
}

func newLog() *slog.Logger { return slog.New(slog.NewTextHandler(os.Stderr, nil)) }

// loadConnect reads and validates the connect.yaml that configPath picks.
func loadConnect(flagValue string) (*connect.File, error) {
	path, err := configPath(flagValue)
	if err != nil {
		return nil, err
	}
	f, err := connect.LoadFile(path)
	if err != nil {
		return nil, err
	}
	if err := f.Validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return f, nil
}

func connectCmd(args []string) error {
	fs := flag.NewFlagSet("connect", flag.ExitOnError)
	path := fs.String("config", "", "connect.yaml (default $MONGOAUTH_CONFIG, else the user config directory)")
	_ = fs.Parse(args)

	f, err := loadConnect(*path)
	if err != nil {
		return err
	}
	return runConnect(context.Background(), f, newLog())
}

func runConnect(ctx context.Context, f *connect.File, log *slog.Logger) error {
	var served []string
	for _, l := range f.Listeners {
		if !slices.Contains(served, l.Env) {
			served = append(served, l.Env)
		}
	}
	c, err := newConnector(f, served, log, "")
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return c.Run(ctx, f.Listeners)
}

// keychain and browser are swapped by tests.
var (
	keychain connect.TokenStore = connect.Keychain{}
	browser                     = openBrowser
)

// newConnector builds only the named environments; memoryOnly replaces connect's warning about a
// keychain that keeps nothing.
func newConnector(f *connect.File, names []string, log *slog.Logger, memoryOnly string) (*connect.Connector, error) {
	envs, err := connect.BuildEnvs(f, names, connect.Options{
		Store: keychain, OpenBrowser: browser, CallbackPort: callbackPortOf(f), Log: log, MemoryOnlyWarning: memoryOnly,
	})
	if err != nil {
		return nil, err
	}
	return connect.New(envs, log), nil
}

func callbackPortOf(f *connect.File) int {
	if f.CallbackPort != nil {
		return *f.CallbackPort
	}
	return defaultCallbackPort
}

func lsCmd(args []string) error {
	fs := flag.NewFlagSet("ls", flag.ExitOnError)
	path := fs.String("config", "", "connect.yaml")
	_ = fs.Parse(args)
	f, err := loadConnect(*path)
	if err != nil {
		return err
	}
	names := f.EnvNames()
	if fs.NArg() > 0 {
		if !slices.Contains(names, fs.Arg(0)) {
			return fmt.Errorf("no environment %s; environments: %s", fs.Arg(0), strings.Join(names, ", "))
		}
		names = []string{fs.Arg(0)}
	}
	return runLs(context.Background(), f, names, newLog())
}

func runLs(ctx context.Context, f *connect.File, names []string, log *slog.Logger) error {
	c, err := newConnector(f, names, log, shortLivedMemoryOnly)
	if err != nil {
		return err
	}
	return c.PrintAccess(ctx, os.Stdout, os.Stderr, names, f.Listeners)
}

// loginCmd runs `mongoauth login <env>`: a fresh browser login, then what it may open; `logout <env>`
// forgets the stored refresh token.
func loginCmd(args []string, logout bool) error {
	verb := "login"
	if logout {
		verb = "logout"
	}
	fs := flag.NewFlagSet(verb, flag.ExitOnError)
	path := fs.String("config", "", "connect.yaml")
	_ = fs.Parse(args)
	f, err := loadConnect(*path)
	if err != nil {
		return err
	}
	if fs.NArg() != 1 || f.Environments[fs.Arg(0)] == nil {
		return fmt.Errorf("usage: mongoauth %s <env>; environments: %s", verb, strings.Join(f.EnvNames(), ", "))
	}
	name := fs.Arg(0)
	t := f.Environments[name].Token
	if t.File != "" {
		return fmt.Errorf("environment %s reads its token from a file; there is nothing to %s", name, verb)
	}
	if logout {
		return keychain.Delete(connect.KeychainKey(name, t))
	}
	return runLogin(context.Background(), f, name, newLog())
}

// shortLivedMemoryOnly is the warning of a command that exits soon when the keychain keeps nothing:
// connect then logs in itself.
const shortLivedMemoryOnly = "no unlocked keychain; token kept in memory only and lost when this command exits; `mongoauth connect` logs in itself"

func runLogin(ctx context.Context, f *connect.File, name string, log *slog.Logger) error {
	c, err := newConnector(f, []string{name}, log, shortLivedMemoryOnly)
	if err != nil {
		return err
	}
	if err := c.Env(name).Tokens.Login(ctx); err != nil {
		return err
	}
	return c.PrintAccess(ctx, os.Stdout, os.Stderr, []string{name}, f.Listeners)
}

func openBrowser(url string) error {
	name, args := "xdg-open", []string{url}
	switch runtime.GOOS {
	case "darwin":
		name = "open"
	case "windows":
		name, args = "rundll32", []string{"url.dll,FileProtocolHandler", url}
	}
	cmd := exec.Command(name, args...)
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	return nil
}
