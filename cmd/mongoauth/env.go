package main

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"

	"github.com/LucStr/mongoauth/internal/connect"
)

// defaultAPIPort is serve's default port, used when `env add` names a host without one.
const defaultAPIPort = "8443"

const envUsage = "usage: mongoauth env add <name> <host[:port]> [--ca file] [--listen addr] [--no-login] [--force] | list | remove <name>"

// envCmd runs `mongoauth env add|list|remove`, which edit connect.yaml.
func envCmd(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("%s", envUsage)
	}
	fs := flag.NewFlagSet("env "+args[0], flag.ExitOnError)
	path := fs.String("config", "", "connect.yaml (default $MONGOAUTH_CONFIG, else the user config directory)")
	ca := fs.String("ca", "", "env add: PEM file with the CA that signed the server's certificate")
	listen := fs.String("listen", "", "env add: local address (default: the one it has, else the first free port from 27117)")
	noLogin := fs.Bool("no-login", false, "env add: do not log in now")
	force := fs.Bool("force", false, "env add: replace an environment whose issuer or token source changed")
	pos := parseInterspersed(fs, args[1:])
	cfgPath, err := configPath(*path)
	if err != nil {
		return err
	}
	f, err := connect.LoadFile(cfgPath)
	if err != nil {
		return err
	}
	switch args[0] {
	case "add":
		if len(pos) != 2 {
			return fmt.Errorf("%s", envUsage)
		}
		// connect and the service run from other directories, so a relative CA path would not resolve there.
		if *ca != "" {
			if *ca, err = filepath.Abs(*ca); err != nil {
				return err
			}
		}
		return envAdd(f, cfgPath, pos[0], pos[1], connect.AddOptions{CA: *ca, Listen: *listen, Force: *force}, !*noLogin)
	case "list":
		w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "NAME\tSERVER\tTOKEN")
		for _, name := range f.EnvNames() {
			e := f.Environments[name]
			if e == nil {
				continue
			}
			tok := "browser " + e.Token.Issuer
			if e.Token.File != "" {
				tok = "file " + e.Token.File
			}
			fmt.Fprintf(w, "%s\t%s\t%s\n", name, e.Server, tok)
		}
		return w.Flush()
	case "remove":
		if len(pos) != 1 || f.Environments[pos[0]] == nil {
			return fmt.Errorf("usage: mongoauth env remove <name>; environments: %s", strings.Join(f.EnvNames(), ", "))
		}
		t := f.Environments[pos[0]].Token
		f.RemoveEnv(pos[0])
		if err := f.Save(cfgPath); err != nil {
			return err
		}
		return forgetLogin(pos[0], t)
	default:
		return fmt.Errorf("%s", envUsage)
	}
}

func envAdd(f *connect.File, cfgPath, name, host string, o connect.AddOptions, login bool) error {
	if _, _, err := net.SplitHostPort(host); err != nil {
		host = net.JoinHostPort(host, defaultAPIPort)
	}
	server := "https://" + host
	d, err := connect.FetchDiscovery(context.Background(), cmp.Or(o.CA, f.ServerCA), server)
	if err != nil {
		return err
	}
	old := f.Environments[name]
	if err := connect.AddEnv(f, name, server, d, o); err != nil {
		return err
	}
	if err := f.Save(cfgPath); err != nil {
		return err
	}
	var forgetErr error
	if old != nil && connect.KeychainKey(name, old.Token) != connect.KeychainKey(name, f.Environments[name].Token) {
		forgetErr = forgetLogin(name, old.Token)
	}
	fmt.Printf("environment %s → %s, issuer %s, written to %s\n", name, server, d.Issuer, cfgPath)
	if !login {
		return forgetErr
	}
	f, err = loadConnect(cfgPath)
	if err != nil {
		return err
	}
	return errors.Join(forgetErr, runLogin(context.Background(), f, name, newLog()))
}

func forgetLogin(name string, t connect.TokenConfig) error {
	if t.Login == "" {
		return nil
	}
	if err := keychain.Delete(connect.KeychainKey(name, t)); err != nil {
		return fmt.Errorf("connect.yaml is updated, but the old login of %s may still be in the keychain and stays valid: %w", name, err)
	}
	return nil
}

// parseInterspersed lets flags follow positional arguments, as in `env add prod host --force`.
func parseInterspersed(fs *flag.FlagSet, args []string) []string {
	var pos []string
	for {
		_ = fs.Parse(args)
		args = fs.Args()
		if len(args) == 0 {
			return pos
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}
