// Command mongoauth is a MongoDB proxy that accepts a short-lived OIDC token instead of a password
// and connects as a fixed upstream user for each kind of access.
package main

import (
	"fmt"
	"os"
)

var version = "dev"

const usage = `mongoauth: MongoDB access with short-lived OIDC tokens

Usage:
  mongoauth serve --config <file>          run the proxy
  mongoauth lint [--config <file>] <dir>   check the MongoRole / MongoRoleBinding YAML in <dir>
  mongoauth connect [--config <file>]      serve MongoDB clients on localhost
  mongoauth ls [env]                       list the profiles you may open and their local URIs
  mongoauth env add <name> <host> [--ca f] [--listen addr] [--no-login] [--force]
                                           write an environment into connect.yaml from the server's discovery
  mongoauth env list | remove <name>       list the environments / remove one and its stored login
  mongoauth login <env> | logout <env>     browser login now / forget the stored login
  mongoauth service install | uninstall    run mongoauth connect at login (launchd / systemd --user)
  mongoauth version                        print the version
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch args := os.Args[2:]; os.Args[1] {
	case "serve":
		err = serve(args)
	case "lint":
		os.Exit(lint(args))
	case "connect":
		err = connectCmd(args)
	case "ls":
		err = lsCmd(args)
	case "env":
		err = envCmd(args)
	case "login", "logout":
		err = loginCmd(args, os.Args[1] == "logout")
	case "service":
		err = serviceCmd(args)
	case "version":
		fmt.Println(version)
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "mongoauth:", err)
		os.Exit(1)
	}
}
