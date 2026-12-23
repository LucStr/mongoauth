package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/LucStr/mongoauth/internal/config"
	"github.com/LucStr/mongoauth/internal/rbac"
)

// lint checks access rules offline: it reads only the config file and the YAML, never a file the
// config points to. The served databases are in the credentials file, so serve alone checks those.
func lint(args []string) int {
	fs := flag.NewFlagSet("lint", flag.ExitOnError)
	path := fs.String("config", "", "serve config; checked too, and it decides whether User names are compared exactly")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "Usage: mongoauth lint [--config <file>] <dir>")
		fs.PrintDefaults()
	}
	_ = fs.Parse(args)
	if fs.NArg() != 1 {
		fs.Usage()
		return 2
	}
	foldUsers := true
	if *path != "" {
		cfg, err := config.Load(*path)
		if err != nil {
			fmt.Fprintln(os.Stderr, *path+":", err)
			return 1
		}
		foldUsers = cfg.OIDC.FoldUsername()
	}
	files, err := rbac.ReadDir(fs.Arg(0))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	res, errs := rbac.Parse(files)
	if len(errs) == 0 {
		_, errs = rbac.Compile(res, nil)
	}
	for _, e := range errs {
		fmt.Println(e)
	}
	for _, w := range res.Warnings(foldUsers) {
		fmt.Println(w)
	}
	if len(errs) > 0 {
		return 1
	}
	fmt.Printf("ok: %d MongoRole, %d MongoRoleBinding in %d files\n", len(res.Roles), len(res.Bindings), len(files))
	return 0
}
