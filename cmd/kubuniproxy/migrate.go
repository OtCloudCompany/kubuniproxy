package main

import (
	"context"
	"flag"
	"fmt"
	"io"

	"github.com/OtCloudCompany/kubuniproxy/internal/config"
	"github.com/OtCloudCompany/kubuniproxy/internal/store"
)

func runCheckConfig(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("check-config", flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := configFlag(fs)
	if code, stop := parseFlags(fs, args); stop {
		return code
	}
	cfg, err := config.Load(*path)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitError
	}
	fmt.Fprintf(stdout, "%s: OK (proxy host %s, %d resources)\n", *path, cfg.Proxy.Host, len(cfg.Resources))
	return exitOK
}

func runMigrate(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("migrate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), "Usage: kubuniproxy migrate [-config path] [up|status|down]\n\n"+
			"  up      apply pending migrations (default)\n"+
			"  status  list migrations and whether they are applied\n"+
			"  down    roll back the most recent migration\n\n")
		fs.PrintDefaults()
	}
	path := configFlag(fs)
	if code, stop := parseFlags(fs, args); stop {
		return code
	}
	action := "up"
	switch fs.NArg() {
	case 0:
	case 1:
		action = fs.Arg(0)
	default:
		fs.Usage()
		return exitUsage
	}
	if action != "up" && action != "status" && action != "down" {
		fmt.Fprintf(stderr, "kubuniproxy migrate: unknown action %q\n", action)
		return exitUsage
	}

	cfg, err := config.Load(*path)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitError
	}
	db, err := store.Open(ctx, cfg.Database.Path)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitError
	}
	defer db.Close()

	switch action {
	case "status":
		err = db.MigrationStatus(ctx, stdout)
	case "down":
		err = db.MigrateDown(ctx)
		if err == nil {
			fmt.Fprintln(stdout, "rolled back one migration")
		}
	default:
		var n int
		n, err = db.Migrate(ctx)
		if err == nil {
			fmt.Fprintf(stdout, "applied %d migration(s)\n", n)
		}
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitError
	}
	return exitOK
}
