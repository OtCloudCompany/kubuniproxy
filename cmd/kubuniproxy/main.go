// Command kubuniproxy is the KubuniProxy off-campus access proxy.
//
// Usage:
//
//	kubuniproxy <command> [flags]
//
// Commands:
//
//	serve         run the proxy server
//	check-config  validate the configuration file
//	migrate       apply database migrations
//	user          manage local user accounts
//	version       print version information
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/OtCloudCompany/kubuniproxy/internal/config"
	"github.com/OtCloudCompany/kubuniproxy/internal/store"
	"github.com/OtCloudCompany/kubuniproxy/internal/version"
)

const usage = `Usage: kubuniproxy <command> [flags]

Commands:
  serve         run the proxy server
  check-config  validate the configuration file
  migrate       apply database migrations
  user          manage local user accounts
  version       print version information

Run "kubuniproxy <command> -h" for help on a command.
`

// Exit codes.
const (
	exitOK             = 0
	exitError          = 1
	exitUsage          = 2
	exitNotImplemented = 3
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

// run dispatches to a subcommand and returns the process exit code.
func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return exitUsage
	}

	cmd, rest := args[0], args[1:]
	switch cmd {
	case "serve":
		return runServe(ctx, rest, stderr)
	case "version", "-version", "--version":
		fmt.Fprintln(stdout, version.String())
		return exitOK
	case "check-config":
		return runCheckConfig(rest, stdout, stderr)
	case "migrate":
		return runMigrate(ctx, rest, stdout, stderr)
	case "user":
		fmt.Fprintf(stderr, "kubuniproxy %s: not implemented yet\n", cmd)
		return exitNotImplemented
	case "help", "-h", "-help", "--help":
		fmt.Fprint(stdout, usage)
		return exitOK
	default:
		fmt.Fprintf(stderr, "kubuniproxy: unknown command %q\n\n%s", cmd, usage)
		return exitUsage
	}
}

func runServe(ctx context.Context, args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	listen := fs.String("listen", "127.0.0.1:8080", "address to listen on")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}

	logger := slog.New(slog.NewJSONHandler(stderr, nil))

	srv := &http.Server{
		Addr:              *listen,
		Handler:           newMux(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
	}

	errc := make(chan error, 1)
	go func() {
		logger.Info("starting server", "addr", *listen, "version", version.Version)
		errc <- srv.ListenAndServe()
	}()

	select {
	case err := <-errc:
		logger.Error("server stopped", "err", err)
		return exitError
	case <-ctx.Done():
	}

	logger.Info("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		logger.Error("shutdown failed", "err", err)
		return exitError
	}
	return exitOK
}

// configFlag registers the -config flag. Its default is $KUBUNIPROXY_CONFIG,
// or config.DefaultPath.
func configFlag(fs *flag.FlagSet) *string {
	def := os.Getenv("KUBUNIPROXY_CONFIG")
	if def == "" {
		def = config.DefaultPath
	}
	return fs.String("config", def, "path to the config file (env KUBUNIPROXY_CONFIG)")
}

// parseFlags parses args and returns an exit code when the caller should
// stop (help or a bad flag).
func parseFlags(fs *flag.FlagSet, args []string) (int, bool) {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK, true
		}
		return exitUsage, true
	}
	return 0, false
}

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

// newMux returns the HTTP handler for the server. In Phase 0 it only serves a
// health check; login, admin and proxy routes are added in later steps.
func newMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = io.WriteString(w, "ok\n")
	})
	return mux
}
