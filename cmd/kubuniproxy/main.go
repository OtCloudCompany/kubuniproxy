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
	"os"
	"os/signal"
	"syscall"

	"github.com/OtCloudCompany/kubuniproxy/internal/config"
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
	exitOK    = 0
	exitError = 1
	exitUsage = 2
)

// streams are the command's standard input and outputs.
type streams struct {
	in       io.Reader
	out, err io.Writer
	// readPassword reads a password without echo when in is a terminal.
	// It is nil in tests, where passwords are read from in as lines.
	readPassword func(prompt string) (string, error)
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], terminalStreams())
	stop()
	os.Exit(code)
}

// run dispatches to a subcommand and returns the process exit code.
func run(ctx context.Context, args []string, io streams) int {
	if len(args) == 0 {
		fmt.Fprint(io.err, usage)
		return exitUsage
	}

	cmd, rest := args[0], args[1:]
	switch cmd {
	case "serve":
		return runServe(ctx, rest, io)
	case "version", "-version", "--version":
		fmt.Fprintln(io.out, version.String())
		return exitOK
	case "check-config":
		return runCheckConfig(rest, io.out, io.err)
	case "migrate":
		return runMigrate(ctx, rest, io.out, io.err)
	case "user":
		return runUser(ctx, rest, io)
	case "help", "-h", "-help", "--help":
		fmt.Fprint(io.out, usage)
		return exitOK
	default:
		fmt.Fprintf(io.err, "kubuniproxy: unknown command %q\n\n%s", cmd, usage)
		return exitUsage
	}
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
