package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"strings"
	"text/tabwriter"

	"github.com/OtCloudCompany/kubuniproxy/internal/auth"
	"github.com/OtCloudCompany/kubuniproxy/internal/config"
	"github.com/OtCloudCompany/kubuniproxy/internal/store"
)

const userUsage = `Usage: kubuniproxy user [-config path] <action> [args]

Actions:
  add [-role R] [-name "Display Name"] [-email E] <username>
                       create a local account; prompts for the password
  passwd <username>    set a new password
  list                 list local accounts
  disable <username>   block logins (ends no sessions yet; see Phase 1)
  enable <username>    allow logins again
  role <username> <R>  change role

Roles: user, super_admin, library_admin, stats_viewer.
Without a terminal, passwords are read from standard input, one per line.
`

func runUser(ctx context.Context, args []string, io streams) int {
	fs := flag.NewFlagSet("user", flag.ContinueOnError)
	fs.SetOutput(io.err)
	fs.Usage = func() { fmt.Fprint(fs.Output(), userUsage) }
	path := configFlag(fs)
	if code, stop := parseFlags(fs, args); stop {
		return code
	}
	if fs.NArg() == 0 {
		fs.Usage()
		return exitUsage
	}

	cfg, err := config.Load(*path)
	if err != nil {
		fmt.Fprintln(io.err, err)
		return exitError
	}
	db, err := store.Open(ctx, cfg.Database.Path)
	if err != nil {
		fmt.Fprintln(io.err, err)
		return exitError
	}
	defer db.Close()
	if pending, err := db.Pending(ctx); err != nil || pending {
		fmt.Fprintln(io.err, "database is not up to date; run: kubuniproxy migrate")
		return exitError
	}

	u := userCmd{io: io, users: db.Users(), lines: bufio.NewScanner(io.in)}
	action, rest := fs.Arg(0), fs.Args()[1:]
	switch action {
	case "add":
		err = u.add(ctx, rest)
	case "passwd":
		err = u.passwd(ctx, rest)
	case "list":
		err = u.list(ctx)
	case "disable", "enable":
		err = u.setDisabled(ctx, rest, action == "disable")
	case "role":
		err = u.role(ctx, rest)
	default:
		fmt.Fprintf(io.err, "kubuniproxy user: unknown action %q\n\n%s", action, userUsage)
		return exitUsage
	}
	var ue usageError
	if errors.As(err, &ue) {
		fmt.Fprintf(io.err, "kubuniproxy user %s: %s\n", action, ue.msg)
		return exitUsage
	}
	if err != nil {
		fmt.Fprintf(io.err, "kubuniproxy user %s: %v\n", action, err)
		return exitError
	}
	return exitOK
}

type usageError struct{ msg string }

func (e usageError) Error() string { return e.msg }

type userCmd struct {
	io    streams
	users store.Users
	lines *bufio.Scanner
}

func (u userCmd) readLine() (string, error) {
	if !u.lines.Scan() {
		if err := u.lines.Err(); err != nil {
			return "", err
		}
		return "", errors.New("no password on standard input")
	}
	return strings.TrimRight(u.lines.Text(), "\r"), nil
}

// newPassword asks for a password twice on a terminal, or reads one line.
func (u userCmd) newPassword() (string, error) {
	if u.io.readPassword == nil {
		return u.readLine()
	}
	p1, err := u.io.readPassword("New password: ")
	if err != nil {
		return "", err
	}
	p2, err := u.io.readPassword("Repeat password: ")
	if err != nil {
		return "", err
	}
	if p1 != p2 {
		return "", errors.New("passwords do not match")
	}
	return p1, nil
}

func (u userCmd) add(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("user add", flag.ContinueOnError)
	fs.SetOutput(u.io.err)
	role := fs.String("role", auth.RoleUser, "role")
	name := fs.String("name", "", "display name")
	email := fs.String("email", "", "email address")
	if err := fs.Parse(args); err != nil {
		return usageError{"bad flags"}
	}
	if fs.NArg() != 1 {
		return usageError{"expected exactly one username"}
	}
	username := strings.TrimSpace(fs.Arg(0))
	if username == "" || strings.ContainsAny(username, " \t:/") {
		return usageError{fmt.Sprintf("invalid username %q", username)}
	}
	if !auth.ValidRole(*role) {
		return usageError{fmt.Sprintf("unknown role %q", *role)}
	}
	pw, err := u.newPassword()
	if err != nil {
		return err
	}
	hash, err := auth.HashPassword(pw)
	if err != nil {
		return err
	}
	if _, err := u.users.Create(ctx, auth.LocalUser{
		Username: username, DisplayName: *name, Email: *email, PasswordHash: hash, Role: *role,
	}); err != nil {
		return err
	}
	fmt.Fprintf(u.io.out, "created %s (%s)\n", username, *role)
	return nil
}

func oneUsername(args []string) (string, error) {
	if len(args) != 1 {
		return "", usageError{"expected exactly one username"}
	}
	return args[0], nil
}

func (u userCmd) passwd(ctx context.Context, args []string) error {
	username, err := oneUsername(args)
	if err != nil {
		return err
	}
	if _, err := u.users.UserByUsername(ctx, username); err != nil {
		return err
	}
	pw, err := u.newPassword()
	if err != nil {
		return err
	}
	hash, err := auth.HashPassword(pw)
	if err != nil {
		return err
	}
	if err := u.users.SetPassword(ctx, username, hash); err != nil {
		return err
	}
	fmt.Fprintf(u.io.out, "password changed for %s\n", username)
	return nil
}

func (u userCmd) list(ctx context.Context) error {
	list, err := u.users.List(ctx)
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(u.io.out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "USERNAME\tROLE\tSTATUS\tLAST LOGIN")
	for _, x := range list {
		status, last := "active", "never"
		if x.Disabled {
			status = "disabled"
		}
		if x.LastLoginAt != nil {
			last = x.LastLoginAt.UTC().Format("2006-01-02 15:04Z")
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", x.Username, x.Role, status, last)
	}
	return tw.Flush()
}

func (u userCmd) setDisabled(ctx context.Context, args []string, disabled bool) error {
	username, err := oneUsername(args)
	if err != nil {
		return err
	}
	if err := u.users.SetDisabled(ctx, username, disabled); err != nil {
		return err
	}
	state := "enabled"
	if disabled {
		state = "disabled"
	}
	fmt.Fprintf(u.io.out, "%s %s\n", username, state)
	return nil
}

func (u userCmd) role(ctx context.Context, args []string) error {
	if len(args) != 2 {
		return usageError{"expected a username and a role"}
	}
	if !auth.ValidRole(args[1]) {
		return usageError{fmt.Sprintf("unknown role %q", args[1])}
	}
	if err := u.users.SetRole(ctx, args[0], args[1]); err != nil {
		return err
	}
	fmt.Fprintf(u.io.out, "%s is now %s\n", args[0], args[1])
	return nil
}
