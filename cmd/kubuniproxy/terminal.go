package main

import (
	"fmt"
	"os"

	"golang.org/x/term"
)

func terminalStreams() streams {
	s := streams{in: os.Stdin, out: os.Stdout, err: os.Stderr}
	fd := int(os.Stdin.Fd()) //nolint:gosec // file descriptors fit in int
	if term.IsTerminal(fd) {
		s.readPassword = func(prompt string) (string, error) {
			fmt.Fprint(os.Stderr, prompt)
			b, err := term.ReadPassword(fd)
			fmt.Fprintln(os.Stderr)
			return string(b), err
		}
	}
	return s
}
