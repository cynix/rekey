package main

import (
	"fmt"
	"os"
	"syscall"

	"golang.org/x/crypto/ssh/terminal"
)


func SecureInput(prompt string) (s string, err error) {
	if terminal.IsTerminal(int(syscall.Stdin)) {
		var b []byte

		fmt.Fprintf(os.Stderr, "%s: ", prompt)
		b, err = terminal.ReadPassword(int(syscall.Stdin))
		fmt.Fprintln(os.Stderr)

		if err != nil {
			return
		}

		s = string(b)
	}

	return
}
