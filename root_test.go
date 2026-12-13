package main

import (
	"fmt"
	"os"
	"testing"
)

func TestRootRequiresSubmissionToken(t *testing.T) {
	config := writeTestConfig(t, "base: test://unused\n")

	if err := (&rootCmd{}).Run(config); err == nil || err.Error() != "no token provided" {
		t.Errorf("root command error = %v, want no token provided", err)
	}
}

func TestRootRequiresPrivileges(t *testing.T) {
	uid := os.Geteuid()
	if uid == 0 {
		t.Skip("requires a non-root effective UID")
	}

	config := writeTestConfig(t, "base: test://unused\ntoken: test-token\n")

	if err := (&rootCmd{}).Run(config); err == nil || err.Error() != fmt.Sprintf("not running as root: %d", uid) {
		t.Errorf("root command error = %v, want a privilege error for UID %d", err, uid)
	}
}
