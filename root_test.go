package main

import (
	"fmt"
	"os"
	"testing"
)

func TestRootRequiresHostConfig(t *testing.T) {
	config := writeTestConfig(t, "storage:\n  firestore:\n    project: test-project\n")

	if err := (&rootCmd{}).Run(config); err == nil || err.Error() != "encryption.age.recipients must contain at least one recipient" {
		t.Errorf("root command error = %v, want missing host error", err)
	}
}

func TestRootRequiresPrivileges(t *testing.T) {
	uid := os.Geteuid()
	if uid == 0 {
		t.Skip("requires a non-root effective UID")
	}

	config := writeTestConfig(t, testSubmissionConfig(t))

	if err := (&rootCmd{}).Run(config); err == nil || err.Error() != fmt.Sprintf("not running as root: %d", uid) {
		t.Errorf("root command error = %v, want a privilege error for UID %d", err, uid)
	}
}
