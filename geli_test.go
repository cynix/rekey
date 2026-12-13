package main

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestApplyGELITriesEveryProvider(t *testing.T) {
	const script = `#!/bin/sh
printf '%s\n' "$*" >> "$LOG"
[ "$6" = second ]
`

	dir := t.TempDir()

	if err := os.WriteFile(filepath.Join(dir, "geli"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}

	log := filepath.Join(dir, "calls")
	t.Setenv("LOG", log)
	t.Setenv("PATH", dir)

	err := applyGELI(passwordApplier("fixture"), []string{"first", "second", "third"}, 1)
	if err == nil || !strings.Contains(err.Error(), "provider first slot 1") ||
		!strings.Contains(err.Error(), "provider third slot 1") || strings.Contains(err.Error(), "second") {
		t.Fatalf("unexpected provider errors: %v", err)
	}

	calls, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}

	if string(calls) != "setkey -J - -n 1 first\nsetkey -J - -n 1 second\nsetkey -J - -n 1 third\n" {
		t.Errorf("unexpected GELI calls: %s", calls)
	}
}

func TestActiveProviders(t *testing.T) {
	const script = `#!/bin/sh
[ "$1" = status ] && [ "$2" = -s ] || exit 2
printf '%s\n' 'zero.eli  ACTIVE  zero' 'null.eli  ACTIVE  null' 'random.eli  DEGRADED  random' 'other.eli  ACTIVE  other'
`

	dir := t.TempDir()

	if err := os.WriteFile(filepath.Join(dir, "geli"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)

	got, err := activeProviders([]string{"null", "/dev/null", "zer[o]", "/dev/random"})
	if err != nil {
		t.Fatal(err)
	}

	if want := []string{"zero", "null"}; !slices.Equal(got, want) {
		t.Errorf("active providers = %v, want %v", got, want)
	}
}

func TestActiveProvidersRejectsInvalidPatterns(t *testing.T) {
	if _, err := activeProviders(nil); err == nil || err.Error() != "no GELI providers specified" {
		t.Errorf("missing providers error = %v", err)
	}

	if _, err := activeProviders([]string{"/outside-dev"}); err == nil || err.Error() != "invalid GELI provider: /outside-dev" {
		t.Errorf("invalid provider path error = %v", err)
	}

	if _, err := activeProviders([]string{"[unterminated"}); !errors.Is(err, filepath.ErrBadPattern) {
		t.Errorf("invalid glob error = %v, want %v", err, filepath.ErrBadPattern)
	}
}
