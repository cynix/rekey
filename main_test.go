package main

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/alecthomas/kong"
)

func parseTestCLI(t *testing.T, args ...string) (*cliOptions, *kong.Context) {
	t.Helper()

	var options cliOptions
	parser, err := kong.New(&options)
	if err != nil {
		t.Fatal(err)
	}

	ctx, err := parser.Parse(args)
	if err != nil {
		t.Fatal(err)
	}

	return &options, ctx
}

func TestCLIConfigFlag(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	missing := filepath.Join(home, "missing.yaml")

	for _, command := range []string{"enroll", "revoke", "list", "geli", "root", "post", "view"} {
		t.Run(command, func(t *testing.T) {
			var positional []string

			switch command {
			case "enroll", "revoke":
				positional = []string{"test-source"}
			case "view":
				positional = []string{"test-source", "root"}
			}

			for _, flags := range [][]string{
				{"--config", missing, command},
				{command, "--config=~/missing.yaml"},
			} {
				options, ctx := parseTestCLI(t, slices.Concat(flags, positional)...)

				var pathErr *os.PathError
				err := ctx.Run(options.Config)

				if !errors.As(err, &pathErr) || pathErr.Path != missing || !errors.Is(err, os.ErrNotExist) {
					t.Errorf("Run error = %v, want missing config at %q", err, missing)
				}
			}
		})
	}
}

func TestCLIEnrollDefaultConfig(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	options, ctx := parseTestCLI(t, "enroll", "nas01")
	filename := filepath.Join(home, ".config", "rekey", "enroll.yaml")

	var pathErr *os.PathError

	if err := ctx.Run(options.Config); !errors.As(err, &pathErr) || pathErr.Path != filename || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("enroll error = %v, want missing default config at %q", err, filename)
	}
}

func TestCLIViewOptions(t *testing.T) {
	options, _ := parseTestCLI(t, "view", "--identity=identity.txt", "test-source", "geli")
	if options.View.Identity == nil || *options.View.Identity != "identity.txt" || options.View.Count != nil {
		t.Error("unexpected view options")
	}
}

func TestCLIGELIIndex(t *testing.T) {
	options, _ := parseTestCLI(t, "geli", "--index", "1")
	if options.Geli.Index == nil || *options.Geli.Index != 1 {
		t.Fatal("GELI index did not parse as an integer")
	}
}

func TestCLIViewDefaultConfig(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	options, ctx := parseTestCLI(t, "view", "nas01", "root")
	filename := filepath.Join(home, ".config", "rekey", "view.yaml")

	var pathErr *os.PathError

	if err := ctx.Run(options.Config); !errors.As(err, &pathErr) || pathErr.Path != filename || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("view error = %v, want missing default config at %q", err, filename)
	}

	if err := os.MkdirAll(filepath.Dir(filename), 0700); err != nil {
		t.Fatal(err)
	}

	config := `
encryption:
  age:
    identity: ~/configured.txt
storage:
  firestore:
    project: test-project
`

	if err := os.WriteFile(filename, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}

	if err := ctx.Run(options.Config); !errors.As(err, &pathErr) || pathErr.Path != filepath.Join(home, "configured.txt") || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("view error = %v, want missing configured identity under %s", err, home)
	}

	for _, tt := range []struct{ flag, path string }{
		{"override.txt", "override.txt"},
		{"~/override.txt", filepath.Join(home, "override.txt")},
	} {
		options, ctx = parseTestCLI(t, "view", "--identity", tt.flag, "nas01", "root")

		if err := ctx.Run(options.Config); !errors.As(err, &pathErr) || pathErr.Path != tt.path || !errors.Is(err, os.ErrNotExist) {
			t.Errorf("view error = %v, want missing identity override at %q", err, tt.path)
		}
	}
}
