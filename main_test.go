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
	missing := filepath.Join(t.TempDir(), "missing.yaml")

	for _, command := range []string{"geli", "root", "post", "view"} {
		t.Run(command, func(t *testing.T) {
			var positional []string
			if command == "view" {
				positional = []string{"test-source", "root"}
			}

			for _, flags := range [][]string{
				{"--config", missing, command},
				{command, "--config=" + missing},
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

func TestCLICredentialDefaults(t *testing.T) {
	t.Setenv("SECRET", "test-secret")
	t.Setenv("KEY", "test-key")

	for _, tt := range []struct {
		name, command, flag, want string
	}{
		{"secret from environment", "token", "", "test-secret"},
		{"secret from flag", "token", "--secret=override", "override"},
		{"empty secret flag", "token", "--secret=", ""},
		{"key from environment", "view", "", "test-key"},
		{"key from flag", "view", "--key=override", "override"},
		{"empty key flag", "view", "--key=", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			args := []string{tt.command, "test-source", "root"}
			if tt.flag != "" {
				args = append(args, tt.flag)
			}

			options, _ := parseTestCLI(t, args...)

			value := options.Token.Secret
			if tt.command == "view" {
				value = options.View.Key
			}

			if value != tt.want {
				t.Error("credential did not match the expected fixture value")
			}
		})
	}
}
