package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func writeTestConfig(t *testing.T, contents string) string {
	t.Helper()

	filename := filepath.Join(t.TempDir(), "rekey.yaml")

	if err := os.WriteFile(filename, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}

	return filename
}

func TestLoadConfig(t *testing.T) {
	filename := writeTestConfig(t, `---
base: https://example.com/api
token: test-token
geli:
  index: 1
  providers: [ada0, ada1]
`)

	config, err := loadSubmissionConfig(filename)
	if err != nil {
		t.Fatal(err)
	}

	if config.Base.URL == nil || config.Base.String() != "https://example.com/api" {
		t.Errorf("base = %v, want https://example.com/api", config.Base.URL)
	}

	if config.Token != "test-token" {
		t.Error("submission token was not loaded")
	}

	if config.GELI.Index != 1 || !slices.Equal(config.GELI.Providers, []string{"ada0", "ada1"}) {
		t.Errorf("unexpected GELI settings: %+v", config.GELI)
	}
}

func TestLoadConfigWithoutCredentials(t *testing.T) {
	filename := writeTestConfig(t, "base: null\n")

	config, err := LoadConfig(filename)
	if err != nil {
		t.Fatal(err)
	}

	if config.Base.URL == nil || config.Base.String() != defaultBase {
		t.Errorf("base = %v, want %s", config.Base.URL, defaultBase)
	}

	if _, err := loadSubmissionConfig(filename); err == nil || err.Error() != "no token provided" {
		t.Errorf("submission error = %v, want no token provided", err)
	}
}

func TestLoadConfigRejectsInvalidInput(t *testing.T) {
	for _, tt := range []struct {
		name, contents, wantError string
	}{
		{"duplicate key", "token: first\ntoken: second\n", `mapping key "token" already defined`},
		{"duplicate nested key", "geli:\n  index: 0\n  index: 1\n", `mapping key "index" already defined`},
		{"invalid URL", "base: 'https://example.com/%zz'\n", "invalid URL escape"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := LoadConfig(writeTestConfig(t, tt.contents))
			if err == nil || !strings.Contains(err.Error(), tt.wantError) {
				t.Errorf("LoadConfig error = %v, want %q", err, tt.wantError)
			}
		})
	}
}
