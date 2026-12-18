package main

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"filippo.io/age"
)

func writeTestConfig(t *testing.T, contents string) string {
	t.Helper()

	filename := filepath.Join(t.TempDir(), "rekey.yaml")

	if err := os.WriteFile(filename, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}

	return filename
}

const testHostID = "nas01"

func testSubmissionConfig(t *testing.T) string {
	t.Helper()

	identity, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}

	return fmt.Sprintf(`
encryption:
  age:
    recipients: [%s]
storage:
  firestore:
    project: test-project
    api_key: test-web-api
    refresh_token: fixture-refresh
geli:
  index: 1
  providers: [ada0, ada1]
`, identity.Recipient())
}

func TestLoadConfig(t *testing.T) {
	config, err := loadSubmissionConfig(writeTestConfig(t, testSubmissionConfig(t)))
	if err != nil {
		t.Fatal(err)
	}

	if config.Storage.Firestore.Project != "test-project" || config.Storage.Firestore.RefreshToken != "fixture-refresh" {
		t.Error("submission settings were not loaded")
	}
	if config.GELI.Index != 1 || !slices.Equal(config.GELI.Providers, []string{"ada0", "ada1"}) {
		t.Errorf("unexpected GELI settings: %+v", config.GELI)
	}
}

func TestLoadConfigRejectsInvalidInput(t *testing.T) {
	for _, tt := range []struct {
		name, contents, wantError string
	}{
		{"duplicate key", "storage: {}\nstorage: {}\n", `mapping key "storage" already defined`},
		{"duplicate nested key", "geli:\n  index: 0\n  index: 1\n", `mapping key "index" already defined`},
		{"unknown key", "storage:\n  firestore:\n    projcet: test-project\n", `unknown field "projcet"`},
		{"unknown encryption scheme", "encryption:\n  unknown: {}\nstorage:\n  firestore:\n    project: test-project\n", `unknown field "unknown"`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := LoadConfig(writeTestConfig(t, tt.contents))
			if err == nil || !strings.Contains(err.Error(), tt.wantError) {
				t.Errorf("LoadConfig error = %v, want %q", err, tt.wantError)
			}
		})
	}
}

func TestValidateHostName(t *testing.T) {
	for _, name := range []string{"nas01", "nas-01.example", "1_nas", strings.Repeat("a", 128)} {
		if err := validateHostName(name); err != nil {
			t.Errorf("rejected host name %q: %v", name, err)
		}
	}

	for _, name := range []string{"", "NAS01", "nas/01", ".", "_nas", strings.Repeat("a", 129)} {
		if err := validateHostName(name); err == nil {
			t.Errorf("accepted invalid host name %q", name)
		}
	}
}

func TestSubmissionRejectsInvalidRecipients(t *testing.T) {
	const classicalRecipient = "age1t42r6lckym72aavavkl6kehgse89xqr5r5czudd7p7qgdstnyglshpm0wf"

	for _, tt := range []struct {
		name       string
		recipients []string
		want       string
	}{
		{"empty list", nil, "must contain at least one recipient"},
		{"classical recipient", []string{classicalRecipient}, "must be a native post-quantum age recipient"},
		{"malformed tagged recipient", []string{"age1tagpq1invalid"}, "is an invalid age public key"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var config EncryptionConfig
			config.Age.Recipients = tt.recipients

			if _, err := config.Encryptor(); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("age recipients error = %v, want %q", err, tt.want)
			}
		})
	}
}
