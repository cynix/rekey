package main

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func setTestGoogleADC(t *testing.T) {
	t.Helper()

	credentials := filepath.Join(t.TempDir(), "credentials.json")
	if err := os.WriteFile(credentials, []byte(`{
		"type":"authorized_user",
		"client_id":"fixture-client",
		"client_secret":"fixture-secret",
		"refresh_token":"fixture-refresh"
	}`), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", credentials)
}

func TestCLIRevoke(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	config := filepath.Join(home, ".config", "rekey", "enroll.yaml")
	if err := os.MkdirAll(filepath.Dir(config), 0700); err != nil {
		t.Fatal(err)
	}
	setTestGoogleADC(t)

	for _, tt := range []struct {
		name    string
		status  int
		withB2  bool
		viewer  bool
		wantUID string
		apiErr  string
	}{
		{"host", http.StatusOK, false, false, "nas01", ""},
		{"host with B2 and Firestore failure", http.StatusForbidden, true, false, "nas01", ""},
		{"viewer with B2 configured", http.StatusOK, true, true, "viewer:nas01", ""},
		{"account deletion rejected", http.StatusOK, false, false, "nas01", "deletion rejected"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			contents := "storage:\n"
			if tt.withB2 {
				contents = testB2AdminConfig
			}
			contents += "  firestore:\n    project: test-project\n"
			if err := os.WriteFile(config, []byte(contents), 0600); err != nil {
				t.Fatal(err)
			}

			var accountDeletions int
			var deleted bool
			b2Started := make(chan struct{})

			mockRequests(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.Method + " " + r.URL.Host + r.URL.Path {
				case "POST oauth2.googleapis.com/token":
					w.Header().Set("Content-Type", "application/json")
					_, _ = io.WriteString(w, `{"access_token":"fixture-access","token_type":"Bearer","expires_in":3600}`)

				case "POST identitytoolkit.googleapis.com/v1/projects/test-project/accounts:batchDelete":
					if tt.withB2 {
						select {
						case <-b2Started:
						case <-r.Context().Done():
							t.Error("Firestore revocation did not overlap with B2")
						}
					}

					accountDeletions++
					if r.Header.Get("Authorization") != "Bearer fixture-access" || r.Header.Get("X-Goog-User-Project") != "test-project" {
						t.Error("missing Google authorization or quota project")
					}

					var body struct {
						LocalIDs []string `json:"localIds"`
						Force    bool     `json:"force"`
					}
					if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
						t.Error(err)
						w.WriteHeader(http.StatusBadRequest)
						return
					}

					if !body.Force || !slices.Equal(body.LocalIDs, []string{tt.wantUID}) {
						t.Errorf("invalid account deletion request: %+v", body)
					}
					w.WriteHeader(tt.status)

					if tt.apiErr != "" {
						_ = json.NewEncoder(w).Encode(map[string]any{"errors": []map[string]string{{"message": tt.apiErr}}})
					} else {
						_, _ = io.WriteString(w, `{}`)
					}

				case "GET api.backblazeb2.com/b2api/v4/b2_authorize_account":
					if !tt.withB2 {
						t.Error("unexpected B2 revocation")
						w.WriteHeader(http.StatusBadRequest)
						return
					}

					testB2AdminAuthorization(t, w, r, "listKeys", "deleteKeys")
					close(b2Started)

				case "GET api.example/b2api/v4/b2_list_keys":
					key := b2ApplicationKey{
						ID:           "revoke-key",
						BucketIDs:    []string{"bucket"},
						NamePrefix:   "hosts/nas01/",
						Capabilities: []string{"writeFiles"},
					}

					if tt.viewer {
						key.Name = "rekey-view-nas01"
						key.NamePrefix = "hosts/"
						key.Capabilities = []string{"listFiles", "readFiles"}
					}

					_ = json.NewEncoder(w).Encode(map[string]any{"keys": []b2ApplicationKey{key}})

				case "POST api.example/b2api/v4/b2_delete_key":
					deleted = true

				default:
					t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
					w.WriteHeader(http.StatusBadRequest)
				}
			})

			args := []string{"revoke", "nas01"}
			if tt.viewer {
				args = append(args, "--viewer")
			}

			options, ctx := parseTestCLI(t, args...)
			err := ctx.Run(options.Config)

			switch {
			case tt.apiErr != "":
				if err == nil || !strings.Contains(err.Error(), tt.apiErr) {
					t.Errorf("expected Firebase deletion error, got %v", err)
				}
			case tt.status != http.StatusOK:
				if !errors.Is(err, httpStatusError(tt.status)) {
					t.Errorf("revoke with HTTP %d returned %v", tt.status, err)
				}
			default:
				if err != nil {
					t.Errorf("revoke failed: %v", err)
				}
			}

			if accountDeletions != 1 {
				t.Errorf("sent %d account deletion requests, want 1", accountDeletions)
			}
			if deleted != tt.withB2 {
				t.Errorf("B2 key deleted = %t, want %t", deleted, tt.withB2)
			}
		})
	}
}
