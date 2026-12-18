package main

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIList(t *testing.T) {
	setTestGoogleADC(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	config := filepath.Join(home, ".config", "rekey", "enroll.yaml")

	if err := os.MkdirAll(filepath.Dir(config), 0700); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(config, []byte(testB2AdminConfig+"  firestore:\n    project: test-project\n"), 0600); err != nil {
		t.Fatal(err)
	}

	hostKey := b2ApplicationKey{
		ID: "host-1", Name: "rekey-host-nas-01", BucketIDs: []string{"bucket"},
		NamePrefix: "hosts/nas_01/", Capabilities: []string{"writeFiles"},
	}
	viewerKey := b2ApplicationKey{
		ID: "viewer-1", Name: "rekey-view-laptop", BucketIDs: []string{"bucket"},
		NamePrefix: "hosts/", Capabilities: []string{"readFiles", "listFiles"},
	}

	foreignKey := hostKey
	foreignKey.ID, foreignKey.BucketIDs, foreignKey.NamePrefix = "foreign", []string{"other"}, "hosts/foreign/"
	unmanagedViewer := viewerKey
	unmanagedViewer.ID, unmanagedViewer.Name = "unmanaged", "manual-viewer"
	duplicateHost := hostKey
	duplicateHost.ID = "host-2"
	otherViewer := viewerKey
	otherViewer.ID, otherViewer.Name = "viewer-2", "rekey-view-tablet"

	for _, tt := range []struct {
		name   string
		denied bool
		want   string
	}{
		{"both backends", false, "TYPE NAME BACKENDS\nhost box Firestore\nhost nas_01 Firestore/B2\nviewer desk Firestore\nviewer laptop Firestore/B2\nviewer tablet B2"},
		{"Firestore denied", true, "TYPE NAME BACKENDS\nhost nas_01 B2\nviewer laptop B2\nviewer tablet B2"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			mockRequests(t, func(w http.ResponseWriter, r *http.Request) {
				query := r.URL.Query()

				switch r.Method + " " + r.URL.Host + r.URL.Path {
				case "POST oauth2.googleapis.com/token":
					w.Header().Set("Content-Type", "application/json")
					_, _ = io.WriteString(w, `{"access_token":"inventory-access","token_type":"Bearer","expires_in":3600}`)

				case "GET identitytoolkit.googleapis.com/v1/projects/test-project/accounts:batchGet":
					if r.Header.Get("Authorization") != "Bearer inventory-access" || r.Header.Get("X-Goog-User-Project") != "test-project" {
						t.Error("missing Google authorization or quota project")
					}

					if query.Get("fields") != "nextPageToken,users(localId)" {
						t.Error("account listing should request only UIDs and the pagination token")
					}

					if tt.denied {
						w.WriteHeader(http.StatusForbidden)
						return
					}

					switch query.Get("nextPageToken") {
					case "":
						_, _ = io.WriteString(w, `{"users":[{"localId":"viewer:laptop"},{"localId":"nas_01"},{"localId":"not/a/uid"}],"nextPageToken":"next+/="}`)
					case "next+/=":
						_, _ = io.WriteString(w, `{"users":[{"localId":"box"},{"localId":"viewer:desk"},{"localId":"viewer:"}]}`)
					default:
						t.Error("unexpected Firebase page token")
						w.WriteHeader(http.StatusBadRequest)
					}

				case "GET api.backblazeb2.com/b2api/v4/b2_authorize_account":
					testB2AdminAuthorization(t, w, r, "listKeys")

				case "GET api.example/b2api/v4/b2_list_keys":
					if query.Get("accountId") != "account" {
						t.Error("missing B2 account ID")
					}

					switch query.Get("startApplicationKeyId") {
					case "":
						_ = json.NewEncoder(w).Encode(map[string]any{
							"keys":                 []b2ApplicationKey{hostKey, viewerKey, foreignKey, unmanagedViewer},
							"nextApplicationKeyId": "next-key",
						})
					case "next-key":
						_ = json.NewEncoder(w).Encode(map[string]any{"keys": []b2ApplicationKey{duplicateHost, otherViewer}})
					default:
						t.Error("unexpected B2 page cursor")
						w.WriteHeader(http.StatusBadRequest)
					}

				default:
					t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
					w.WriteHeader(http.StatusBadRequest)
				}
			})

			output, err := os.CreateTemp(t.TempDir(), "list-output")
			if err != nil {
				t.Fatal(err)
			}
			defer output.Close()

			stdout := os.Stdout
			os.Stdout = output
			defer func() { os.Stdout = stdout }()

			options, cli := parseTestCLI(t, "list")
			err = cli.Run(options.Config)
			if tt.denied {
				if !errors.Is(err, httpStatusError(http.StatusForbidden)) || !strings.Contains(err.Error(), "Firestore") {
					t.Fatalf("list error = %v, want Firestore HTTP 403", err)
				}
			} else if err != nil {
				t.Fatal(err)
			}

			data, err := os.ReadFile(output.Name())
			if err != nil {
				t.Fatal(err)
			}

			lines := strings.Split(strings.TrimSpace(string(data)), "\n")

			for i, line := range lines {
				lines[i] = strings.Join(strings.Fields(line), " ")
			}

			if got := strings.Join(lines, "\n"); got != tt.want {
				t.Errorf("list output:\n%s\nwant:\n%s", got, tt.want)
			}
		})
	}
}
