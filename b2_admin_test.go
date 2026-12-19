package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/goccy/go-yaml"
)

const testB2AdminConfig = `
storage:
  b2:
    bucket_id: bucket
    key_id: admin-key
    application_key: fixture
`

func testB2AdminAuthorization(t *testing.T, w http.ResponseWriter, r *http.Request, capabilities ...string) {
	t.Helper()

	if id, key, ok := r.BasicAuth(); !ok || id != "admin-key" || key != "fixture" {
		t.Error("incorrect B2 admin credentials")
	}

	_ = json.NewEncoder(w).Encode(map[string]any{
		"accountId": "account", "authorizationToken": "admin-token",
		"apiInfo": map[string]any{"storageApi": map[string]any{
			"apiUrl": "https://api.example", "downloadUrl": "https://download.example",
			"allowed": map[string]any{"capabilities": capabilities},
		}},
	})
}

func TestCLIEnroll(t *testing.T) {
	const firestore = `  firestore:
    project: test-project
    api_key: web-key
`

	setTestGoogleADC(t)
	host := strings.Repeat("a", 101) + ".nas_01"
	prefix := "hosts/" + host + "/"

	for _, tt := range []struct {
		name, config string
		flags        []string
		firestore    bool
		b2           bool
		failure      string
		wantError    string
	}{
		{"Firestore", "storage:\n" + firestore, nil, true, false, "", ""},
		{"B2", testB2AdminConfig, nil, false, true, "", ""},
		{"both", testB2AdminConfig + firestore, nil, true, true, "", ""},
		{"Firestore viewer", testB2AdminConfig + firestore, []string{"--viewer", "--backend=firestore"}, true, false, "", ""},
		{"B2-only viewer config", testB2AdminConfig, []string{"--viewer"}, false, true, "", ""},
		{"B2 viewer", testB2AdminConfig + firestore, []string{"--viewer", "--backend=b2"}, false, true, "", ""},
		{"viewer on both backends", testB2AdminConfig + firestore, []string{"--viewer"}, true, true, "", ""},
		{"select Firestore", testB2AdminConfig + firestore, []string{"--backend=firestore"}, true, false, "", ""},
		{"select B2", testB2AdminConfig + firestore, []string{"--backend=b2"}, false, true, "", ""},
		{"select both", testB2AdminConfig + firestore, []string{"--backend=b2", "--backend=firestore"}, true, true, "", ""},
		{"Google reauthentication required", testB2AdminConfig + firestore, nil, true, true, "google", "invalid_rapt"},
		{"Firebase exchange fails", testB2AdminConfig + firestore, []string{"--viewer"}, true, true, "exchange", "Firestore: exchange Firebase custom token"},
		{"B2 create fails", testB2AdminConfig + firestore, nil, true, true, "create", "B2: create application key"},
		{"B2 lacks delete capability", testB2AdminConfig + firestore, nil, true, true, "capability", "B2 key management requires the deleteKeys capability"},
		{"B2 old key deletion fails", testB2AdminConfig + firestore, nil, true, true, "delete", `delete application key "old-key"`},
		{"Firebase old account deletion fails", testB2AdminConfig + firestore, nil, true, true, "account", "Firestore: delete Firebase account"},
		{"unconfigured", "storage:\n" + firestore, []string{"--backend=firestore", "--backend=b2"}, false, false, "", "storage.b2 is not configured"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			config := writeTestConfig(t, tt.config)
			viewer := slices.Contains(tt.flags, "--viewer")
			name := host
			b2Created := make(chan struct{})
			var deleted []string
			var firebaseDeleted bool

			if viewer {
				name = "laptop-one"
			}

			uid := name
			previousKey := b2ApplicationKey{
				ID: "old-key", Name: "old-host-name", BucketIDs: []string{"bucket"},
				NamePrefix: prefix, Capabilities: []string{"writeFiles"},
			}
			if viewer {
				uid = "viewer:" + name
				previousKey.Name = "rekey-view-" + name
				previousKey.NamePrefix = "hosts/"
				previousKey.Capabilities = []string{"listFiles", "readFiles"}
			}

			mockRequests(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.Method + " " + r.URL.Host + r.URL.Path {
				case "POST oauth2.googleapis.com/token":
					if !tt.firestore {
						t.Error("contacted Google without selecting Firestore")
						w.WriteHeader(http.StatusBadRequest)
						return
					}

					w.Header().Set("Content-Type", "application/json")
					if tt.failure == "google" {
						w.WriteHeader(http.StatusBadRequest)
						_, _ = io.WriteString(w, `{"error":"invalid_grant","error_description":"reauth related error (invalid_rapt)"}`)
						return
					}

					_, _ = io.WriteString(w, `{"access_token":"fixture-access","token_type":"Bearer","expires_in":3600}`)

				case "POST iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/rekey-enrollment@" + "test-project.iam.gserviceaccount.com:signJwt":
					if tt.b2 && tt.failure == "" {
						select {
						case <-b2Created:
						case <-r.Context().Done():
							t.Error("B2 key creation did not overlap with Firebase token signing")
						}
					}

					var body struct{ Payload string }
					var claims struct{ UID string }
					if err := json.NewDecoder(r.Body).Decode(&body); err != nil || json.Unmarshal([]byte(body.Payload), &claims) != nil {
						t.Error("invalid Firebase custom token signing request")
					}

					if claims.UID != uid {
						t.Errorf("Firebase UID = %q, want %q", claims.UID, uid)
					}

					_, _ = io.WriteString(w, `{"signedJwt":"fixture-jwt"}`)

				case "POST identitytoolkit.googleapis.com/v1/projects/test-project/accounts:batchDelete":
					var body struct {
						UIDs  []string `json:"localIds"`
						Force bool     `json:"force"`
					}
					if err := json.NewDecoder(r.Body).Decode(&body); err != nil || !body.Force || !slices.Equal(body.UIDs, []string{uid}) {
						t.Error("did not delete the selected Firebase account")
					}
					if tt.failure == "account" {
						w.WriteHeader(http.StatusForbidden)
						return
					}

					firebaseDeleted = true
					_, _ = io.WriteString(w, `{}`)

				case "POST identitytoolkit.googleapis.com/v1/accounts:signInWithCustomToken":
					if !firebaseDeleted {
						t.Error("issued a Firebase refresh token before deleting the old account")
					}
					if tt.failure == "exchange" {
						w.WriteHeader(http.StatusForbidden)
						return
					}

					_, _ = io.WriteString(w, `{"refreshToken":"firebase-fixture-refresh"}`)

				case "GET api.backblazeb2.com/b2api/v4/b2_authorize_account":
					if !tt.b2 {
						t.Error("unexpected B2 authorization request")
						w.WriteHeader(http.StatusBadRequest)
						return
					}

					capabilities := []string{"listKeys", "writeKeys"}
					if tt.failure != "capability" {
						capabilities = append(capabilities, "deleteKeys")
					}

					testB2AdminAuthorization(t, w, r, capabilities...)

				case "GET api.example/b2api/v4/b2_list_keys":
					partial := previousKey
					partial.ID = "partial-key"
					other := previousKey
					other.ID = "other-key"
					other.Name = "rekey-view-someone-else"
					if !viewer {
						other.NamePrefix = "hosts/someone-else/"
					}

					_ = json.NewEncoder(w).Encode(map[string]any{"keys": []b2ApplicationKey{previousKey, partial, other}})

				case "POST api.example/b2api/v4/b2_create_key":
					if tt.failure == "create" {
						w.WriteHeader(http.StatusForbidden)
						return
					}
					if tt.failure == "capability" {
						t.Error("created a B2 key without permission to delete the old keys")
					}

					close(b2Created)

					var body struct {
						b2ApplicationKey
						AccountID string `json:"accountId"`
					}
					if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
						t.Error(err)
					}

					wantPrefix, wantCapabilities := prefix, []string{"writeFiles"}

					if viewer {
						wantPrefix, wantCapabilities = "hosts/", []string{"listFiles", "readFiles"}
						if body.Name != "rekey-view-laptop-one" {
							t.Errorf("unexpected viewer key name %q", body.Name)
						}
					} else if !strings.HasPrefix(body.Name, "rekey-host-") || len(body.Name) != 100 {
						t.Errorf("unexpected host key name %q", body.Name)
					}

					if r.Header.Get("Authorization") != "admin-token" || body.AccountID != "account" ||
						body.NamePrefix != wantPrefix ||
						!slices.Equal(body.BucketIDs, []string{"bucket"}) || !slices.Equal(body.Capabilities, wantCapabilities) {
						t.Error("invalid application key creation request")
					}

					body.ID, body.Secret = "host-key", "host-secret"
					_ = json.NewEncoder(w).Encode(body.b2ApplicationKey)

				case "POST api.example/b2api/v4/b2_delete_key":
					var body struct {
						ID string `json:"applicationKeyId"`
					}
					if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
						t.Error(err)
					}

					deleted = append(deleted, body.ID)
					if tt.failure == "delete" {
						w.WriteHeader(http.StatusForbidden)
					}

				default:
					t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
					w.WriteHeader(http.StatusBadRequest)
				}
			})

			output, err := os.CreateTemp(t.TempDir(), "enroll-output")
			if err != nil {
				t.Fatal(err)
			}
			defer output.Close()

			stdout := os.Stdout
			os.Stdout = output
			defer func() { os.Stdout = stdout }()

			options, cli := parseTestCLI(t, append([]string{"enroll", "--config", config, name}, tt.flags...)...)
			err = cli.Run(options.Config)
			if tt.wantError != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantError) {
					t.Fatalf("enroll error = %v, want %q", err, tt.wantError)
				}
			} else if err != nil {
				t.Fatal(err)
			}

			var wantDeleted []string
			if tt.b2 && tt.failure != "capability" && tt.failure != "create" {
				wantDeleted = []string{"old-key", "partial-key"}
			}
			if !slices.Equal(deleted, wantDeleted) {
				t.Errorf("deleted B2 keys %v, want %v", deleted, wantDeleted)
			}

			data, err := os.ReadFile(output.Name())
			if err != nil {
				t.Fatal(err)
			}

			wantFirestore := tt.firestore && tt.failure != "google" && tt.failure != "exchange" && tt.failure != "account"
			wantB2 := tt.b2 && tt.failure != "capability" && tt.failure != "create" && tt.failure != "delete"
			if !wantFirestore && !wantB2 {
				if len(data) != 0 {
					t.Error("failed enrollment printed credentials")
				}
				return
			}

			var credentials Config
			if err := yaml.UnmarshalWithOptions(data, &credentials, yaml.Strict()); err != nil {
				t.Fatal(err)
			}

			if wantB2 && wantFirestore {
				output := string(data)
				b2 := strings.Index(output, "\n  b2:\n")
				firestore := strings.Index(output, "\n  firestore:\n")
				if b2 < 0 || firestore < 0 || b2 >= firestore {
					t.Error("enrollment must print b2 before firestore")
				}
			}

			if wantB2 {
				if credentials.Storage.B2 == nil || *credentials.Storage.B2 != (B2Config{KeyID: "host-key", ApplicationKey: "host-secret"}) {
					t.Error("enrollment did not print the B2 host credentials")
				}
			} else if credentials.Storage.B2 != nil {
				t.Error("Firestore-only enrollment printed B2 credentials")
			}

			if wantFirestore {
				want := FirestoreConfig{Project: "test-project", APIKey: "web-key", RefreshToken: "firebase-fixture-refresh"}
				if credentials.Storage.Firestore == nil || *credentials.Storage.Firestore != want {
					t.Error("enrollment did not print the complete Firestore storage config")
				}
			} else if credentials.Storage.Firestore != nil {
				t.Error("printed credentials without a successful Firestore enrollment")
			}
		})
	}
}

func TestCLIB2Revoke(t *testing.T) {
	config := writeTestConfig(t, testB2AdminConfig)
	const viewerName = "rekey-view-laptop-one"
	const otherViewerName = "rekey-view-laptop-two"
	var deleted []string

	mockRequests(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Host + r.URL.Path {
		case "GET api.backblazeb2.com/b2api/v4/b2_authorize_account":
			testB2AdminAuthorization(t, w, r, "listKeys", "deleteKeys")

		case "GET api.example/b2api/v4/b2_list_keys":
			if r.Header.Get("Authorization") != "admin-token" || r.URL.Query().Get("accountId") != "account" {
				t.Fatal("invalid key list request")
			}

			switch r.URL.Query().Get("startApplicationKeyId") {
			case "":
				_, _ = fmt.Fprintf(w, `{"nextApplicationKeyId":"page-two","keys":[
					{"applicationKeyId":"first-host-key","bucketIds":["bucket"],"namePrefix":"hosts/nas01/","capabilities":["writeFiles"]},
					{"applicationKeyId":"other-bucket","bucketIds":["other"],"namePrefix":"hosts/nas01/","capabilities":["writeFiles"]},
					{"applicationKeyId":"multiple-buckets","bucketIds":["bucket","other"],"namePrefix":"hosts/nas01/","capabilities":["writeFiles"]},
					{"applicationKeyId":"first-viewer-key","keyName":%q,"bucketIds":["bucket"],"namePrefix":"hosts/","capabilities":["readFiles","listFiles"]},
					{"applicationKeyId":"other-viewer","keyName":%q,"bucketIds":["bucket"],"namePrefix":"hosts/","capabilities":["listFiles","readFiles"]},
					{"applicationKeyId":"viewer-wrong-prefix","keyName":%q,"bucketIds":["bucket"],"namePrefix":"hosts/nas01/","capabilities":["listFiles","readFiles"]}
				]}`, viewerName, otherViewerName, viewerName)
			case "page-two":
				_, _ = fmt.Fprintf(w, `{"nextApplicationKeyId":null,"keys":[
					{"applicationKeyId":"second-host-key","bucketIds":["bucket"],"namePrefix":"hosts/nas01/","capabilities":["writeFiles"]},
					{"applicationKeyId":"other-host","bucketIds":["bucket"],"namePrefix":"hosts/nas010/","capabilities":["writeFiles"]},
					{"applicationKeyId":"second-viewer-key","keyName":%q,"bucketIds":["bucket"],"namePrefix":"hosts/","capabilities":["listFiles","readFiles"]},
					{"applicationKeyId":"viewer-wrong-bucket","keyName":%q,"bucketIds":["other"],"namePrefix":"hosts/","capabilities":["listFiles","readFiles"]},
					{"applicationKeyId":"viewer-with-write","keyName":%q,"bucketIds":["bucket"],"namePrefix":"hosts/","capabilities":["listFiles","readFiles","writeFiles"]}
				]}`, viewerName, viewerName, viewerName)
			default:
				t.Fatal("unexpected key list cursor")
			}

		case "POST api.example/b2api/v4/b2_delete_key":
			var key b2ApplicationKey
			if err := json.NewDecoder(r.Body).Decode(&key); err != nil || r.Header.Get("Authorization") != "admin-token" {
				t.Fatal("invalid key deletion request")
			}

			deleted = append(deleted, key.ID)
			if key.ID == "first-host-key" {
				w.WriteHeader(http.StatusForbidden)
			}

		default:
			t.Fatalf("unexpected request %s %s", r.Method, r.URL.Path)
		}
	})

	options, cli := parseTestCLI(t, "revoke", "--config", config, "nas01")
	err := cli.Run(options.Config)
	if !errors.Is(err, httpStatusError(http.StatusForbidden)) || !strings.Contains(err.Error(), "first-host-key") {
		t.Errorf("revoke did not report the failed key deletion: %v", err)
	}
	if !slices.Equal(deleted, []string{"first-host-key", "second-host-key"}) {
		t.Errorf("unexpected keys targeted for host revocation: %v", deleted)
	}

	deleted = nil
	options, cli = parseTestCLI(t, "revoke", "--config", config, "--viewer", "laptop-one")
	if err := cli.Run(options.Config); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(deleted, []string{"first-viewer-key", "second-viewer-key"}) {
		t.Errorf("unexpected keys targeted for viewer revocation: %v", deleted)
	}
}

func TestB2ViewerKeyName(t *testing.T) {
	longestName := strings.Repeat("a", 89)

	scope, err := b2Scope(longestName, true)
	if err != nil || scope.name != "rekey-view-"+longestName {
		t.Fatalf("viewer name at the B2 limit produced %q, error %v", scope.name, err)
	}

	for _, name := range []string{"laptop.one", "laptop_one", longestName + "a"} {
		if _, err := b2Scope(name, true); err == nil {
			t.Errorf("B2 viewer name %q should be rejected", name)
		}
	}
}
