package main

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"filippo.io/age"
)

type fixtureTransport http.HandlerFunc

func (f fixtureTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	w := httptest.NewRecorder()
	f(w, r)
	return w.Result(), nil
}

func mockRequests(t *testing.T, handler fixtureTransport) {
	t.Helper()

	previous := requestClient.Transport
	requestClient.Transport = handler
	t.Cleanup(func() { requestClient.Transport = previous })
}

func b2Authorization(w http.ResponseWriter, prefix string, caps ...string) {
	_ = json.NewEncoder(w).Encode(map[string]any{
		"authorizationToken": "account-token",
		"apiInfo": map[string]any{"storageApi": map[string]any{
			"apiUrl": "https://api.example", "downloadUrl": "https://download.example",
			"allowed": map[string]any{
				"buckets":    []map[string]string{{"id": "bucket"}},
				"namePrefix": prefix, "capabilities": caps,
			},
		}},
	})
}

func TestB2Rotation(t *testing.T) {
	const hostPrefix = "hosts/" + testHostID + "/"
	identity, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}

	for _, tt := range []struct {
		scenario       string
		wantUploadURLs int
	}{
		{"success", 1},
		{"retry", 4},
		{"mismatched host", 0},
		{"invalid acknowledgement", 1},
		{"confirmation failure", 1},
	} {
		t.Run(tt.scenario, func(t *testing.T) {
			previous := rotationLockPath
			rotationLockPath = filepath.Join(t.TempDir(), "missing", "lock")
			t.Cleanup(func() { rotationLockPath = previous })

			config, err := loadSubmissionConfig(writeTestConfig(t, fmt.Sprintf(`
encryption:
  age:
    recipients: [%s]
storage:
  firestore:
    project: fixture
    api_key: fixture
    refresh_token: fixture
  b2:
    key_id: host-key
    application_key: fixture
`, identity.Recipient())))
			if err != nil {
				t.Fatal(err)
			}

			var staged firestoreDocument
			var uploaded []byte
			var name string
			var applied, firestoreConfirmed, b2Confirmed bool
			var uploadURLs int
			var requests atomic.Int32

			authorized := make(chan struct{})
			staging := make(chan struct{})
			confirming := make(chan struct{})
			waitForB2 := func(r *http.Request, started <-chan struct{}) {
				if tt.scenario == "success" {
					select {
					case <-started:
					case <-r.Context().Done():
						t.Errorf("%s did not overlap with B2", r.URL.Path)
					}
				}
			}

			mockRequests(t, func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)

				switch r.Method + " " + r.URL.Host + r.URL.Path {
				case "POST securetoken.googleapis.com/v1/token":
					waitForB2(r, authorized)
					_, _ = fmt.Fprintf(w, `{"id_token":"fixture","user_id":%q,"expires_in":"3600"}`, testHostID)

				case "GET api.backblazeb2.com/b2api/v4/b2_authorize_account":
					if key, secret, ok := r.BasicAuth(); !ok || key != "host-key" || secret != "fixture" {
						t.Error("incorrect B2 basic authentication")
					}

					prefix := hostPrefix
					if tt.scenario == "mismatched host" {
						prefix = "hosts/nas02/"
					}
					b2Authorization(w, prefix, "writeFiles")
					close(authorized)

				case "POST firestore.googleapis.com/v1/projects/fixture/databases/(default)/documents/" + hostPrefix + "rotations":
					waitForB2(r, staging)
					if err := json.NewDecoder(r.Body).Decode(&staged); err != nil {
						t.Error(err)
					}

				case "POST firestore.googleapis.com/v1/projects/fixture/databases/(default)/documents:commit":
					waitForB2(r, confirming)
					if !applied {
						t.Error("confirmed before local change")
					}
					firestoreConfirmed = true

				case "GET api.example/b2api/v4/b2_get_upload_url":
					if r.Header.Get("Authorization") != "account-token" || r.URL.Query().Get("bucketId") != "bucket" {
						t.Error("invalid upload authorization request")
					}

					uploadURLs++
					_, _ = fmt.Fprintf(w, `{"uploadUrl":"https://upload.example/upload","authorizationToken":"upload-%d"}`, uploadURLs)

				case "POST upload.example/upload":
					body, err := io.ReadAll(r.Body)
					if err != nil {
						t.Error(err)
					}
					checksum := fmt.Sprintf("%x", sha1.Sum(body))
					if r.Header.Get("Authorization") != fmt.Sprintf("upload-%d", uploadURLs) || r.ContentLength != int64(len(body)) || r.Header.Get("X-Bz-Content-Sha1") != checksum {
						t.Error("incorrect upload headers")
					}

					filename, err := url.PathUnescape(r.Header.Get("X-Bz-File-Name"))
					if err != nil || !strings.HasPrefix(filename, hostPrefix+"post/") {
						t.Error("invalid upload name")
					}

					if !applied {
						if name != "" && (name != filename || !bytes.Equal(body, uploaded)) {
							t.Error("retry changed the object")
						}
						name, uploaded = filename, body
						if tt.scenario == "retry" && uploadURLs <= 2 {
							w.WriteHeader([]int{http.StatusServiceUnavailable, http.StatusUnauthorized}[uploadURLs-1])
							return
						}
						if tt.scenario == "invalid acknowledgement" {
							checksum = "wrong"
						}
						close(staging)
					} else {
						if filename != strings.TrimSuffix(name, ".age")+".ack" || string(body) != b2Confirmation {
							t.Error("invalid confirmation marker")
						}
						if tt.scenario == "retry" && uploadURLs == 3 {
							w.WriteHeader(http.StatusUnauthorized)
							return
						}
						if tt.scenario == "confirmation failure" {
							w.WriteHeader(http.StatusForbidden)
							return
						}
						b2Confirmed = true
						close(confirming)
					}

					_ = json.NewEncoder(w).Encode(b2File{ID: "version", Name: filename, Action: "upload", SHA1: checksum})

				default:
					t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
					w.WriteHeader(http.StatusBadRequest)
				}
			})

			rotation, err := config.NewRotation()
			if err != nil {
				t.Fatal(err)
			}

			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()

			err = rotation.Run(ctx, "post", func(applier Applier) error {
				if !bytes.Equal(uploaded, staged.Fields.Ciphertext.Value) || !strings.Contains(name, "/"+staged.Fields.ID.Value+"/") {
					t.Fatal("different records staged")
				}

				var printed strings.Builder

				if err := applier.Print(&printed); err != nil {
					t.Fatal(err)
				}

				plaintext, err := (ageDecryptor{identity}).Decrypt(uploaded)
				if err != nil || plaintext+"\n" != printed.String() {
					t.Fatal("B2 ciphertext does not decrypt to the applied password")
				}

				applied = true
				return nil
			})

			wantConfirmed := tt.scenario == "success" || tt.scenario == "retry"
			wantApplied := wantConfirmed || tt.scenario == "confirmation failure"
			if (err == nil) != wantConfirmed || applied != wantApplied || firestoreConfirmed != wantApplied || b2Confirmed != wantConfirmed {
				t.Fatalf("applied %v, confirmed Firestore %v B2 %v, error %v", applied, firestoreConfirmed, b2Confirmed, err)
			}
			if tt.scenario == "mismatched host" && staged.Fields.ID.Value != "" {
				t.Error("attempted write for mismatched hosts")
			}
			if uploadURLs != tt.wantUploadURLs {
				t.Errorf("requested %d upload URLs, want %d", uploadURLs, tt.wantUploadURLs)
			}
			if tt.scenario == "success" && requests.Load() != 7 {
				t.Errorf("made %d requests, want 7", requests.Load())
			}
		})
	}
}

func TestB2Latest(t *testing.T) {
	const prefix = "hosts/" + testHostID + "/root/"
	newest := RotationRecord{ID: "20231114T221320.000000000Z-b", Kind: "root", Ciphertext: []byte("newest")}
	pending := RotationRecord{ID: "20231114T221320.000000000Z-a", Kind: "root", Ciphertext: []byte("pending")}
	older := RotationRecord{ID: "20231113T221320.000000000Z-c", Kind: "root", Ciphertext: []byte("older")}
	oldest := RotationRecord{ID: "20231112T221320.000000000Z-d", Kind: "root", Ciphertext: []byte("oldest")}
	name := func(record RotationRecord) string { return b2Name(testHostID, record) + ".age" }
	files := []b2File{
		{ID: "hide", Action: "hide", Name: name(newest)},
		{ID: "newest", Action: "upload", Name: name(newest)},
		{ID: "duplicate", Action: "upload", Name: name(newest)},
		{ID: "pending", Action: "upload", Name: name(pending)},
		{ID: "marker", Action: "upload", Name: b2Name(testHostID, older) + ".ack", SHA1: b2SHA1([]byte(b2Confirmation))},
		{ID: "bad", Action: "upload", Name: name(older)},
		{ID: "older", Action: "upload", Name: name(older)},
		{ID: "oldest", Action: "upload", Name: name(oldest)},
	}
	if !slices.IsSortedFunc(files, func(a, b b2File) int { return strings.Compare(a.Name, b.Name) }) {
		t.Fatal("B2 names must sort newest first, with markers first")
	}

	var downloads []string

	mockRequests(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Host == "api.backblazeb2.com" {
			b2Authorization(w, "", "listFiles", "readFiles")
			return
		}
		if r.Header.Get("Authorization") != "account-token" || r.Method != http.MethodGet {
			t.Fatal("expected an authorized GET")
		}

		query := r.URL.Query()

		switch r.URL.Host + r.URL.Path {
		case "api.example/b2api/v4/b2_list_file_versions":
			if query.Get("bucketId") != "bucket" || query.Get("prefix") != prefix {
				t.Fatal("incorrect bucket or prefix")
			}

			if query.Get("startFileName") == "" {
				_ = json.NewEncoder(w).Encode(map[string]any{"files": files[:5], "nextFileName": files[5].Name, "nextFileId": files[5].ID})
				return
			}

			if query.Get("startFileName") == prefix+b2Order(pending.ID)+"/~" && query.Get("startFileId") == "" {
				_ = json.NewEncoder(w).Encode(map[string]any{"files": files[4:]})
				return
			}

			if query.Get("startFileName") != files[5].Name || query.Get("startFileId") != files[5].ID {
				t.Fatal("wrong page cursor")
			}

			_ = json.NewEncoder(w).Encode(map[string]any{"files": files[5:]})

		case "download.example/b2api/v4/b2_download_file_by_id":
			id := query.Get("fileId")
			downloads = append(downloads, id)
			_, _ = io.WriteString(w, id)

		default:
			t.Fatalf("unexpected request %s", r.URL.Path)
		}
	})

	config := StorageConfig{B2: &B2Config{KeyID: "reader", ApplicationKey: "fixture"}}
	stores, err := config.Reader(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	records, err := stores.Latest(t.Context(), testHostID, "root", 2, false)
	if err != nil || len(records) != 2 || records[0].ID != newest.ID || records[1].ID != pending.ID || records[0].Confirmed || records[1].Confirmed {
		t.Fatalf("latest = %v, %v", records, err)
	}
	if !slices.Equal(downloads, []string{"newest", "pending"}) {
		t.Fatalf("unexpected downloads %v", downloads)
	}

	downloads = nil
	records, err = stores.Latest(t.Context(), testHostID, "root", 1, true)
	if err == nil || !strings.Contains(err.Error(), "digest mismatch") || len(records) != 1 || records[0].ID != older.ID || !records[0].Confirmed || !bytes.Equal(records[0].Ciphertext, older.Ciphertext) {
		t.Fatalf("confirmed fallback = %v, %v", records, err)
	}
	if !slices.Equal(downloads, []string{"bad", "older"}) {
		t.Fatalf("unexpected fallback downloads %v", downloads)
	}

	downloads = nil
	var page []RotationRecord

	cursor, err := stores[0].Read(t.Context(), testHostID, "root", RotationQuery{Count: 2, Before: pending.ID}, func(record RotationRecord) {
		page = append(page, record)
	})
	if err == nil || cursor.More || len(page) != 2 || page[0].ID != older.ID || page[1].ID != oldest.ID {
		t.Fatalf("older page returned %d rotations, error = %v", len(page), err)
	}

	if !slices.Equal(downloads, []string{"bad", "older", "oldest"}) {
		t.Fatalf("unexpected older page downloads %v", downloads)
	}
}

func TestB2KeyScope(t *testing.T) {
	config := StorageConfig{B2: &B2Config{KeyID: "host", ApplicationKey: "fixture"}}
	prefix := "hosts/" + testHostID + "/"
	caps := []string{"writeFiles"}

	mockRequests(t, func(w http.ResponseWriter, r *http.Request) {
		b2Authorization(w, prefix, caps...)
	})

	host, stores, err := config.Writer(t.Context())
	if err != nil || host != testHostID || len(stores) != 1 {
		t.Fatalf("B2-only writer = %q, %v", host, err)
	}
	if _, err := config.Reader(t.Context()); err == nil {
		t.Error("accepted write-only key for viewing")
	}

	caps = append(caps, "deleteFiles")

	if _, _, err := config.Writer(t.Context()); err == nil {
		t.Error("accepted overprivileged host key")
	}

	caps = []string{"writeFiles"}

	for _, prefix = range []string{"", "hosts/", "hosts/" + testHostID, "hosts/NAS01/", "hosts/nas/01/"} {
		if _, _, err := config.Writer(t.Context()); err == nil {
			t.Errorf("accepted prefix %q", prefix)
		}
	}

	config.Firestore = &FirestoreConfig{}
	caps = []string{"readFiles", "listFiles"}
	prefix = ""

	readers, err := config.Reader(t.Context())
	if err == nil || !strings.Contains(err.Error(), "Firestore") || len(readers) != 1 || readers[0].name != "B2" {
		t.Fatalf("failed to preserve B2 reader on Firestore failure: %v", err)
	}
}

func TestB2RequiresHTTPS(t *testing.T) {
	config := B2Config{KeyID: "host", ApplicationKey: "fixture"}

	for _, field := range []string{"apiUrl", "downloadUrl", "uploadUrl"} {
		t.Run(field, func(t *testing.T) {
			urls := map[string]string{
				"apiUrl":      "https://api.example",
				"downloadUrl": "https://download.example",
				"uploadUrl":   "https://upload.example/upload",
			}
			urls[field] = "http://insecure.example"

			mockRequests(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Host + r.URL.Path {
				case "api.backblazeb2.com/b2api/v4/b2_authorize_account":
					_, _ = fmt.Fprintf(w, `{"authorizationToken":"fixture","apiInfo":{"storageApi":{
						"apiUrl":%q,"downloadUrl":%q,"allowed":{
							"buckets":[{"id":"bucket"}],"capabilities":["writeFiles"],"namePrefix":%q
						}}}}`, urls["apiUrl"], urls["downloadUrl"], "hosts/"+testHostID+"/")

				case "api.example/b2api/v4/b2_get_upload_url":
					_, _ = fmt.Fprintf(w, `{"uploadUrl":%q,"authorizationToken":"fixture"}`, urls["uploadUrl"])

				default:
					t.Fatalf("unexpected request to %s", r.URL.Host)
				}
			})

			host, store, err := config.Writer(t.Context())
			if err == nil && field == "uploadUrl" {
				err = store.Stage(t.Context(), host, RotationRecord{Kind: "root", Ciphertext: []byte("fixture")})
			}
			if err == nil || !strings.Contains(err.Error(), "must be HTTPS") {
				t.Fatalf("want an HTTPS validation error, got %v", err)
			}
		})
	}
}

func TestViewReadsBackendsConcurrently(t *testing.T) {
	b2AuthorizationStarted := make(chan struct{})
	b2ListingStarted := make(chan struct{})

	mockRequests(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Host + r.URL.Path {
		case "securetoken.googleapis.com/v1/token":
			select {
			case <-b2AuthorizationStarted:
				_, _ = io.WriteString(w, `{"id_token":"fixture-id","user_id":"viewer:laptop","expires_in":"3600"}`)
			case <-r.Context().Done():
				t.Error("Firestore token refresh did not overlap with B2 authorization")
				w.WriteHeader(http.StatusBadRequest)
			}

		case "api.backblazeb2.com/b2api/v4/b2_authorize_account":
			close(b2AuthorizationStarted)
			b2Authorization(w, "hosts/", "listFiles", "readFiles")

		case "firestore.googleapis.com/v1/projects/test-project/databases/(default)/documents/hosts/nas01:runQuery":
			select {
			case <-b2ListingStarted:
				_, _ = io.WriteString(w, `[]`)
			case <-r.Context().Done():
				t.Error("Firestore query did not overlap with B2 listing")
				w.WriteHeader(http.StatusBadRequest)
			}

		case "api.example/b2api/v4/b2_list_file_versions":
			close(b2ListingStarted)
			_, _ = io.WriteString(w, `{"files":[]}`)

		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
		}
	})

	config := StorageConfig{
		B2:        &B2Config{KeyID: "viewer-key", ApplicationKey: "fixture"},
		Firestore: &FirestoreConfig{Project: "test-project", APIKey: "fixture-api", RefreshToken: "fixture-refresh"},
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()

	stores, err := config.Reader(ctx)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := stores.Latest(ctx, "nas01", "root", 2, false); err != nil {
		t.Fatal(err)
	}
}
