package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"

	"golang.org/x/oauth2"
)

func TestFirestoreRotation(t *testing.T) {
	const host = testHostID
	const id = "20231114T221320.000000000Z-fixture"
	const database = "projects/demo-rekey/databases/(default)"
	const parent = database + "/documents/hosts/" + host
	const collection = parent + "/rotations"
	ciphertext := bytes.Repeat([]byte{1}, 80)
	var saved firestoreDocument
	creates := 0
	refreshes := 0
	confirms := 0

	type fieldFilter struct {
		Field struct{ FieldPath string }
		Op    string
		Value map[string]any
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			refreshes++
			if err := r.ParseForm(); err != nil || r.Method != http.MethodPost || r.PostForm.Get("grant_type") != "refresh_token" || r.PostForm.Get("refresh_token") != "fixture-refresh" {
				t.Error("invalid Firebase token request")
			}

			_, _ = fmt.Fprintf(w, `{"id_token":"fixture-id","user_id":%q,"expires_in":"3600"}`, host)
			return
		}

		if r.Header.Get("Authorization") != "Bearer fixture-id" {
			t.Error("Firestore request missing Firebase ID token")
		}

		switch r.Method + " " + r.URL.Path {
		case "POST /" + collection:
			creates++
			var doc firestoreDocument
			if err := json.NewDecoder(r.Body).Decode(&doc); err != nil || r.URL.Query().Get("documentId") != id || doc.Fields.ID.Value != id ||
				doc.Fields.Confirmed == nil || doc.Fields.Confirmed.Value {
				t.Error("invalid pending rotation request")
			}

			if creates != 1 {
				w.WriteHeader(http.StatusConflict)
				return
			}

			if doc.Fields.Kind.Value != "geli" || !bytes.Equal(doc.Fields.Ciphertext.Value, ciphertext) {
				t.Error("initial stage must include the kind and ciphertext")
			}

			doc.Name = collection + "/" + id
			saved = doc
			w.WriteHeader(http.StatusServiceUnavailable)

		case "GET /" + collection + "/" + id:
			_ = json.NewEncoder(w).Encode(saved)

		case "POST /" + database + "/documents:commit":
			var body struct {
				Writes []struct {
					Update     firestoreDocument
					UpdateMask struct {
						FieldPaths []string
					}
					CurrentDocument struct{ Exists bool }
				}
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || len(body.Writes) != 1 {
				t.Error("invalid confirmation commit")
				return
			}

			write := body.Writes[0]
			if !write.CurrentDocument.Exists || write.Update.Name != saved.Name || !slices.Equal(write.UpdateMask.FieldPaths, []string{"confirmed"}) ||
				write.Update.Fields.Confirmed == nil || !write.Update.Fields.Confirmed.Value {
				t.Error("confirmation must set confirmed on the existing document")
				return
			}

			confirms++
			saved.Fields.Confirmed = write.Update.Fields.Confirmed

		case "POST /" + parent + ":runQuery":
			var body struct {
				StructuredQuery struct {
					OrderBy []struct {
						Field     struct{ FieldPath string }
						Direction string
					}
					Limit   int
					StartAt *struct {
						Values []firestoreString
						Before bool
					}
					Where struct {
						FieldFilter     *fieldFilter
						CompositeFilter *struct {
							Op      string
							Filters []struct{ FieldFilter fieldFilter }
						}
					}
				}
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Error(err)
			}

			query := body.StructuredQuery
			if len(query.OrderBy) != 1 || query.OrderBy[0].Field.FieldPath != "id" || query.OrderBy[0].Direction != "DESCENDING" {
				t.Error("rotation query must order records newest first on the server")
			}

			var filters []fieldFilter
			if filter := query.Where.FieldFilter; filter != nil {
				filters = append(filters, *filter)
			}
			if composite := query.Where.CompositeFilter; composite != nil {
				if composite.Op != "AND" {
					t.Error("confirmation filter must be an AND composite")
				}

				for _, filter := range composite.Filters {
					filters = append(filters, filter.FieldFilter)
				}
			}

			want := map[string]fieldFilter{
				"kind": {Field: struct{ FieldPath string }{"kind"}, Op: "EQUAL", Value: map[string]any{"stringValue": "geli"}},
			}
			if query.Limit == 1 {
				want["confirmed"] = fieldFilter{Field: struct{ FieldPath string }{"confirmed"}, Op: "EQUAL", Value: map[string]any{"booleanValue": true}}
			} else if query.Limit != 2 {
				t.Errorf("unexpected query limit %d", query.Limit)
			}

			if len(filters) != len(want) {
				t.Errorf("got %d filters, want %d", len(filters), len(want))
			}

			for _, filter := range filters {
				expected, ok := want[filter.Field.FieldPath]
				if !ok || filter.Op != expected.Op || !reflect.DeepEqual(filter.Value, expected.Value) {
					t.Errorf("unexpected query filter %+v", filter)
				}
			}

			if query.StartAt != nil {
				if query.StartAt.Before || !reflect.DeepEqual(query.StartAt.Values, []firestoreString{{id}}) {
					t.Errorf("expected exclusive cursor after %s, got %+v", id, query.StartAt)
				}

				_ = json.NewEncoder(w).Encode([]map[string]any{{"readTime": "ignored"}})
				return
			}

			_ = json.NewEncoder(w).Encode([]map[string]any{{"document": saved}, {"readTime": "ignored"}})

		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	ctx := t.Context()
	source := &firebaseTokenSource{ctx: ctx, endpoint: server.URL + "/token", refresh: "fixture-refresh"}
	token, err := source.Token()
	if err != nil || source.uid != host {
		t.Fatalf("refresh did not identify enrolled host: %v", err)
	}

	store := &firestoreStore{endpoint: server.URL + "/", database: database, tokens: oauth2.ReuseTokenSource(token, source)}
	record := RotationRecord{ID: id, Ciphertext: ciphertext, Kind: "geli"}

	if err := store.Stage(ctx, host, record); err != nil {
		t.Fatal(err)
	}
	if err := store.Stage(ctx, host, RotationRecord{ID: id, Ciphertext: bytes.Repeat([]byte{2}, 80), Kind: "geli"}); err == nil || !strings.Contains(err.Error(), "different ciphertext") {
		t.Fatalf("duplicate create error = %v, want ciphertext mismatch", err)
	}
	if err := store.Stage(ctx, host, RotationRecord{ID: id, Ciphertext: ciphertext, Kind: "root"}); err == nil || !strings.Contains(err.Error(), "different kind") {
		t.Fatalf("duplicate create error = %v, want kind mismatch", err)
	}

	for range 3 {
		if err := store.Confirm(ctx, host, record); err != nil {
			t.Fatal(err)
		}
	}

	for _, count := range []int{2, 1} {
		records, err := (RotationStores{{"Firestore", store}}).Latest(ctx, host, "geli", count, count == 1)
		if err != nil || len(records) != 1 || records[0].ID != id || records[0].Kind != "geli" || !records[0].Confirmed || !bytes.Equal(records[0].Ciphertext, ciphertext) {
			t.Fatalf("latest rotations did not match the confirmed record, error = %v", err)
		}
	}

	_, err = store.Read(ctx, host, "geli", RotationQuery{Count: 2, Before: id}, func(RotationRecord) {
		t.Error("rotation at the cursor was returned again")
	})
	if err != nil {
		t.Fatal(err)
	}

	server.Close()
	if creates != 4 || refreshes != 1 || confirms != 3 {
		t.Errorf("got %d creates, %d token refreshes and %d confirmations, want 4, 1 and 3", creates, refreshes, confirms)
	}
}

func TestFirestoreRefreshRejectsDifferentUser(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintf(w, `{"id_token":"fixture-id","user_id":%q,"expires_in":"3600"}`, "nas02")
	}))
	defer server.Close()

	source := &firebaseTokenSource{t.Context(), server.URL, testHostID, "fixture-refresh"}

	if token, err := source.Token(); token != nil || err == nil || !strings.Contains(err.Error(), "changed user ID") {
		t.Error("expected a user mismatch error and no token")
	}
}

func TestFirestoreConfigValidation(t *testing.T) {
	config := FirestoreConfig{}
	ctx := t.Context()

	if _, _, err := config.Writer(ctx); err == nil || !strings.Contains(err.Error(), "project is required") {
		t.Errorf("invalid writer config returned %v", err)
	}
	if _, err := config.Reader(ctx); err == nil || !strings.Contains(err.Error(), "project is required") {
		t.Errorf("invalid reader config returned %v", err)
	}
	if _, err := config.enroll(ctx, testHostID); err == nil || !strings.Contains(err.Error(), "project is required") {
		t.Errorf("invalid enrollment config returned %v", err)
	}

	config.Project = "test-project"

	if _, _, err := config.Writer(ctx); err == nil || !strings.Contains(err.Error(), "refresh_token are required") {
		t.Errorf("missing writer credentials returned %v", err)
	}
	if _, err := config.enroll(ctx, testHostID); err == nil || !strings.Contains(err.Error(), "api_key is required") {
		t.Errorf("missing enrollment API key returned %v", err)
	}
}

func TestFirestoreViewerSession(t *testing.T) {
	config := FirestoreConfig{Project: "test-project", APIKey: "fixture-key", RefreshToken: "fixture-refresh"}

	for _, uid := range []string{"viewer:laptop", "laptop"} {
		t.Run(uid, func(t *testing.T) {
			mockRequests(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.Method + " " + r.URL.Host + r.URL.Path {
				case "POST securetoken.googleapis.com/v1/token":
					if err := r.ParseForm(); err != nil || r.URL.Query().Get("key") != config.APIKey ||
						r.PostForm.Get("grant_type") != "refresh_token" || r.PostForm.Get("refresh_token") != config.RefreshToken {
						t.Error("invalid Firebase token request")
					}

					_, _ = fmt.Fprintf(w, `{"id_token":"fixture-id","user_id":%q,"expires_in":"3600"}`, uid)

				case "POST firestore.googleapis.com/v1/projects/test-project/databases/(default)/documents/hosts/nas01:runQuery":
					if uid != "viewer:laptop" || r.Header.Get("Authorization") != "Bearer fixture-id" || r.Header.Get("X-Goog-User-Project") != "" {
						t.Error("expected a query authorized by the Firebase viewer token")
					}

					_, _ = fmt.Fprint(w, `[{"readTime":"fixture"}]`)

				default:
					t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
					w.WriteHeader(http.StatusBadRequest)
				}
			})

			ctx := t.Context()
			reader, err := config.Reader(ctx)

			if uid == "viewer:laptop" {
				if err != nil {
					t.Fatal(err)
				}

				if _, err := reader.Read(ctx, "nas01", "root", RotationQuery{Count: 2}, func(RotationRecord) {}); err != nil {
					t.Fatal(err)
				}

				if _, _, err := config.Writer(ctx); err == nil || !strings.Contains(err.Error(), "requires a host refresh token") {
					t.Errorf("viewer token used for submission returned %v", err)
				}
			} else if err == nil || !strings.Contains(err.Error(), "requires a viewer refresh token") {
				t.Errorf("host token used for viewing returned %v", err)
			}
		})
	}
}
