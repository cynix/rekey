package main

import (
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/nacl/box"
)

func TestNewPassword(t *testing.T) {
	hostname, err := os.Hostname()
	if err != nil {
		t.Fatal(err)
	}
	hostname, _, _ = strings.Cut(hostname, ".")

	for _, tt := range []struct {
		name, passwordType, recordType string
		mismatch                       bool
	}{
		{"stores and verifies an encrypted password", "root", "r", false},
		{"rejects a different stored password", "geli", "e", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			publicKey, privateKey, err := box.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}

			recordPath := fmt.Sprintf("/src/%x/%s", sha1.Sum([]byte(hostname)), tt.recordType)

			var mu sync.Mutex
			var stored map[string]string

			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()

				var response any

				switch {
				case r.Method == http.MethodGet && r.URL.Path == "/pub.json":
					response = base64.StdEncoding.EncodeToString(publicKey[:])

				case r.Method == http.MethodPatch && r.URL.Path == recordPath+".json":
					if r.URL.Query().Get("auth") != "test-token" {
						http.Error(w, "missing submission token", http.StatusUnauthorized)
						return
					}

					if err := json.NewDecoder(r.Body).Decode(&stored); err != nil {
						http.Error(w, "invalid submission body", http.StatusBadRequest)
						return
					}

				case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, recordPath+"/"):
					epoch := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, recordPath+"/"), ".json")
					sealed, ok := stored[epoch]
					if !ok {
						http.NotFound(w, r)
						return
					}

					if tt.mismatch {
						sealed = base64.StdEncoding.EncodeToString([]byte("different ciphertext"))
					}

					response = sealed

				default:
					http.NotFound(w, r)
					return
				}

				body, err := json.Marshal(response)
				if err != nil {
					t.Errorf("encode fixture response: %v", err)
					http.Error(w, "invalid fixture", http.StatusInternalServerError)
					return
				}

				_, _ = w.Write(body)
			}))
			defer server.Close()

			base, err := url.Parse(server.URL)
			if err != nil {
				t.Fatal(err)
			}

			config := Config{Base: yamlURL{URL: base}, Token: "test-token"}
			password, err := NewPassword(tt.passwordType, config)

			if tt.mismatch {
				if password != nil || err == nil || !strings.Contains(err.Error(), "expected ") {
					t.Fatalf("expected a verification failure, got %v", err)
				}
				return
			}

			if err != nil {
				t.Fatal(err)
			}

			if !password.verified || len(password.password) != 32 {
				t.Fatal("expected a verified 32-character password")
			}

			mu.Lock()
			defer mu.Unlock()

			if len(stored) != 1 {
				t.Fatalf("stored %d passwords, want one", len(stored))
			}

			for _, record := range stored {
				sealed, err := base64.StdEncoding.DecodeString(record)
				if err != nil {
					t.Fatal(err)
				}

				plaintext, ok := box.OpenAnonymous(nil, sealed, publicKey, privateKey)
				if !ok || string(plaintext) != password.password {
					t.Error("stored ciphertext did not decrypt to the generated password")
				}
			}
		})
	}
}

func TestPasswordApplyRequiresVerification(t *testing.T) {
	p := Password{}
	if err := p.Apply(filepath.Join(t.TempDir(), "unused")); err == nil || err.Error() != "cannot apply an unverified password" {
		t.Errorf("Apply error = %v, want verification failure", err)
	}
}
