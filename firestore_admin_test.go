package main

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestEnrollmentGoogleToken(t *testing.T) {
	for _, tt := range []struct {
		name         string
		oauthError   string
		interactive  bool
		override     bool
		loginMode    string
		wantRequests []string
		wantError    string
	}{
		{"valid credentials", "", true, false, "", []string{"stored"}, ""},
		{"reauthenticate and reload credentials", "invalid_grant", true, false, "refresh", []string{"stored", "renewed"}, ""},
		{"noninteractive", "invalid_grant", false, false, "", []string{"stored"}, "run rekey enroll in a terminal"},
		{"explicit credentials", "invalid_grant", true, true, "", []string{"stored"}, "invalid_rapt"},
		{"unrelated OAuth error", "invalid_client", true, false, "", []string{"stored"}, "invalid_client"},
		{"login fails", "invalid_grant", true, false, "fail", []string{"stored"}, "gcloud auth application-default login: exit status 3"},
		{"credentials still rejected after login", "invalid_grant", true, false, "unchanged", []string{"stored", "stored"}, "invalid_rapt"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			home := t.TempDir()
			adc := filepath.Join(home, ".config", "gcloud", "application_default_credentials.json")
			if err := os.MkdirAll(filepath.Dir(adc), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(adc, []byte(`{"type":"authorized_user","client_id":"fixture-client","client_secret":"fixture-secret","refresh_token":"stored"}`), 0600); err != nil {
				t.Fatal(err)
			}

			override := ""
			if tt.override {
				override = adc
			}

			t.Setenv("HOME", home)
			t.Setenv("PATH", home)
			t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", override)
			t.Setenv("REKEY_TEST_LOGIN_MODE", tt.loginMode)

			const gcloud = `#!/bin/sh
set -eu
[ "$*" = 'auth application-default login --scopes=openid,https://www.googleapis.com/auth/userinfo.email,https://www.googleapis.com/auth/cloud-platform' ]
printf 'login\n' >> "$HOME/login-calls"
case "$REKEY_TEST_LOGIN_MODE" in
  refresh) printf '%s' '{"type":"authorized_user","client_id":"fixture-client","client_secret":"fixture-secret","refresh_token":"renewed"}' > "$HOME/.config/gcloud/application_default_credentials.json" ;;
  unchanged) exit 0 ;;
  *) exit 3 ;;
esac
`
			if err := os.WriteFile(filepath.Join(home, "gcloud"), []byte(gcloud), 0700); err != nil {
				t.Fatal(err)
			}

			var requests []string

			mockRequests(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.URL.Host != "oauth2.googleapis.com" || r.URL.Path != "/token" {
					t.Errorf("unexpected request %s %s", r.Method, r.URL)
					w.WriteHeader(http.StatusBadRequest)
					return
				}

				refresh := r.FormValue("refresh_token")
				requests = append(requests, refresh)
				w.Header().Set("Content-Type", "application/json")
				if refresh == "stored" && tt.oauthError != "" {
					w.WriteHeader(http.StatusBadRequest)
					_, _ = fmt.Fprintf(w, `{"error":%q,"error_description":"reauth related error (invalid_rapt)"}`, tt.oauthError)
					return
				}

				_, _ = io.WriteString(w, `{"access_token":"fixture-access","token_type":"Bearer","expires_in":3600}`)
			})

			token, err := enrollmentGoogleToken(t.Context(), tt.interactive)
			if tt.wantError == "" {
				if err != nil || token == nil || token.AccessToken != "fixture-access" {
					t.Fatalf("expected Google access token, got %v", err)
				}
			} else if token != nil || err == nil || !strings.Contains(err.Error(), tt.wantError) {
				t.Fatalf("token acquisition returned %v, want %q and no token", err, tt.wantError)
			}

			if !slices.Equal(requests, tt.wantRequests) {
				t.Errorf("token requests = %v, want %v", requests, tt.wantRequests)
			}

			log, err := os.ReadFile(filepath.Join(home, "login-calls"))
			if tt.loginMode == "" {
				if !os.IsNotExist(err) {
					t.Errorf("gcloud unexpectedly ran: %q, %v", log, err)
				}
			} else if err != nil || string(log) != "login\n" {
				t.Errorf("expected one gcloud invocation, got %q, %v", log, err)
			}
		})
	}
}

func TestFirestoreEnrollmentRetriesByReplacingAccount(t *testing.T) {
	setTestGoogleADC(t)
	config := FirestoreConfig{Project: "test-project", APIKey: "web-key"}
	var steps []string
	var exchanges int

	mockRequests(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Host + r.URL.Path {
		case "POST oauth2.googleapis.com/token":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"access_token":"fixture-access","token_type":"Bearer","expires_in":3600}`)

		case "POST iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/rekey-enrollment@" + "test-project.iam.gserviceaccount.com:signJwt":
			steps = append(steps, "sign")
			_, _ = io.WriteString(w, `{"signedJwt":"fixture-jwt"}`)

		case "POST identitytoolkit.googleapis.com/v1/projects/test-project/accounts:batchDelete":
			steps = append(steps, "delete")
			_, _ = io.WriteString(w, `{}`)

		case "POST identitytoolkit.googleapis.com/v1/accounts:signInWithCustomToken":
			steps = append(steps, "exchange")
			exchanges++
			if exchanges == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}

			_, _ = io.WriteString(w, `{"refreshToken":"new-fixture-session"}`)

		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL)
			w.WriteHeader(http.StatusBadRequest)
		}
	})

	if token, err := config.enroll(t.Context(), testHostID); token != "" || err == nil || !strings.Contains(err.Error(), "exchange Firebase custom token") {
		t.Fatalf("expected exchange error and no refresh token, got %v", err)
	}
	if token, err := config.enroll(t.Context(), testHostID); token != "new-fixture-session" || err != nil {
		t.Fatalf("expected a replacement refresh token, got %v", err)
	}

	want := []string{"sign", "delete", "exchange", "sign", "delete", "exchange"}
	if !slices.Equal(steps, want) {
		t.Errorf("enrollment requests = %v, want %v", steps, want)
	}
}
