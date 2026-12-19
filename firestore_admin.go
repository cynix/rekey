package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"time"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
	"golang.org/x/term"
)

const googleCloudScope = "https://www.googleapis.com/auth/cloud-platform"

func (config FirestoreConfig) enroll(ctx context.Context, uid string) (string, error) {
	if err := config.validateProject(); err != nil {
		return "", err
	}
	if config.APIKey == "" {
		return "", errors.New("storage.firestore.api_key is required for enrollment")
	}

	interactive := term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stderr.Fd()))
	token, err := enrollmentGoogleToken(ctx, interactive)
	if err != nil {
		return "", err
	}

	signer := "rekey-enrollment@" + config.Project + ".iam.gserviceaccount.com"
	now := time.Now().Unix()
	claims, err := json.Marshal(map[string]any{
		"iss": signer,
		"sub": signer,
		"aud": "https://identitytoolkit.googleapis.com/google.identity.identitytoolkit.v1.IdentityToolkit",
		"iat": now,
		"exp": now + 300,
		"uid": uid,
	})
	if err != nil {
		return "", err
	}

	var signed struct {
		JWT string `json:"signedJwt"`
	}
	signURL := "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/" + url.PathEscape(signer) + ":signJwt"
	auth := googleAuth{token.AccessToken, config.Project}.header()
	if err := jsonRequest(ctx, http.MethodPost, signURL, auth, map[string]string{"payload": string(claims)}, &signed); err != nil {
		return "", fmt.Errorf("sign Firebase custom token: %w", err)
	}
	if signed.JWT == "" {
		return "", errors.New("Google IAM returned an empty signed JWT")
	}

	if err := config.deleteAccount(ctx, uid, auth); err != nil {
		return "", err
	}

	body, err := json.Marshal(map[string]any{"token": signed.JWT, "returnSecureToken": true})
	if err != nil {
		return "", err
	}

	var session struct {
		RefreshToken string `json:"refreshToken"`
	}
	exchangeURL := "https://identitytoolkit.googleapis.com/v1/accounts:signInWithCustomToken?key=" + url.QueryEscape(config.APIKey)
	if err := requestOnce(ctx, http.MethodPost, exchangeURL, nil, "application/json", body, &session); err != nil {
		return "", fmt.Errorf("exchange Firebase custom token: %w", err)
	}
	if session.RefreshToken == "" {
		return "", errors.New("Firebase returned an empty refresh token")
	}

	return session.RefreshToken, nil
}

func (config FirestoreConfig) revoke(ctx context.Context, uid string) error {
	if err := config.validateProject(); err != nil {
		return err
	}

	tokens, err := googleTokens(ctx)
	if err != nil {
		return err
	}

	token, err := tokens.Token()
	if err != nil {
		return err
	}

	return config.deleteAccount(ctx, uid, googleAuth{token.AccessToken, config.Project}.header())
}

func (config FirestoreConfig) deleteAccount(ctx context.Context, uid string, auth http.Header) error {
	endpoint := "https://identitytoolkit.googleapis.com/v1/projects/" + url.PathEscape(config.Project) + "/accounts:batchDelete"
	body := map[string]any{"localIds": []string{uid}, "force": true}
	var result struct {
		Errors []struct {
			Message string `json:"message"`
		} `json:"errors"`
	}

	if err := jsonRequest(ctx, http.MethodPost, endpoint, auth, body, &result); err != nil {
		return fmt.Errorf("delete Firebase account %q: %w", uid, err)
	}
	if len(result.Errors) > 0 {
		return fmt.Errorf("delete Firebase account %q: %s", uid, result.Errors[0].Message)
	}

	return nil
}

func (config FirestoreConfig) list(ctx context.Context) ([]provisionedIdentity, error) {
	if err := config.validateProject(); err != nil {
		return nil, err
	}

	tokens, err := googleTokens(ctx)
	if err != nil {
		return nil, err
	}

	endpoint := "https://identitytoolkit.googleapis.com/v1/projects/" + url.PathEscape(config.Project) + "/accounts:batchGet"
	params := url.Values{"maxResults": {"1000"}, "fields": {"nextPageToken,users(localId)"}}
	var identities []provisionedIdentity

	for {
		token, err := tokens.Token()
		if err != nil {
			return identities, err
		}

		var page struct {
			Users []struct {
				UID string `json:"localId"`
			} `json:"users"`
			NextToken string `json:"nextPageToken"`
		}

		auth := googleAuth{token.AccessToken, config.Project}.header()

		if err := jsonRequest(ctx, http.MethodGet, endpoint+"?"+params.Encode(), auth, nil, &page); err != nil {
			return identities, fmt.Errorf("list Firebase accounts: %w", err)
		}

		for _, user := range page.Users {
			if name, viewer := strings.CutPrefix(user.UID, firestoreViewerPrefix); viewer {
				if _, err := enrollmentUID(name, true); err == nil {
					identities = append(identities, provisionedIdentity{"viewer", name})
				}
			} else if hostNamePattern.MatchString(user.UID) {
				identities = append(identities, provisionedIdentity{"host", user.UID})
			}
		}

		if page.NextToken == "" {
			return identities, nil
		}

		params.Set("nextPageToken", page.NextToken)
	}
}

func enrollmentUID(name string, viewer bool) (string, error) {
	if !viewer {
		return name, validateHostName(name)
	}

	if len(name) > 128-len(firestoreViewerPrefix) || !hostNamePattern.MatchString(name) {
		return "", fmt.Errorf("invalid viewer name %q", name)
	}

	return firestoreViewerPrefix + name, nil
}

func enrollmentGoogleToken(ctx context.Context, interactive bool) (*oauth2.Token, error) {
	token, err := googleAccessToken(ctx)
	if err == nil || os.Getenv("GOOGLE_APPLICATION_CREDENTIALS") != "" {
		return token, err
	}

	var exchangeErr *oauth2.RetrieveError
	missing := strings.Contains(err.Error(), "google: could not find default credentials.")
	invalidGrant := errors.As(err, &exchangeErr) && exchangeErr.ErrorCode == "invalid_grant"
	if !missing && !invalidGrant {
		return nil, err
	}

	if !interactive {
		return nil, fmt.Errorf("run rekey enroll in a terminal to sign in to Google: %w", err)
	}

	cmd := exec.CommandContext(ctx, "gcloud", "auth", "application-default", "login",
		"--scopes=openid,https://www.googleapis.com/auth/userinfo.email,"+googleCloudScope)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stderr, os.Stderr
	if loginErr := cmd.Run(); loginErr != nil {
		return nil, errors.Join(err, fmt.Errorf("gcloud auth application-default login: %w", loginErr))
	}

	return googleAccessToken(ctx)
}

func googleAccessToken(ctx context.Context) (*oauth2.Token, error) {
	tokens, err := googleTokens(ctx)
	if err != nil {
		return nil, err
	}

	return tokens.Token()
}

func googleTokens(ctx context.Context) (oauth2.TokenSource, error) {
	tokens, err := google.DefaultTokenSource(context.WithValue(ctx, oauth2.HTTPClient, requestClient), googleCloudScope)
	if err != nil {
		return nil, fmt.Errorf("load Google Application Default Credentials: %w", err)
	}

	return tokens, nil
}
