package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"sync"
	"time"

	"github.com/goccy/go-yaml"
)

type enrollCmd struct {
	Name    string   `arg:"" help:"Stable host or viewer name."`
	Viewer  bool     `help:"Enroll read-only viewer credentials."`
	Backend []string `enum:"firestore,b2" placeholder:"BACKEND" help:"Enroll firestore or b2. Repeat to select both. Defaults to all configured backends."`
}

func (args *enrollCmd) Run(configFile string) error {
	config, err := loadOperatorConfig(configFile, "enroll.yaml")
	if err != nil {
		return err
	}

	uid, err := enrollmentUID(args.Name, args.Viewer)
	if err != nil {
		return err
	}

	storage := config.Storage

	if len(args.Backend) > 0 {
		if !slices.Contains(args.Backend, "firestore") {
			storage.Firestore = nil
		} else if storage.Firestore == nil {
			return errors.New("storage.firestore is not configured for enrollment")
		}

		if !slices.Contains(args.Backend, "b2") {
			storage.B2 = nil
		} else if storage.B2 == nil {
			return errors.New("storage.b2 is not configured for enrollment")
		}
	}

	if storage.Firestore == nil && storage.B2 == nil {
		return errors.New("no storage backends configured for enrollment")
	}

	ctx := context.Background()
	var enrollments sync.WaitGroup
	var refreshToken string
	var key B2Config
	var firestoreErr, b2Err error

	if storage.Firestore != nil {
		enrollments.Go(func() {
			refreshToken, firestoreErr = storage.Firestore.enroll(ctx, uid)
			if firestoreErr != nil {
				firestoreErr = fmt.Errorf("Firestore: %w", firestoreErr)
			}
		})
	}

	if storage.B2 != nil {
		enrollments.Go(func() {
			key, b2Err = storage.B2.enroll(ctx, args.Name, args.Viewer)
			if b2Err != nil {
				b2Err = fmt.Errorf("B2: %w", b2Err)
			}
		})
	}

	enrollments.Wait()

	enrollErr := errors.Join(firestoreErr, b2Err)
	var credentials StorageConfig

	if storage.Firestore != nil && firestoreErr == nil {
		firestore := *storage.Firestore
		firestore.RefreshToken = refreshToken
		credentials.Firestore = &firestore
	}

	if storage.B2 != nil && b2Err == nil {
		credentials.B2 = &key
	}

	if credentials.Firestore == nil && credentials.B2 == nil {
		return enrollErr
	}

	data, err := yaml.Marshal(map[string]StorageConfig{"storage": credentials})
	if err != nil {
		return errors.Join(enrollErr, err)
	}

	_, err = fmt.Print(string(data))
	return errors.Join(enrollErr, err)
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

func (config FirestoreConfig) enroll(ctx context.Context, uid string) (string, error) {
	if err := config.validateProject(); err != nil {
		return "", err
	}
	if config.APIKey == "" {
		return "", errors.New("storage.firestore.api_key is required for enrollment")
	}

	tokens, err := googleTokens(ctx)
	if err != nil {
		return "", err
	}

	token, err := tokens.Token()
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

	var session struct {
		RefreshToken string `json:"refreshToken"`
	}
	body := map[string]any{"token": signed.JWT, "returnSecureToken": true}
	exchangeURL := "https://identitytoolkit.googleapis.com/v1/accounts:signInWithCustomToken?key=" + url.QueryEscape(config.APIKey)
	if err := jsonRequest(ctx, http.MethodPost, exchangeURL, nil, body, &session); err != nil {
		return "", fmt.Errorf("exchange Firebase custom token: %w", err)
	}
	if session.RefreshToken == "" {
		return "", errors.New("Firebase returned an empty refresh token")
	}

	return session.RefreshToken, nil
}
