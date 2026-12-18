package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
)

const googleCloudScope = "https://www.googleapis.com/auth/cloud-platform"
const firestoreViewerPrefix = "viewer:"

type FirestoreConfig struct {
	Project      string `yaml:"project"`
	APIKey       string `yaml:"api_key,omitempty"`
	RefreshToken string `yaml:"refresh_token,omitempty"`
}

type firestoreStore struct {
	endpoint string
	database string
	tokens   oauth2.TokenSource
}

func (config FirestoreConfig) Writer(ctx context.Context) (string, RotationStore, error) {
	uid, tokens, err := config.firebaseSession(ctx)
	if err != nil {
		return "", nil, err
	}

	if !hostNamePattern.MatchString(uid) {
		return "", nil, errors.New("Firestore submission requires a host refresh token")
	}

	return uid, config.store(tokens), nil
}

func (config FirestoreConfig) Reader(ctx context.Context) (RotationStore, error) {
	uid, tokens, err := config.firebaseSession(ctx)
	if err != nil {
		return nil, err
	}

	if !strings.HasPrefix(uid, firestoreViewerPrefix) {
		return nil, errors.New("Firestore viewing requires a viewer refresh token")
	}

	return config.store(tokens), nil
}

func (config FirestoreConfig) firebaseSession(ctx context.Context) (string, oauth2.TokenSource, error) {
	if err := config.validateProject(); err != nil {
		return "", nil, err
	}
	if config.APIKey == "" || config.RefreshToken == "" {
		return "", nil, errors.New("storage.firestore.api_key and storage.firestore.refresh_token are required")
	}

	refresh := &firebaseTokenSource{
		ctx:      ctx,
		endpoint: "https://securetoken.googleapis.com/v1/token?key=" + url.QueryEscape(config.APIKey),
		refresh:  config.RefreshToken,
	}

	token, err := refresh.Token()
	if err != nil {
		return "", nil, err
	}

	return refresh.uid, oauth2.ReuseTokenSource(token, refresh), nil
}

func (config FirestoreConfig) validateProject() error {
	if config.Project == "" {
		return errors.New("storage.firestore.project is required")
	}

	return nil
}

func (config FirestoreConfig) store(tokens oauth2.TokenSource) RotationStore {
	return &firestoreStore{
		endpoint: "https://firestore.googleapis.com/v1/",
		database: "projects/" + url.PathEscape(config.Project) + "/databases/(default)",
		tokens:   tokens,
	}
}

func googleTokens(ctx context.Context) (oauth2.TokenSource, error) {
	tokens, err := google.DefaultTokenSource(context.WithValue(ctx, oauth2.HTTPClient, requestClient), googleCloudScope)
	if err != nil {
		return nil, fmt.Errorf("load Google Application Default Credentials: %w", err)
	}

	return tokens, nil
}

type firebaseTokenSource struct {
	ctx      context.Context
	endpoint string
	uid      string
	refresh  string
}

func (s *firebaseTokenSource) Token() (*oauth2.Token, error) {
	form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {s.refresh}}
	var response struct {
		IDToken      string `json:"id_token"`
		RefreshToken string `json:"refresh_token"`
		ExpiresIn    string `json:"expires_in"`
		UserID       string `json:"user_id"`
	}

	if err := request(s.ctx, http.MethodPost, s.endpoint, nil, "application/x-www-form-urlencoded", []byte(form.Encode()), &response); err != nil {
		return nil, fmt.Errorf("refresh Firebase ID token: %w", err)
	}

	seconds, err := strconv.Atoi(response.ExpiresIn)
	if err != nil || seconds <= 0 || seconds > 3600 || response.IDToken == "" || response.UserID == "" {
		return nil, errors.New("invalid Firebase token response")
	}
	if s.uid != "" && response.UserID != s.uid {
		return nil, errors.New("Firebase token response changed user ID")
	}

	s.uid = response.UserID

	if response.RefreshToken != "" {
		s.refresh = response.RefreshToken
	}

	return &oauth2.Token{AccessToken: response.IDToken, Expiry: time.Now().Add(time.Duration(seconds) * time.Second)}, nil
}

type firestoreString struct {
	Value string `json:"stringValue"`
}

type firestoreBytes struct {
	Value []byte `json:"bytesValue"`
}

type firestoreBool struct {
	Value bool `json:"booleanValue"`
}

type firestoreFields struct {
	ID         firestoreString `json:"id"`
	Kind       firestoreString `json:"kind"`
	Ciphertext firestoreBytes  `json:"ciphertext"`
	Confirmed  *firestoreBool  `json:"confirmed"`
}

type firestoreDocument struct {
	Name   string          `json:"name,omitempty"`
	Fields firestoreFields `json:"fields"`
}

func (s *firestoreStore) Stage(ctx context.Context, host string, record RotationRecord) error {
	collection := s.hostDocument(host) + "/rotations"
	body := firestoreDocument{Fields: firestoreFields{
		ID:         firestoreString{record.ID},
		Kind:       firestoreString{record.Kind},
		Ciphertext: firestoreBytes{record.Ciphertext},
		Confirmed:  &firestoreBool{false},
	}}

	err := s.do(ctx, http.MethodPost, collection+"?documentId="+url.QueryEscape(record.ID), body, nil)
	if !errors.Is(err, httpStatusError(http.StatusConflict)) {
		return err
	}

	var existing firestoreDocument
	if err := s.do(ctx, http.MethodGet, collection+"/"+url.PathEscape(record.ID), nil, &existing); err != nil {
		return err
	}

	if !bytes.Equal(existing.Fields.Ciphertext.Value, record.Ciphertext) {
		return fmt.Errorf("rotation %s already exists with different ciphertext", record.ID)
	}
	if existing.Fields.Kind.Value != record.Kind {
		return fmt.Errorf("rotation %s already exists with a different kind", record.ID)
	}

	return nil
}

func (s *firestoreStore) Confirm(ctx context.Context, host string, record RotationRecord) error {
	document := s.hostDocument(host) + "/rotations/" + url.PathEscape(record.ID)
	body := map[string]any{"writes": []map[string]any{{
		"update": map[string]any{
			"name":   document,
			"fields": map[string]any{"confirmed": firestoreBool{true}},
		},
		"updateMask":      map[string]any{"fieldPaths": []string{"confirmed"}},
		"currentDocument": map[string]bool{"exists": true},
	}}}

	return s.do(ctx, http.MethodPost, s.database+"/documents:commit", body, nil)
}

func (s *firestoreStore) Read(ctx context.Context, host, credential string, query RotationQuery, emit func(RotationRecord)) (RotationCursor, error) {
	where := map[string]any{"fieldFilter": map[string]any{
		"field": map[string]string{"fieldPath": "kind"},
		"op":    "EQUAL",
		"value": firestoreString{credential},
	}}

	if query.ConfirmedOnly {
		confirmed := map[string]any{"fieldFilter": map[string]any{
			"field": map[string]string{"fieldPath": "confirmed"},
			"op":    "EQUAL",
			"value": firestoreBool{true},
		}}
		where = map[string]any{"compositeFilter": map[string]any{"op": "AND", "filters": []map[string]any{where, confirmed}}}
	}

	structured := map[string]any{
		"from":  []map[string]string{{"collectionId": "rotations"}},
		"where": where,
		"orderBy": []map[string]any{{
			"field":     map[string]string{"fieldPath": "id"},
			"direction": "DESCENDING",
		}},
		"limit": query.Count,
	}

	if query.Before != "" {
		structured["startAt"] = map[string]any{"values": []firestoreString{{query.Before}}, "before": false}
	}

	body := map[string]any{"structuredQuery": structured}
	var response []struct {
		Document *firestoreDocument `json:"document"`
	}

	if err := s.do(ctx, http.MethodPost, s.hostDocument(host)+":runQuery", body, &response); err != nil {
		return RotationCursor{Before: query.Before, More: true}, err
	}

	records := make([]RotationRecord, 0, len(response))

	for _, item := range response {
		if item.Document == nil {
			continue
		}

		id := path.Base(item.Document.Name)
		fields := item.Document.Fields

		if fields.ID.Value != id || fields.Kind.Value != credential || len(fields.Ciphertext.Value) == 0 || fields.Confirmed == nil {
			return RotationCursor{}, fmt.Errorf("invalid Firestore rotation %s", id)
		}

		record := RotationRecord{id, fields.Ciphertext.Value, fields.Kind.Value, fields.Confirmed.Value}
		if _, err := record.Timestamp(); err != nil {
			return RotationCursor{}, err
		}

		records = append(records, record)
	}

	for _, record := range records {
		emit(record)
	}

	if len(records) > 0 && len(records) == query.Count {
		return RotationCursor{Before: records[len(records)-1].ID, More: true}, nil
	}

	return RotationCursor{}, nil
}

func (s *firestoreStore) hostDocument(host string) string {
	return s.database + "/documents/hosts/" + url.PathEscape(host)
}

func (s *firestoreStore) do(ctx context.Context, method, resource string, body, result any) error {
	token, err := s.tokens.Token()
	if err != nil {
		return err
	}

	return jsonRequest(ctx, method, s.endpoint+resource, googleAuth{token: token.AccessToken}.header(), body, result)
}
