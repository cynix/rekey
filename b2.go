package main

import (
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

const b2API = "/b2api/v4/"
const b2Confirmation = "confirmed\n"

var b2Object = regexp.MustCompile(`^([0-9a-f]+)/([0-9]{8}T[0-9]{6}\.[0-9]{9}Z-[A-Za-z0-9_-]+)/[0-9a-f]{64}\.(ack|age)$`)

type B2Config struct {
	BucketID       string `yaml:"bucket_id,omitempty"`
	KeyID          string `yaml:"key_id"`
	ApplicationKey string `yaml:"application_key"`
}

type b2Store struct {
	APIURL      string `json:"apiUrl"`
	DownloadURL string `json:"downloadUrl"`
	Allowed     struct {
		Buckets []struct {
			ID string `json:"id"`
		} `json:"buckets"`
		Capabilities []string `json:"capabilities"`
		NamePrefix   string   `json:"namePrefix"`
	} `json:"allowed"`
	accountID  string
	header     http.Header
	uploadAuth b2UploadAuthorization
}

type b2UploadAuthorization struct {
	URL   string `json:"uploadUrl"`
	Token string `json:"authorizationToken"`
}

type b2File struct {
	ID     string `json:"fileId"`
	Name   string `json:"fileName"`
	Action string `json:"action"`
	SHA1   string `json:"contentSha1"`
}

func (c B2Config) Writer(ctx context.Context) (string, RotationStore, error) {
	store, err := c.authorizeStorage(ctx)
	if err != nil {
		return "", nil, err
	}

	host, ok := b2HostName(store.Allowed.NamePrefix)
	if !ok {
		return "", nil, errors.New("submission key must be restricted to hosts/<host>/")
	}
	if !slices.Equal(store.Allowed.Capabilities, []string{"writeFiles"}) {
		return "", nil, errors.New("submission key must have only the writeFiles capability")
	}

	return host, store, nil
}

func (c B2Config) Reader(ctx context.Context) (RotationStore, error) {
	store, err := c.authorizeStorage(ctx)
	if err != nil {
		return nil, err
	}

	caps := store.Allowed.Capabilities
	if !slices.Contains(caps, "listFiles") || !slices.Contains(caps, "readFiles") {
		return nil, errors.New("viewer key needs listFiles and readFiles capabilities")
	}

	return store, nil
}

func b2HostName(prefix string) (string, bool) {
	host := strings.TrimSuffix(strings.TrimPrefix(prefix, "hosts/"), "/")
	return host, hostNamePattern.MatchString(host) && prefix == "hosts/"+host+"/"
}

func (c B2Config) authorizeStorage(ctx context.Context) (*b2Store, error) {
	store, err := c.authorize(ctx)
	if err != nil {
		return nil, err
	}
	if len(store.Allowed.Buckets) != 1 || store.Allowed.Buckets[0].ID == "" {
		return nil, errors.New("application key must be restricted to one bucket")
	}

	return store, nil
}

func (c B2Config) authorize(ctx context.Context) (*b2Store, error) {
	if c.KeyID == "" || c.ApplicationKey == "" {
		return nil, errors.New("storage.b2.key_id and storage.b2.application_key are required")
	}

	credentials := base64.StdEncoding.EncodeToString([]byte(c.KeyID + ":" + c.ApplicationKey))
	header := http.Header{"Authorization": {"Basic " + credentials}}
	var response struct {
		AccountID string `json:"accountId"`
		Token     string `json:"authorizationToken"`
		APIInfo   struct {
			Storage b2Store `json:"storageApi"`
		} `json:"apiInfo"`
	}

	if err := jsonRequest(ctx, http.MethodGet, "https://api.backblazeb2.com"+b2API+"b2_authorize_account", header, nil, &response); err != nil {
		return nil, fmt.Errorf("authorize application key: %w", err)
	}

	store := &response.APIInfo.Storage
	if response.Token == "" {
		return nil, errors.New("incomplete B2 authorization response")
	}
	if !isHTTPSURL(store.APIURL) || !isHTTPSURL(store.DownloadURL) {
		return nil, errors.New("B2 API and download URLs must be HTTPS")
	}

	store.accountID = response.AccountID
	store.header = http.Header{"Authorization": {response.Token}}
	return store, nil
}

func (s *b2Store) Stage(ctx context.Context, host string, record RotationRecord) error {
	return s.upload(ctx, b2Name(host, record)+".age", record.Ciphertext)
}

func (s *b2Store) Confirm(ctx context.Context, host string, record RotationRecord) error {
	return s.upload(ctx, b2Name(host, record)+".ack", []byte(b2Confirmation))
}

func (s *b2Store) Read(ctx context.Context, host, kind string, query RotationQuery, emit func(RotationRecord)) (RotationCursor, error) {
	prefix := "hosts/" + host + "/" + kind + "/"
	params := url.Values{"bucketId": {s.Allowed.Buckets[0].ID}, "prefix": {prefix}}
	var errs []error
	var confirmed, downloaded, lastID string
	remaining := query.Count

	if query.Before != "" {
		// Rotation IDs start with a digit. This sorts after every object for that ID.
		params.Set("startFileName", prefix+b2Order(query.Before)+"/~")
	}

	for {
		var page struct {
			Files    []b2File `json:"files"`
			NextName string   `json:"nextFileName"`
			NextID   string   `json:"nextFileId"`
		}

		endpoint := s.APIURL + b2API + "b2_list_file_versions?" + params.Encode()
		if err := jsonRequest(ctx, http.MethodGet, endpoint, s.header, nil, &page); err != nil {
			errs = append(errs, fmt.Errorf("list file versions: %w", err))
			return RotationCursor{Before: query.Before, More: true}, errors.Join(errs...)
		}

		for _, file := range page.Files {
			if file.Action != "upload" || !strings.HasPrefix(file.Name, prefix) {
				continue
			}

			parts := b2Object.FindStringSubmatch(file.Name[len(prefix):])
			if parts == nil || parts[1] != b2Order(parts[2]) {
				continue
			}

			record := RotationRecord{ID: parts[2], Kind: kind}
			if _, err := record.Timestamp(); err != nil {
				continue
			}

			if remaining == 0 && record.ID != lastID {
				return RotationCursor{Before: lastID, More: true}, errors.Join(errs...)
			}

			// The .ack sorts before its .age, even across page boundaries.
			if parts[3] == "ack" {
				if file.SHA1 == b2SHA1([]byte(b2Confirmation)) {
					confirmed = strings.TrimSuffix(file.Name, ".ack") + ".age"
				}

				continue
			}

			record.Confirmed = file.Name == confirmed
			if file.Name == downloaded || (query.ConfirmedOnly && !record.Confirmed) {
				continue
			}

			endpoint := s.DownloadURL + b2API + "b2_download_file_by_id?fileId=" + url.QueryEscape(file.ID)
			if err := request(ctx, http.MethodGet, endpoint, s.header, "", nil, &record.Ciphertext); err != nil {
				errs = append(errs, fmt.Errorf("download rotation %s: %w", record.ID, err))
				continue
			}

			if b2Name(host, record)+".age" != file.Name {
				errs = append(errs, fmt.Errorf("ciphertext digest mismatch for rotation %s", record.ID))
				continue
			}

			downloaded = file.Name

			if record.ID != lastID {
				lastID = record.ID
				remaining--
			}

			emit(record)
		}

		if page.NextName == "" {
			break
		}

		params.Set("startFileName", page.NextName)
		params.Set("startFileId", page.NextID)
	}

	return RotationCursor{}, errors.Join(errs...)
}

// B2 lists names in ascending order. Invert the ID bytes for newest-first reads.
func b2Order(id string) string {
	key := []byte(id)

	for i := range key {
		key[i] = ^key[i]
	}

	return hex.EncodeToString(key)
}

func b2Name(host string, record RotationRecord) string {
	return fmt.Sprintf("hosts/%s/%s/%s/%s/%x", host, record.Kind, b2Order(record.ID), record.ID, sha256.Sum256(record.Ciphertext))
}

func isHTTPSURL(endpoint string) bool {
	u, err := url.Parse(endpoint)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil
}

func b2SHA1(data []byte) string {
	return fmt.Sprintf("%x", sha1.Sum(data))
}

func (s *b2Store) upload(ctx context.Context, name string, data []byte) error {
	endpoint := s.APIURL + b2API + "b2_get_upload_url?bucketId=" + url.QueryEscape(s.Allowed.Buckets[0].ID)
	checksum := b2SHA1(data)

	// B2 requires a fresh upload URL and token after a rejected upload.
	retryUpload := func(err error) bool {
		return retryable(err) || errors.Is(err, httpStatusError(http.StatusUnauthorized))
	}

	return retryRequest(ctx, retryUpload, func() error {
		upload := s.uploadAuth
		s.uploadAuth = b2UploadAuthorization{}

		if upload.URL == "" {
			if err := requestOnce(ctx, http.MethodGet, endpoint, s.header, "", nil, &upload); err != nil {
				return fmt.Errorf("get upload URL: %w", err)
			}
			if upload.Token == "" {
				return errors.New("incomplete B2 upload authorization")
			}
			if !isHTTPSURL(upload.URL) {
				return errors.New("B2 upload URL must be HTTPS")
			}
		}

		header := http.Header{
			"Authorization":     {upload.Token},
			"X-Bz-File-Name":    {url.PathEscape(name)},
			"X-Bz-Content-Sha1": {checksum},
		}
		var file b2File

		if err := requestOnce(ctx, http.MethodPost, upload.URL, header, "application/octet-stream", data, &file); err != nil {
			return fmt.Errorf("upload file: %w", err)
		}
		if file.ID == "" || file.Name != name || file.SHA1 != checksum || file.Action != "upload" {
			return errors.New("invalid B2 upload acknowledgement")
		}

		s.uploadAuth = upload
		return nil
	})
}
