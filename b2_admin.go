package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

const b2ViewerKeyPrefix = "rekey-view-"

type b2ApplicationKey struct {
	ID           string   `json:"applicationKeyId"`
	Secret       string   `json:"applicationKey"`
	Name         string   `json:"keyName"`
	BucketIDs    []string `json:"bucketIds"`
	NamePrefix   string   `json:"namePrefix"`
	Capabilities []string `json:"capabilities"`
}

type b2KeyScope struct {
	name         string
	prefix       string
	capabilities []string
}

func b2Scope(name string, viewer bool) (b2KeyScope, error) {
	const maxKeyNameLength = 100

	if viewer {
		const maxNameLength = maxKeyNameLength - len(b2ViewerKeyPrefix)

		if len(name) > maxNameLength || strings.ContainsAny(name, "._") {
			return b2KeyScope{}, fmt.Errorf("B2 viewer name %q must use lowercase letters, digits, or hyphens and be at most %d characters", name, maxNameLength)
		}

		return b2KeyScope{
			name:         b2ViewerKeyPrefix + name,
			prefix:       "hosts/",
			capabilities: []string{"listFiles", "readFiles"},
		}, nil
	}

	keyName := "rekey-host-" + strings.NewReplacer(".", "-", "_", "-").Replace(name)
	return b2KeyScope{
		name:         keyName[:min(len(keyName), maxKeyNameLength)],
		prefix:       "hosts/" + name + "/",
		capabilities: []string{"writeFiles"},
	}, nil
}

func (c B2Config) enroll(ctx context.Context, name string, viewer bool) (B2Config, error) {
	scope, err := b2Scope(name, viewer)
	if err != nil {
		return B2Config{}, err
	}

	account, err := c.authorizeKeyAdmin(ctx, "listKeys", "writeKeys", "deleteKeys")
	if err != nil {
		return B2Config{}, err
	}

	oldKeys, err := c.keyIDs(ctx, account, scope, viewer)
	if err != nil {
		return B2Config{}, err
	}

	body, err := json.Marshal(map[string]any{
		"accountId":    account.accountID,
		"keyName":      scope.name,
		"bucketIds":    []string{c.BucketID},
		"namePrefix":   scope.prefix,
		"capabilities": scope.capabilities,
	})
	if err != nil {
		return B2Config{}, err
	}

	var key b2ApplicationKey
	endpoint := account.APIURL + b2API + "b2_create_key"
	if err := requestOnce(ctx, http.MethodPost, endpoint, account.header, "application/json", body, &key); err != nil {
		return B2Config{}, fmt.Errorf("create application key: %w", err)
	}
	if key.ID == "" || key.Secret == "" || !scope.matches(key, c.BucketID) {
		return B2Config{}, errors.New("invalid application key response")
	}

	if err := account.deleteKeys(ctx, oldKeys); err != nil {
		return B2Config{}, err
	}

	return B2Config{KeyID: key.ID, ApplicationKey: key.Secret}, nil
}

func (c B2Config) revoke(ctx context.Context, name string, viewer bool) error {
	scope, err := b2Scope(name, viewer)
	if err != nil {
		return err
	}

	account, err := c.authorizeKeyAdmin(ctx, "listKeys", "deleteKeys")
	if err != nil {
		return err
	}

	ids, err := c.keyIDs(ctx, account, scope, viewer)
	if err != nil {
		return err
	}

	return account.deleteKeys(ctx, ids)
}

func (c B2Config) keyIDs(ctx context.Context, account *b2Store, scope b2KeyScope, viewer bool) ([]string, error) {
	if !viewer {
		scope.name = ""
	}

	var ids []string

	err := account.listKeys(ctx, func(key b2ApplicationKey) {
		if key.ID != "" && key.ID != c.KeyID && scope.matches(key, c.BucketID) {
			ids = append(ids, key.ID)
		}
	})
	return ids, err
}

func (s *b2Store) deleteKeys(ctx context.Context, ids []string) error {
	endpoint := s.APIURL + b2API + "b2_delete_key"
	var errs []error

	for _, id := range ids {
		body := map[string]string{"applicationKeyId": id}
		if err := jsonRequest(ctx, http.MethodPost, endpoint, s.header, body, nil); err != nil {
			errs = append(errs, fmt.Errorf("delete application key %q: %w", id, err))
		}
	}

	return errors.Join(errs...)
}

func (c B2Config) list(ctx context.Context) ([]provisionedIdentity, error) {
	account, err := c.authorizeKeyAdmin(ctx, "listKeys")
	if err != nil {
		return nil, err
	}

	var identities []provisionedIdentity

	err = account.listKeys(ctx, func(key b2ApplicationKey) {
		if key.ID == "" || key.ID == c.KeyID {
			return
		}

		if key.NamePrefix == "hosts/" {
			name, ok := strings.CutPrefix(key.Name, b2ViewerKeyPrefix)
			if !ok || !hostNamePattern.MatchString(name) {
				return
			}

			scope, err := b2Scope(name, true)
			if err == nil && scope.matches(key, c.BucketID) {
				identities = append(identities, provisionedIdentity{"viewer", name})
			}

			return
		}

		name, ok := b2HostName(key.NamePrefix)
		if !ok {
			return
		}

		scope, _ := b2Scope(name, false)
		scope.name = ""

		if scope.matches(key, c.BucketID) {
			identities = append(identities, provisionedIdentity{"host", name})
		}
	})
	return identities, err
}

func (s *b2Store) listKeys(ctx context.Context, emit func(b2ApplicationKey)) error {
	endpoint := s.APIURL + b2API + "b2_list_keys"
	params := url.Values{"accountId": {s.accountID}}

	for {
		var page struct {
			Keys   []b2ApplicationKey `json:"keys"`
			NextID string             `json:"nextApplicationKeyId"`
		}

		if err := jsonRequest(ctx, http.MethodGet, endpoint+"?"+params.Encode(), s.header, nil, &page); err != nil {
			return fmt.Errorf("list application keys: %w", err)
		}

		for _, key := range page.Keys {
			emit(key)
		}

		if page.NextID == "" {
			return nil
		}

		params.Set("startApplicationKeyId", page.NextID)
	}
}

func (c B2Config) authorizeKeyAdmin(ctx context.Context, capabilities ...string) (*b2Store, error) {
	if c.BucketID == "" {
		return nil, errors.New("storage.b2.bucket_id is required to manage application keys")
	}

	account, err := c.authorize(ctx)
	if err != nil {
		return nil, err
	}
	if account.accountID == "" {
		return nil, errors.New("B2 authorization response is missing the account ID")
	}

	for _, capability := range capabilities {
		if !slices.Contains(account.Allowed.Capabilities, capability) {
			return nil, fmt.Errorf("B2 key management requires the %s capability", capability)
		}
	}

	return account, nil
}

func (s b2KeyScope) matches(key b2ApplicationKey, bucketID string) bool {
	if (s.name != "" && key.Name != s.name) || key.NamePrefix != s.prefix ||
		!slices.Equal(key.BucketIDs, []string{bucketID}) || len(key.Capabilities) != len(s.capabilities) {
		return false
	}

	for _, capability := range s.capabilities {
		if !slices.Contains(key.Capabilities, capability) {
			return false
		}
	}

	return true
}
