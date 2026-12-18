package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"
)

type StorageBackend interface {
	Writer(ctx context.Context) (string, RotationStore, error)
	Reader(ctx context.Context) (RotationStore, error)
}

type StorageConfig struct {
	B2        *B2Config        `yaml:"b2,omitempty"`
	Firestore *FirestoreConfig `yaml:"firestore,omitempty"`
}

type namedBackend struct {
	name string
	StorageBackend
}

func (c StorageConfig) Writer(ctx context.Context) (string, RotationStores, error) {
	backends := c.backends()
	if len(backends) == 0 {
		return "", nil, errors.New("no rotation stores configured")
	}

	results := make([]struct {
		host  string
		store RotationStore
		err   error
	}, len(backends))
	var writers sync.WaitGroup

	for i, backend := range backends {
		writers.Go(func() {
			results[i].host, results[i].store, results[i].err = backend.Writer(ctx)
		})
	}
	writers.Wait()

	host := results[0].host
	stores := make(RotationStores, len(backends))

	for i, result := range results {
		if result.err != nil {
			return "", nil, fmt.Errorf("%s: %w", backends[i].name, result.err)
		}
		if result.host != host {
			return "", nil, errors.New("storage backends identify different hosts")
		}

		stores[i] = NamedStore{backends[i].name, result.store}
	}

	return host, stores, nil
}

func (c StorageConfig) Reader(ctx context.Context) (RotationStores, error) {
	backends := c.backends()
	if len(backends) == 0 {
		return nil, errors.New("no rotation stores configured")
	}

	results := make([]struct {
		store RotationStore
		err   error
	}, len(backends))
	var readers sync.WaitGroup

	for i, backend := range backends {
		readers.Go(func() {
			results[i].store, results[i].err = backend.Reader(ctx)
		})
	}
	readers.Wait()

	var stores RotationStores
	var errs []error

	for i, result := range results {
		if result.err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", backends[i].name, result.err))
			continue
		}

		stores = append(stores, NamedStore{backends[i].name, result.store})
	}

	return stores, errors.Join(errs...)
}

func (c StorageConfig) backends() []namedBackend {
	var backends []namedBackend

	if c.Firestore != nil {
		backends = append(backends, namedBackend{"Firestore", c.Firestore})
	}
	if c.B2 != nil {
		backends = append(backends, namedBackend{"B2", c.B2})
	}

	return backends
}

const rotationTimeFormat = "20060102T150405.000000000Z"

type RotationRecord struct {
	ID         string
	Ciphertext []byte
	Kind       string
	Confirmed  bool
}

func (r RotationRecord) Timestamp() (time.Time, error) {
	stamp, suffix, ok := strings.Cut(r.ID, "-")
	if !ok || suffix == "" {
		return time.Time{}, fmt.Errorf("invalid rotation ID %q", r.ID)
	}

	return time.Parse(rotationTimeFormat, stamp)
}

type RotationStore interface {
	Stage(ctx context.Context, host string, record RotationRecord) error
	Confirm(ctx context.Context, host string, record RotationRecord) error
	Read(ctx context.Context, host, credential string, query RotationQuery, emit func(RotationRecord)) (RotationCursor, error)
}

type RotationQuery struct {
	Count         int
	Before        string
	ConfirmedOnly bool
}

type RotationCursor struct {
	Before string
	More   bool
}

type NamedStore struct {
	name string
	RotationStore
}

type RotationStores []NamedStore

func (stores RotationStores) Write(operation func(RotationStore) error) error {
	if len(stores) == 0 {
		return errors.New("no rotation stores configured")
	}

	errs := make([]error, len(stores))
	var writes sync.WaitGroup

	for i, store := range stores {
		writes.Go(func() {
			if err := operation(store.RotationStore); err != nil {
				errs[i] = fmt.Errorf("%s: %w", store.name, err)
			}
		})
	}
	writes.Wait()

	return errors.Join(errs...)
}

type RotationCandidate struct {
	RotationRecord
	Backends []string
}

func (c RotationCandidate) matches(record RotationRecord) bool {
	return c.ID == record.ID && c.Kind == record.Kind && bytes.Equal(c.Ciphertext, record.Ciphertext)
}

func (c *RotationCandidate) addCopy(backend string, confirmed bool) {
	c.Confirmed = c.Confirmed || confirmed

	if !slices.Contains(c.Backends, backend) {
		c.Backends = append(c.Backends, backend)
	}
}

func (stores RotationStores) Latest(ctx context.Context, host, credential string, count int, confirmedOnly bool) ([]RotationCandidate, error) {
	if len(stores) == 0 {
		return nil, errors.New("no rotation stores configured")
	}

	results := make([]struct {
		records []RotationRecord
		err     error
	}, len(stores))
	var reads sync.WaitGroup

	query := RotationQuery{Count: count, ConfirmedOnly: confirmedOnly}

	for i, store := range stores {
		reads.Go(func() {
			result := &results[i]
			_, result.err = store.Read(ctx, host, credential, query, func(record RotationRecord) {
				result.records = append(result.records, record)
			})
		})
	}

	reads.Wait()

	var errs []error
	byID := make(map[string][]RotationCandidate)

	for i, result := range results {
		store := stores[i]

		if result.err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", store.name, result.err))
		}

		for _, record := range result.records {
			copies := byID[record.ID]
			match := slices.IndexFunc(copies, func(other RotationCandidate) bool {
				return other.matches(record)
			})
			if match < 0 {
				byID[record.ID] = append(copies, RotationCandidate{record, []string{store.name}})
				continue
			}

			copies[match].addCopy(store.name, record.Confirmed)
		}
	}

	ids := slices.Sorted(maps.Keys(byID))
	slices.Reverse(ids)

	var latest []RotationCandidate

	for _, id := range ids[:min(count, len(ids))] {
		if len(byID[id]) > 1 {
			errs = append(errs, fmt.Errorf("stores disagree on rotation %s", id))
		}

		latest = append(latest, byID[id]...)
	}

	return latest, errors.Join(errs...)
}
