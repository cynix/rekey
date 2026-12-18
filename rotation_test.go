package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/hpke"
	"errors"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"filippo.io/age"
	"filippo.io/age/tag"
)

type testStore struct {
	puts, confirmations []string
	records             map[string]RotationRecord
	putError            error
	confirmError        error
	readError           error
}

func (s *testStore) Stage(_ context.Context, _ string, record RotationRecord) error {
	s.puts = append(s.puts, record.ID)
	if s.putError != nil {
		return s.putError
	}

	s.records[record.ID] = record
	return nil
}

func (s *testStore) Confirm(_ context.Context, _ string, staged RotationRecord) error {
	id := staged.ID
	s.confirmations = append(s.confirmations, id)
	if s.confirmError != nil {
		return s.confirmError
	}

	record := s.records[id]
	if record.ID != id {
		return errors.New("rotation was not staged")
	}

	record.Confirmed = true
	s.records[record.ID] = record
	return nil
}

func (s *testStore) Read(_ context.Context, _, credential string, query RotationQuery, emit func(RotationRecord)) (RotationCursor, error) {
	var records []RotationRecord

	for _, record := range s.records {
		if record.Kind == credential && (query.Before == "" || record.ID < query.Before) && (!query.ConfirmedOnly || record.Confirmed) {
			records = append(records, record)
		}
	}

	slices.SortFunc(records, func(a, b RotationRecord) int { return cmp.Compare(b.ID, a.ID) })

	for _, record := range records[:min(query.Count, len(records))] {
		emit(record)
	}

	if len(records) > query.Count {
		return RotationCursor{Before: records[query.Count-1].ID, More: true}, s.readError
	}

	return RotationCursor{}, s.readError
}

func TestRotation(t *testing.T) {
	first, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	backup, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	hardwareKey, err := hpke.MLKEM768P256().GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	hardwareRecipient, err := tag.NewHybridRecipient(hardwareKey.PublicKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}

	var config EncryptionConfig
	config.Age.Recipients = []string{first.Recipient().String(), hardwareRecipient.String(), backup.Recipient().String()}

	encryptor, err := config.Encryptor()
	if err != nil {
		t.Fatal(err)
	}

	failure := errors.New("fixture failure")

	for _, tt := range []struct {
		name         string
		failWrite    bool
		failConfirm  bool
		failApply    bool
		wantApplied  []string
		wantConfirms int
	}{
		{"write failure blocks apply", true, false, false, nil, 0},
		{"confirmation failure leaves a pending record", false, true, false, []string{"first", "second", "third"}, 1},
		{"local failure leaves the batch unconfirmed", false, false, true, []string{"first", "second"}, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			previous := rotationLockPath
			rotationLockPath = filepath.Join(t.TempDir(), "rekey.lock")
			t.Cleanup(func() { rotationLockPath = previous })

			left := &testStore{records: make(map[string]RotationRecord)}
			right := &testStore{records: make(map[string]RotationRecord)}
			if tt.failWrite {
				right.putError = failure
			}
			if tt.failConfirm {
				left.confirmError = failure
			}

			writer := func(context.Context) (string, RotationStores, error) {
				lock, err := lockRotation()
				if err == nil {
					_ = lock.Close()
				}
				if !errors.Is(err, syscall.EWOULDBLOCK) {
					t.Fatalf("lock during rotation = %v, want a held lock", err)
				}

				return testHostID, RotationStores{{"left", left}, {"right", right}}, nil
			}

			r := Rotation{writer, encryptor}
			var applied []string
			credentials := []string{"first", "second", "third"}

			err := r.RunWithLock(t.Context(), "geli", func(applier Applier) error {
				var password string

				for _, credential := range credentials {
					var printed strings.Builder
					if err := applier.Print(&printed); err != nil {
						t.Fatal(err)
					}
					candidate := strings.TrimSuffix(printed.String(), "\n")

					applied = append(applied, credential)
					if len(left.puts) != 1 || len(right.puts) != 1 {
						t.Fatal("expected one pending record per store")
					}

					a, b := left.records[left.puts[0]], right.records[right.puts[0]]
					if a.ID == "" || a.ID != b.ID || a.Confirmed || b.Confirmed || !bytes.Equal(a.Ciphertext, b.Ciphertext) ||
						a.Kind != "geli" || b.Kind != "geli" {
						t.Error("expected identical pending records before the local change")
					}

					for _, identity := range []age.Identity{first, backup} {
						reader, err := age.Decrypt(bytes.NewReader(a.Ciphertext), identity)
						if err != nil {
							t.Fatal(err)
						}
						plaintext, err := io.ReadAll(reader)
						if err != nil || string(plaintext) != candidate || len(candidate) != 32 {
							t.Error("record did not encrypt the applied password")
						}
					}

					for _, char := range candidate {
						if !strings.ContainsRune(passwordChars, char) {
							t.Fatal("generated password contains a character outside the configured alphabet")
						}
					}

					if credential == "second" && tt.failApply {
						if candidate != password {
							t.Error("expected the same password for the GELI batch")
						}
						return failure
					}

					password = candidate
				}

				return nil
			})
			if !errors.Is(err, failure) {
				t.Fatalf("run error = %v, want fixture failure", err)
			}
			if !slices.Equal(applied, tt.wantApplied) || len(left.confirmations) != tt.wantConfirms || len(right.confirmations) != tt.wantConfirms {
				t.Errorf("applied %v, confirmed %v and %v", applied, left.confirmations, right.confirmations)
			}

			if tt.failWrite {
				return
			}

			if len(left.puts) != 1 || len(right.puts) != 1 {
				t.Fatal("expected one staging attempt per store")
			}

			confirmed := len(tt.wantApplied) == len(credentials)

			for _, check := range []struct {
				store         *testStore
				wantConfirmed bool
			}{
				{left, confirmed && !tt.failConfirm},
				{right, confirmed},
			} {
				if record := check.store.records[check.store.puts[0]]; record.Confirmed != check.wantConfirmed {
					t.Errorf("confirmed = %v, want %v", record.Confirmed, check.wantConfirmed)
				}
			}
		})
	}
}
