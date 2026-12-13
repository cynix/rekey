package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"filippo.io/age/plugin"
)

func TestViewShowsLatestRotations(t *testing.T) {
	identity, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}

	newest := time.Unix(1700000000, 0).UTC()
	var records []RotationRecord
	var outputLines []string

	for i, fixture := range []struct {
		password string
		status   string
	}{
		{"newest", "pending"},
		{"candidate", "pending"},
		{"previous", "confirmed"},
		{"oldest", "confirmed"},
	} {
		ciphertext, err := (ageEncryptor{identity.Recipient()}).Encrypt(fixture.password)
		if err != nil {
			t.Fatal(err)
		}

		stamp := newest.Add(-time.Duration(i) * time.Second)
		id := stamp.Format(rotationTimeFormat) + "-fixture"
		record := RotationRecord{ID: id, Ciphertext: ciphertext, Kind: "root", Confirmed: fixture.status == "confirmed"}

		records = append(records, record)
		outputLines = append(outputLines, fmt.Sprintf("%s  (%s, %s, Firestore)\n", fixture.password, stamp.Format(time.RFC3339Nano), fixture.status))
	}

	bad := records[0]
	bad.Ciphertext = bytes.Clone(bad.Ciphertext)
	bad.Ciphertext[len(bad.Ciphertext)-1] ^= 1
	badConfirmed := bad
	badConfirmed.Confirmed = true
	one, two := int32(1), int32(2)

	badCopy := records[2]
	badCopy.Ciphertext = bad.Ciphertext
	conflict := records[2]
	conflict.Ciphertext = records[3].Ciphertext
	b2Line := strings.Replace(outputLines[2], ", Firestore)", ", B2)", 1)
	conflictingLine := strings.Replace(b2Line, "previous", "oldest", 1)
	mergedLine := strings.Replace(outputLines[2], ", Firestore)", ", Firestore/B2)", 1)

	unconfirmedCopy := records[2]
	unconfirmedCopy.Confirmed = false

	for _, tt := range []struct {
		name    string
		count   *int32
		records []RotationRecord
		want    string
		wantErr string
	}{
		{"confirmed newest", nil, records[2:], outputLines[2], ""},
		{"matching copies from both backends", nil, []RotationRecord{unconfirmedCopy, records[2], records[3]}, mergedLine, ""},
		{"conflicting confirmed copies", nil, []RotationRecord{records[2], conflict, records[3]}, outputLines[2] + conflictingLine, ""},
		{"conflict with count one", &one, []RotationRecord{records[2], conflict, records[3]}, outputLines[2] + conflictingLine, ""},
		{"unreadable conflicting copy", nil, []RotationRecord{badCopy, records[2], records[3]}, b2Line, "failed to decrypt rotation " + badCopy.ID},
		{"conflicting fallback", nil, []RotationRecord{records[0], records[1], records[2], conflict}, outputLines[0] + outputLines[1] + outputLines[2] + conflictingLine, ""},
		{"confirmed record outside the latest two", nil, records, outputLines[0] + outputLines[1] + outputLines[2], ""},
		{"single latest record", &one, records, outputLines[0], ""},
		{"explicit history", &two, records[2:], outputLines[2] + outputLines[3], ""},
		{"explicit history with unreadable record", &two, []RotationRecord{bad, records[1]}, outputLines[1], "failed to decrypt rotation " + bad.ID},
		{"explicit count skips fallback", &two, records, outputLines[0] + outputLines[1], ""},
		{"confirmed record already in the latest two", nil, records[1:], outputLines[1] + outputLines[2], ""},
		{"no confirmed record", nil, records[:2], outputLines[0] + outputLines[1], ""},
		{"unreadable newest record", nil, []RotationRecord{bad, records[1], records[2]}, outputLines[1] + outputLines[2], "failed to decrypt rotation " + bad.ID},
		{"unreadable confirmed record", nil, []RotationRecord{badConfirmed, records[2]}, outputLines[2], "failed to decrypt rotation " + bad.ID},
	} {
		t.Run(tt.name, func(t *testing.T) {
			backend := &testStore{records: make(map[string]RotationRecord)}
			stores := RotationStores{{"Firestore", backend}}

			for _, record := range tt.records {
				if _, exists := backend.records[record.ID]; exists {
					other := &testStore{records: map[string]RotationRecord{record.ID: record}}
					stores = append(stores, NamedStore{"B2", other})
				} else {
					backend.records[record.ID] = record
				}
			}

			output, err := os.CreateTemp(t.TempDir(), "view-output")
			if err != nil {
				t.Fatal(err)
			}
			defer output.Close()

			stdout := os.Stdout
			os.Stdout = output
			defer func() { os.Stdout = stdout }()

			var gotErr string
			args := &viewCmd{Count: tt.count, Type: "root"}

			if err := args.display(t.Context(), stores, "test-source", ageDecryptor{identity}); err != nil {
				gotErr = err.Error()
			}
			if (tt.wantErr == "" && gotErr != "") || (tt.wantErr != "" && !strings.Contains(gotErr, tt.wantErr)) {
				t.Fatalf("view error = %q, want %q", gotErr, tt.wantErr)
			}

			got, err := os.ReadFile(output.Name())
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != tt.want {
				t.Errorf("view output = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestLoadAgeIdentities(t *testing.T) {
	software, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	hardware := plugin.EncodeIdentity("yubikey", []byte("fixture"))

	filename := filepath.Join(t.TempDir(), "identities.txt")
	contents := "# Age identities\n\n" + software.String() + "\n" + hardware + "\n"

	if err := os.WriteFile(filename, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}

	identities, err := loadAgeIdentities(filename)
	if err != nil || len(identities) != 2 {
		t.Fatalf("load identities: got %d, error %v", len(identities), err)
	}
	if id, ok := identities[0].(*age.HybridIdentity); !ok || id.String() != software.String() {
		t.Error("expected the software identity")
	}
	if id, ok := identities[1].(*plugin.Identity); !ok || id.Name() != "yubikey" {
		t.Error("expected the YubiKey plugin identity")
	}
}

func TestViewMergesAvailableStores(t *testing.T) {
	const latest = "20231114T221320.000000001Z-latest"
	const older = "20231114T221320.000000000Z-older"
	failure := errors.New("fixture unavailable")
	candidate := RotationRecord{ID: latest, Ciphertext: []byte("same ciphertext"), Kind: "root"}
	confirmed := candidate
	confirmed.Confirmed = true

	stores := RotationStores{
		{"unavailable", &testStore{readError: failure}},
		{"left", &testStore{records: map[string]RotationRecord{latest: candidate}}},
		{"right", &testStore{records: map[string]RotationRecord{latest: confirmed, older: {ID: older, Kind: "root"}}}},
	}

	records, err := stores.Latest(t.Context(), "test-source", "root", 2, false)
	if !errors.Is(err, failure) || len(records) != 2 || records[0].ID != latest || !records[0].Confirmed || records[1].ID != older {
		t.Fatalf("expected two rotations merged across available stores, got %v, %v", records, err)
	}
}

func TestViewBatchesAgePlugin(t *testing.T) {
	hardware, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}

	software, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}

	backend := &testStore{records: make(map[string]RotationRecord)}
	var keys []string
	var passwords []string
	var badHeaderID, rejectedID string

	for i, plaintext := range []string{"first hardware", "broken header", "software", "rejected hardware", "second hardware"} {
		id := time.Unix(1700000000-int64(i), 0).UTC().Format(rotationTimeFormat) + "-fixture"
		record := RotationRecord{ID: id, Kind: "root"}

		if plaintext == "broken header" {
			badHeaderID = id
			record.Ciphertext = []byte("not an age file")
			backend.records[id] = record
			continue
		}

		recipient := hardware.Recipient()
		if plaintext == "software" {
			recipient = software.Recipient()
		}

		record.Ciphertext, err = (ageEncryptor{recipient}).Encrypt(plaintext)
		if err != nil {
			t.Fatal(err)
		}

		backend.records[id] = record

		if plaintext == "rejected hardware" {
			rejectedID = id
			continue
		}

		passwords = append(passwords, plaintext)

		if plaintext != "software" {
			header, err := age.ExtractHeader(bytes.NewReader(record.Ciphertext))
			if err != nil {
				t.Fatal(err)
			}

			key, err := age.DecryptHeader(header, hardware)
			if err != nil {
				t.Fatal(err)
			}

			keys = append(keys, base64.RawStdEncoding.EncodeToString(key))
		}
	}

	dir := t.TempDir()
	transcript := filepath.Join(dir, "plugin-input")
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("REKEY_TEST_PLUGIN_INPUT", transcript)

	stub := fmt.Sprintf(`#!/bin/sh
set -eu
[ "$1" = "--age-plugin=identity-v1" ]
printf 'START\n' >> "$REKEY_TEST_PLUGIN_INPUT"
while IFS= read -r line; do
  printf '%%s\n' "$line" >> "$REKEY_TEST_PLUGIN_INPUT"
  [ "$line" = '-> done' ] && break
done
IFS= read -r blank
printf '%%s\n' '-> file-key 2' '%s'
IFS= read -r reply
[ "$reply" = '-> ok' ]
IFS= read -r blank
printf '%%s\n' '-> error stanza 1 0' 'aW52YWxpZCBzaGFyZQ'
IFS= read -r reply
[ "$reply" = '-> ok' ]
IFS= read -r blank
printf '%%s\n' '-> file-key 0' '%s'
IFS= read -r reply
[ "$reply" = '-> ok' ]
IFS= read -r blank
printf '%%s\n\n' '-> done'
`, keys[1], keys[0])
	if err := os.WriteFile(filepath.Join(dir, "age-plugin-fixture"), []byte(stub), 0700); err != nil {
		t.Fatal(err)
	}

	filename := filepath.Join(dir, "identities.txt")
	identity := plugin.EncodeIdentity("fixture", []byte("fixture"))
	if err := os.WriteFile(filename, []byte(identity+"\n"+software.String()+"\n"), 0600); err != nil {
		t.Fatal(err)
	}

	var config EncryptionConfig
	config.Age.Identity = filename
	decryptor, err := config.Decryptor()
	if err != nil {
		t.Fatal(err)
	}

	output, err := os.CreateTemp(dir, "view-output")
	if err != nil {
		t.Fatal(err)
	}
	defer output.Close()

	stdout := os.Stdout
	os.Stdout = output
	defer func() { os.Stdout = stdout }()

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	count := int32(5)
	args := &viewCmd{Count: &count, Type: "root"}
	err = args.display(ctx, RotationStores{{"test", backend}}, "test-source", decryptor)
	if err == nil || !strings.Contains(err.Error(), "failed to decrypt rotation "+badHeaderID) ||
		!strings.Contains(err.Error(), "failed to decrypt rotation "+rejectedID) {
		t.Errorf("view error = %v, want failures for the corrupt header and rejected hardware file", err)
	}

	printed, err := os.ReadFile(output.Name())
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(printed), "\n"), "\n")
	if len(lines) != len(passwords) {
		t.Fatalf("printed %d rotations, want %d", len(lines), len(passwords))
	}

	for i, password := range passwords {
		if !strings.HasPrefix(lines[i], password+"  (") {
			t.Errorf("rotation %d printed the wrong password", i)
		}
	}

	input, err := os.ReadFile(transcript)
	if err != nil {
		t.Fatal(err)
	}

	if strings.Count(string(input), "START\n") != 1 ||
		!bytes.Contains(input, []byte("-> recipient-stanza 0 ")) ||
		!bytes.Contains(input, []byte("-> recipient-stanza 1 ")) ||
		!bytes.Contains(input, []byte("-> recipient-stanza 2 ")) ||
		bytes.Contains(input, []byte("-> recipient-stanza 3 ")) {
		t.Error("expected one plugin invocation for exactly the three hardware files")
	}
}
