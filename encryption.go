package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"filippo.io/age"
	"filippo.io/age/plugin"
	"filippo.io/age/tag"
)

type Encryptor interface {
	Encrypt(plaintext string) ([]byte, error)
}

type Decryptor interface {
	Decrypt(ciphertext []byte) (string, error)
	DecryptBatch(ctx context.Context, ciphertexts [][]byte) []decryptionResult
}

type decryptionResult struct {
	plaintext string
	err       error
}

type EncryptionConfig struct {
	Age struct {
		Recipients []string `yaml:"recipients,omitempty"`
		Identity   string   `yaml:"identity,omitempty"`
	} `yaml:"age,omitempty"`
}

type ageEncryptor []age.Recipient

type ageDecryptor []age.Identity

func (c EncryptionConfig) Encryptor() (Encryptor, error) {
	if len(c.Age.Recipients) == 0 {
		return nil, errors.New("encryption.age.recipients must contain at least one recipient")
	}

	recipients := make(ageEncryptor, 0, len(c.Age.Recipients))

	for i, key := range c.Age.Recipients {
		var recipient age.Recipient
		var err error

		switch {
		case strings.HasPrefix(key, "age1pq1"):
			recipient, err = age.ParseHybridRecipient(key)
		case strings.HasPrefix(key, "age1tagpq1"):
			recipient, err = tag.ParseHybridRecipient(key)
		default:
			return nil, fmt.Errorf("encryption.age.recipients[%d] must be a native post-quantum age recipient", i)
		}
		if err != nil {
			return nil, fmt.Errorf("encryption.age.recipients[%d] is an invalid age public key", i)
		}

		recipients = append(recipients, recipient)
	}

	return recipients, nil
}

func (c EncryptionConfig) Decryptor() (Decryptor, error) {
	identity := c.Age.Identity
	if identity == "" {
		return nil, errors.New("encryption.age.identity or --identity is required")
	}

	identities, err := loadAgeIdentities(identity)
	if err != nil {
		return nil, err
	}

	return ageDecryptor(identities), nil
}

func (recipients ageEncryptor) Encrypt(plaintext string) ([]byte, error) {
	var ciphertext bytes.Buffer
	w, err := age.Encrypt(&ciphertext, recipients...)
	if err != nil {
		return nil, err
	}

	if _, err := io.WriteString(w, plaintext); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}

	return ciphertext.Bytes(), nil
}

func (identities ageDecryptor) Decrypt(ciphertext []byte) (string, error) {
	r, err := age.Decrypt(bytes.NewReader(ciphertext), identities...)
	if err != nil {
		return "", err
	}

	plaintext, err := io.ReadAll(r)
	if err != nil {
		return "", err
	}

	return string(plaintext), nil
}

func loadAgeIdentities(filename string) ([]age.Identity, error) {
	filename, err := expandHomePath(filename)
	if err != nil {
		return nil, err
	}

	file, err := os.Open(filename)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	ui := newAgePluginUI()
	var identities []age.Identity
	scanner := bufio.NewScanner(file)

	for lineNumber := 1; scanner.Scan(); lineNumber++ {
		line := scanner.Text()

		switch {
		case line == "" || strings.HasPrefix(line, "#"):
			continue

		case strings.HasPrefix(line, "AGE-PLUGIN-"):
			identity, err := plugin.NewIdentity(line, ui)
			if err != nil {
				return nil, fmt.Errorf("invalid age plugin identity on line %d", lineNumber)
			}

			identities = append(identities, identity)

		default:
			parsed, err := age.ParseIdentities(strings.NewReader(line))
			if err != nil {
				return nil, fmt.Errorf("invalid age identity on line %d", lineNumber)
			}

			identities = append(identities, parsed...)
		}
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read age identity file: %w", err)
	}
	if len(identities) == 0 {
		return nil, errors.New("no identities found in age identity file")
	}

	return identities, nil
}

func newAgePluginUI() *plugin.ClientUI {
	printMessage := func(format string, args ...any) {
		fmt.Fprintf(os.Stderr, format+"\n", args...)
	}

	return plugin.NewTerminalUI(printMessage, printMessage)
}
