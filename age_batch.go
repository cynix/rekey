package main

import (
	"context"

	"filippo.io/age"
	"filippo.io/age/plugin"
)

type ageStanzaCapture []*age.Stanza

func (c *ageStanzaCapture) Unwrap(stanzas []*age.Stanza) ([]byte, error) {
	// Let age parse the header. The plugin unwraps the captured stanzas in the batch.
	*c = stanzas
	return nil, age.ErrIncorrectIdentity
}

type ageBatchFile struct {
	index   int
	stanzas []*age.Stanza
}

func (identities ageDecryptor) DecryptBatch(ctx context.Context, ciphertexts [][]byte) []decryptionResult {
	results := make([]decryptionResult, len(ciphertexts))

	// age tries native identities before plugins, regardless of file order.
	var native, plugins ageDecryptor

	for _, identity := range identities {
		if _, ok := identity.(*plugin.Identity); ok {
			plugins = append(plugins, identity)
		} else {
			native = append(native, identity)
		}
	}

	var capture ageStanzaCapture

	if len(plugins) > 0 {
		native = append(native, &capture)
	}

	var pending []ageBatchFile

	for i, ciphertext := range ciphertexts {
		capture = nil
		plaintext, err := native.Decrypt(ciphertext)
		results[i] = decryptionResult{plaintext, err}

		if capture != nil {
			pending = append(pending, ageBatchFile{i, capture})
		}
	}

	ui := newAgePluginUI()

	for j, identity := range plugins {
		if len(pending) == 0 {
			break
		}

		if len(pending) == 1 {
			i := pending[0].index
			results[i].plaintext, results[i].err = plugins[j:].Decrypt(ciphertexts[i])
			break
		}

		fileKeys, err := unwrapAgePluginBatch(ctx, identity.(*plugin.Identity), ui, pending)
		if err != nil {
			for _, file := range pending {
				results[file.index].err = err
			}

			break
		}

		next := pending[:0]

		for k, file := range pending {
			fileKey := fileKeys[k]
			if fileKey.err != nil {
				results[file.index].err = fileKey.err
			} else if fileKey.value != nil {
				injected := ageDecryptor{age.NewInjectedFileKeyIdentity(fileKey.value)}
				results[file.index].plaintext, results[file.index].err = injected.Decrypt(ciphertexts[file.index])
			} else {
				next = append(next, file)
			}
		}

		pending = next
	}

	return results
}
