package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"filippo.io/age/plugin"
)

func TestAgePluginBatchPrompts(t *testing.T) {
	identity, err := plugin.NewIdentityWithoutData("fixture", nil)
	if err != nil {
		t.Fatal(err)
	}

	ui := &plugin.ClientUI{
		DisplayMessage: func(name, message string) error {
			if name != "fixture" || message != "ready" {
				t.Errorf("unexpected message from %q: %q", name, message)
			}

			return nil
		},

		RequestValue: func(name, prompt string, secret bool) (string, error) {
			if name != "fixture" || prompt != "value" {
				t.Errorf("unexpected prompt from %q: %q", name, prompt)
			}

			if secret {
				return "test pin", nil
			}

			return "", errors.New("prompt cancelled")
		},

		Confirm: func(name, prompt, yes, no string) (bool, error) {
			if name != "fixture" || prompt != "retry" || yes != "yes" || no != "no" {
				t.Errorf("unexpected confirmation from %q: %q (%q, %q)", name, prompt, yes, no)
			}

			return false, nil
		},
	}

	const replies = "-> msg\ncmVhZHk\n" +
		"-> request-secret\ndmFsdWU\n" +
		"-> request-public\ndmFsdWU\n" +
		"-> confirm eWVz bm8\ncmV0cnk\n" +
		"-> example-extension\n\n" +
		"-> done\n\n"
	var sent bytes.Buffer

	if _, err := exchangeAgePluginStanzas(&sent, strings.NewReader(replies), identity, ui, nil); err != nil {
		t.Fatal(err)
	}

	const expected = "-> done\n\n-> ok\n\n-> ok\ndGVzdCBwaW4\n-> fail\n\n-> ok no\n\n-> unsupported\n\n"

	if !strings.HasSuffix(sent.String(), expected) {
		t.Error("incorrect protocol responses to plugin prompts")
	}
}
