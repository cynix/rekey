package main

import (
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"testing"
	"time"

	"golang.org/x/crypto/nacl/box"
)

func TestViewShowsNewestPassword(t *testing.T) {
	publicKey, privateKey, err := box.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	const source = "test-source"
	const newest = int64(1700000001)

	records := make(map[string]string)
	for epoch, password := range map[int64]string{newest - 1: "older", newest: "newer"} {
		sealed, err := box.SealAnonymous(nil, []byte(password), publicKey, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		records[strconv.FormatInt(epoch, 10)] = base64.StdEncoding.EncodeToString(sealed)
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != fmt.Sprintf("/src/%x/r.json", sha1.Sum([]byte(source))) {
			http.NotFound(w, r)
			return
		}
		if err := json.NewEncoder(w).Encode(records); err != nil {
			t.Errorf("encode fixture records: %v", err)
		}
	}))
	defer server.Close()

	config := writeTestConfig(t, "base: "+server.URL+"\n")
	cmd := viewCmd{Key: base64.StdEncoding.EncodeToString(privateKey[:]), Count: "1", Src: source, Type: "root"}

	output, err := os.CreateTemp(t.TempDir(), "view-output")
	if err != nil {
		t.Fatal(err)
	}
	defer output.Close()

	stdout := os.Stdout
	os.Stdout = output
	defer func() { os.Stdout = stdout }()

	if err := cmd.Run(config); err != nil {
		t.Fatal(err)
	}

	got, err := os.ReadFile(output.Name())
	if err != nil {
		t.Fatal(err)
	}

	want := fmt.Sprintf("newer  (%s)\n", time.Unix(newest, 0).Format(time.ANSIC))
	if string(got) != want {
		t.Errorf("view output = %q, want %q", got, want)
	}
}
