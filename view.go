package main

import (
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"time"

	"github.com/docopt/docopt-go"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/nacl/box"
)


func viewCommand(args docopt.Opts) error {
	src, _ := args.String("SRC")
	if src == "" {
		return fmt.Errorf("no src specified")
	}

	typ, _ := args.String("TYPE")
	switch typ {
	case "":
		return fmt.Errorf("no type specified")
	case "geli":
		typ = "e"
	case "root":
		typ = "r"
	}

	base, _ := args.String("--base")
	if base == "" {
		base = defaultBase
	}

	u, err := url.Parse(base)
	if err != nil {
		return err
	}

	k, _ := args.String("--key")

	if k == "" {
		k = os.Getenv("KEY")
	}

	if k == "" {
		var err error
		k, err = SecureInput("Key")
		if err != nil {
			return err
		}
	}

	pk, err := base64.StdEncoding.DecodeString(k)
	if err != nil {
		return fmt.Errorf("failed to decode private key: %v", err)
	}
	if len(pk) != 32 {
		return fmt.Errorf("invalid private key")
	}

	var privateKey, publicKey [32]byte
	copy(privateKey[:], pk)
	curve25519.ScalarBaseMult(&publicKey, &privateKey)

	passphrases, err := getList(u, src, typ)
	if err != nil {
		return err
	}

	var timestamps []string
	for k := range passphrases {
		timestamps = append(timestamps, k)
	}
	sort.Strings(timestamps)

	if count, err := args.Int("--count"); err == nil {
		if count > len(timestamps) {
			count = len(timestamps)
		}

		timestamps = timestamps[len(timestamps)-count:]
	}

	for _, t := range timestamps {
		sealed, err := base64.StdEncoding.DecodeString(passphrases[t])
		if err != nil {
			return fmt.Errorf("failed to decode passphrase at %s: %v", t, err)
		}

		passphrase, ok := box.OpenAnonymous([]byte(nil), sealed, &publicKey, &privateKey)
		if !ok {
			return fmt.Errorf("failed to decrypt passphrase at %s", t)
		}

		epoch, err := strconv.ParseInt(t, 10, 64)
		if err != nil {
			return fmt.Errorf("failed to parse timestamp %s: %v", t, err)
		}

		fmt.Printf("%s  (%s)\n", string(passphrase), time.Unix(epoch, 0).Format(time.ANSIC))
	}

	return nil
}

func getList(base *url.URL, src, typ string) (map[string]string, error) {
	path := fmt.Sprintf("/src/%x/%s.json", sha1.Sum([]byte(src)), typ)
	u, err := base.Parse(path)
	if err != nil {
		return nil, err
	}

	resp, err := http.Get(u.String())
	if err != nil {
		return nil, err
	}

	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: HTTP %d", path, resp.StatusCode)
	}

	var m map[string]string

	if err := json.NewDecoder(resp.Body).Decode(&m); err != nil {
		return nil, err
	}

	return m, nil
}
