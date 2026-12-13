package main

import (
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"time"

	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/nacl/box"
)


type viewCmd struct {
	Key   string `short:"k" env:"KEY" placeholder:"KEY" help:"Base64-encoded private key. Prefer the ${env} environment variable or terminal prompt."`
	Count string `short:"n" placeholder:"N" help:"Maximum number of keys to display."`
	Src   string `arg:"" help:"Name of the source to view."`
	Type  string `arg:"" help:"Password type, such as geli or root."`
}

func (args *viewCmd) Run(configFile string) error {
	src := args.Src
	if src == "" {
		return fmt.Errorf("no src specified")
	}

	typ := args.Type
	switch typ {
	case "":
		return fmt.Errorf("no password type specified")
	case "geli":
		typ = "e"
	case "root":
		typ = "r"
	}

	config, err := LoadConfig(configFile)
	if err != nil {
		return err
	}

	k := args.Key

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

	passwords, err := getList(config.Base.URL, src, typ)
	if err != nil {
		return err
	}

	var timestamps []string
	for k := range passwords {
		timestamps = append(timestamps, k)
	}
	sort.Strings(timestamps)

	if count, err := strconv.Atoi(args.Count); err == nil {
		if count > len(timestamps) {
			count = len(timestamps)
		}

		timestamps = timestamps[len(timestamps)-count:]
	}

	for _, t := range timestamps {
		sealed, err := base64.StdEncoding.DecodeString(passwords[t])
		if err != nil {
			return fmt.Errorf("failed to decode password at %s: %v", t, err)
		}

		password, ok := box.OpenAnonymous([]byte(nil), sealed, &publicKey, &privateKey)
		if !ok {
			return fmt.Errorf("failed to decrypt password at %s", t)
		}

		epoch, err := strconv.ParseInt(t, 10, 64)
		if err != nil {
			return fmt.Errorf("failed to parse timestamp %s: %v", t, err)
		}

		fmt.Printf("%s  (%s)\n", string(password), time.Unix(epoch, 0).Format(time.ANSIC))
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
