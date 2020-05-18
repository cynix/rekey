package main

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"fmt"
	"io/ioutil"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"github.com/dchest/uniuri"
	"golang.org/x/crypto/nacl/box"
)


type Password struct {
	password string
	verified bool
}

const (
	// '1' and 'l' removed to improve visual distinction
	passwordChars = "023456789abcdefghijkmnopqrstuvwxyz"
)


func NewPassword(typ string, config Config) (*Password, error) {
	switch typ {
	case "":
		return nil, fmt.Errorf("no password type specified")
	case "geli":
		typ = "e"
	case "root":
		typ = "r"
	}

	hostname, err := os.Hostname()
	if err != nil {
		return nil, err
	}
	hostname = strings.SplitN(hostname, ".", 2)[0]

	timestamp := time.Now().UTC().Unix()

	p := Password{
		password: uniuri.NewLenChars(32, []byte(passwordChars)),
		verified: false,
	}

	pub, err := getDecoded(config.Base.URL, "/pub.json")
	if err != nil {
		return nil, err
	}
	if len(pub) != 32 {
		return nil, fmt.Errorf("invalid public key: % x", pub)
	}

	var pubKey [32]byte
	copy(pubKey[:], pub)

	sealed, err := box.SealAnonymous([]byte(nil), []byte(p.password), &pubKey, nil)
	if err != nil {
		return nil, err
	}

	if err := patch(config.Base.URL, config.Token, hostname, typ, timestamp, sealed); err != nil {
		return nil, err
	}

	if err := verify(config.Base.URL, hostname, typ, timestamp, sealed); err != nil {
		return nil, err
	}

	p.verified = true
	return &p, nil
}

func (p *Password) Apply(command string, args ...string) error {
	if !p.verified {
		return fmt.Errorf("cannot apply an unverified password")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15 * time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, command, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}

	in := bytes.Buffer{}
	in.Write([]byte(fmt.Sprintf("%s\n%s\n", p.password, p.password)))
	cmd.Stdin = &in

	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%v\n%s\n", err, string(out))
	}

	return nil
}

func getDecoded(base *url.URL, path string) ([]byte, error) {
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

	b, err := ioutil.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	return base64.StdEncoding.DecodeString(strings.Trim(string(b), "\""))
}

func patch(base *url.URL, token, hostname, typ string, timestamp int64, sealed []byte) error {
	u, err := base.Parse(fmt.Sprintf("/src/%x/%s.json?auth=%s", sha1.Sum([]byte(hostname)), typ, token))
	if err != nil {
		return err
	}

	data := []byte(fmt.Sprintf(`{"%d":"%s"}`, timestamp, base64.StdEncoding.EncodeToString(sealed)))

	req, err := http.NewRequest("PATCH", u.String(), bytes.NewBuffer(data))
	if err != nil {
		return err
	}

	req.Header.Set("content-type", "application/json")
	client := &http.Client{}

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("PATCH %s: HTTP %d", u.EscapedPath(), resp.StatusCode)
	}

	return nil
}

func verify(base *url.URL, hostname, typ string, timestamp int64, sealed []byte) error {
	got, err := getDecoded(base, fmt.Sprintf("/src/%x/%s/%d.json", sha1.Sum([]byte(hostname)), typ, timestamp))
	if err != nil {
		return err
	}

	if !bytes.Equal(sealed, got) {
		return fmt.Errorf("expected % x, got % x", sealed, got)
	}

	return nil
}
