package main

import (
	"fmt"
	"io/ioutil"
	"net/url"
	"os"

	"github.com/goccy/go-yaml"
)

type yamlURL struct {
	*url.URL
}

type Config struct {
	Base  yamlURL
	Token string

	GELI struct {
		Index     int
		Providers []string
	}
}

const (
	defaultConfig = "/usr/local/etc/rekey.yaml"
	defaultBase   = "https://rekey-db.firebaseio.com"
)

func LoadConfig(filename string) (c Config, err error) {
	if filename == "" && exists(defaultConfig) {
		filename = defaultConfig
	}

	if filename != "" {
		var b []byte
		b, err = ioutil.ReadFile(filename)

		if err != nil {
			return
		}

		if err = yaml.Unmarshal(b, &c); err != nil {
			return
		}
	}

	if c.Base.URL == nil {
		if c.Base.URL, err = url.Parse(defaultBase); err != nil {
			return
		}
	}

	return
}

func loadSubmissionConfig(filename string) (Config, error) {
	config, err := LoadConfig(filename)
	if err == nil && config.Token == "" {
		err = fmt.Errorf("no token provided")
	}
	return config, err
}

func exists(filename string) bool {
	s, err := os.Stat(filename)
	return err == nil && !s.IsDir()
}

func (u *yamlURL) UnmarshalYAML(unmarshal func(interface{}) error) (err error) {
	var s string
	if err = unmarshal(&s); err != nil {
		return
	}

	u.URL, err = url.Parse(s)
	return
}
