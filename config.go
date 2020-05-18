package main

import (
	"fmt"
	"io/ioutil"
	"net/url"
	"os"

	"github.com/docopt/docopt-go"
	"gopkg.in/yaml.v2"
)


type yamlURL struct {
	*url.URL
}

type Config struct {
	Base yamlURL
	Token string

	GELI struct {
		Index int
		Providers []string
	}
}

const (
	defaultConfig = "/usr/local/etc/rekey.yaml"
	defaultBase = "https://rekey-db.firebaseio.com"
)


func LoadConfig(args docopt.Opts) (c Config, err error) {
	filename, _ := args.String("--config")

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

	if base, _ := args.String("--base"); base != "" {
		if c.Base.URL, err = url.Parse(base); err != nil {
			return
		}
	}

	if c.Base.URL == nil {
		if c.Base.URL, err = url.Parse(defaultBase); err != nil {
			return
		}
	}

	if token, _ := args.String("--token"); token != "" {
		c.Token = token
	}

	if c.Token == "" {
		err = fmt.Errorf("no token provided")
		return
	}

	if index, err2 := args.Int("--index"); err2 == nil {
		if index != 0 && index != 1 {
			err = fmt.Errorf("invalid GELI key index: %d", index)
			return
		}

		c.GELI.Index = index
	}

	if v, ok := args["PROVIDER"].([]string); ok && len(v) > 0 {
		c.GELI.Providers = v
	}

	return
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
