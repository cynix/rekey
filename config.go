package main

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/goccy/go-yaml"
)

type Config struct {
	Encryption EncryptionConfig `yaml:"encryption,omitempty"`
	Storage    StorageConfig    `yaml:"storage"`
	GELI       struct {
		Index     int      `yaml:"index,omitempty"`
		Providers []string `yaml:"providers,omitempty"`
	} `yaml:"geli,omitempty"`
}

const defaultConfig = "/usr/local/etc/rekey.yaml"

var hostNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,127}$`)

func LoadConfig(filename string) (Config, error) {
	if filename == "" {
		filename = defaultConfig
	}

	filename, err := expandHomePath(filename)
	if err != nil {
		return Config{}, err
	}

	data, err := os.ReadFile(filename)
	if err != nil {
		return Config{}, err
	}

	var c Config
	if err := yaml.UnmarshalWithOptions(data, &c, yaml.Strict()); err != nil {
		return c, err
	}

	return c, nil
}

func loadOperatorConfig(filename, defaultName string) (Config, error) {
	if filename == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return Config{}, err
		}

		filename = filepath.Join(home, ".config", "rekey", defaultName)
	}

	return LoadConfig(filename)
}

func loadSubmissionConfig(filename string) (Config, error) {
	config, err := LoadConfig(filename)
	if err != nil {
		return config, err
	}

	if _, err := config.Encryption.Encryptor(); err != nil {
		return config, err
	}

	return config, nil
}

func expandHomePath(filename string) (string, error) {
	if filename != "~" && !strings.HasPrefix(filename, "~/") {
		return filename, nil
	}

	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}

	return home + filename[1:], nil
}

func validateHostName(name string) error {
	if !hostNamePattern.MatchString(name) {
		return fmt.Errorf("invalid host name %q", name)
	}

	return nil
}
