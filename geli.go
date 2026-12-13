package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)


type geliCmd struct {
	Index     string   `short:"i" placeholder:"N" help:"GELI key index to rekey."`
	Providers []string `arg:"" optional:"" name:"provider" help:"GELI provider glob patterns. Relative paths are assumed to be under /dev."`
}

func (args *geliCmd) Run(configFile string) error {
	config, err := loadSubmissionConfig(configFile)
	if err != nil {
		return err
	}

	if index, err := strconv.Atoi(args.Index); err == nil {
		if index != 0 && index != 1 {
			return fmt.Errorf("invalid GELI key index: %d", index)
		}
		config.GELI.Index = index
	}

	if len(args.Providers) > 0 {
		config.GELI.Providers = args.Providers
	}

	if os.Geteuid() != 0 {
		return fmt.Errorf("not running as root: %d", os.Geteuid())
	}

	if config.GELI.Index != 0 && config.GELI.Index != 1 {
		return fmt.Errorf("invalid GELI key index: %d", config.GELI.Index)
	}

	providers, err := activeProviders(config.GELI.Providers)
	if err != nil {
		return err
	}
	if len(providers) == 0 {
		return fmt.Errorf("GELI config did not match any active providers")
	}

	p, err := NewPassword("geli", config)
	if err != nil {
		return err
	}

	for _, provider := range providers {
		if err := p.Apply("geli", "setkey", "-J", "-", "-n", fmt.Sprintf("%d", config.GELI.Index), provider); err != nil {
			return fmt.Errorf("failed to update password for %s: %v", provider, err)
		}
	}

	return nil
}

func activeProviders(patterns []string) ([]string, error) {
	want := make(map[string]struct{})

	for _, pattern := range patterns {
		if pattern == "" {
			continue
		}

		if pattern[0] != '/' {
			pattern = "/dev/" + pattern
		} else if !strings.HasPrefix(pattern, "/dev/") {
			return nil, fmt.Errorf("invalid GELI provider: %s", pattern)
		}

		m, err := filepath.Glob(pattern)
		if err != nil {
			return nil, err
		}

		for _, p := range m {
			if !strings.HasSuffix(p, ".eli") {
				want[strings.TrimPrefix(p, "/dev/")] = struct{}{}
			}
		}
	}

	if len(want) == 0 {
		return nil, fmt.Errorf("no GELI providers specified")
	}

	active := make([]string, 0, len(want))

	ctx, cancel := context.WithTimeout(context.Background(), 5 * time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, "geli", "status", "-s")

	out, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("failed to list GELI providers: %v\n%s\n", err, string(out))
	}

	for _, line := range strings.Split(string(out), "\n") {
		if !strings.Contains(line, "  ACTIVE  ") {
			continue
		}

		p := strings.SplitN(strings.TrimSpace(line), "  ACTIVE  ", 2)
		if len(p) == 0 {
			continue
		}

		provider := strings.TrimSuffix(p[0], ".eli")
		if _, ok := want[provider]; ok {
			active = append(active, provider)
		}
	}

	return active, nil
}
