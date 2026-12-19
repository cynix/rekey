package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type geliCmd struct {
	Index     *int     `short:"i" placeholder:"N" help:"GELI key index to rekey."`
	Providers []string `arg:"" optional:"" name:"provider" help:"GELI provider glob patterns. Relative paths are assumed to be under /dev."`
}

func (args *geliCmd) Run(configFile string) error {
	config, err := loadSubmissionConfig(configFile)
	if err != nil {
		return err
	}

	if args.Index != nil {
		config.GELI.Index = *args.Index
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

	rotation, err := config.NewRotation()
	if err != nil {
		return err
	}

	if err := rotation.RunWithLock(context.Background(), "geli", func(applier Applier) error {
		return applyGELI(applier, providers, config.GELI.Index)
	}); err != nil {
		return err
	}

	fmt.Println("GELI passphrase rotated successfully.")
	return nil
}

func applyGELI(applier Applier, providers []string, index int) error {
	slot := strconv.Itoa(index)
	var errs []error

	for _, provider := range providers {
		if err := applier.ViaStdin("geli", "setkey", "-J", "-", "-n", slot, provider); err != nil {
			errs = append(errs, fmt.Errorf("provider %s slot %s: %w", provider, slot, err))
		}
	}

	return errors.Join(errs...)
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

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, "geli", "status", "-s")

	out, err := cmd.CombinedOutput()
	if err != nil {
		output := strings.TrimRight("\n"+string(out), "\r\n")
		return nil, fmt.Errorf("failed to list GELI providers: %w%s", err, output)
	}

	for _, line := range strings.Split(string(out), "\n") {
		if !strings.Contains(line, "  ACTIVE  ") {
			continue
		}

		p := strings.SplitN(strings.TrimSpace(line), "  ACTIVE  ", 2)
		if len(p) == 0 {
			continue
		}

		provider := strings.TrimSuffix(strings.TrimSpace(p[0]), ".eli")
		if _, ok := want[provider]; ok {
			active = append(active, provider)
		}
	}

	return active, nil
}
