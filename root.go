package main

import (
	"context"
	"fmt"
	"os"
)

type rootCmd struct{}

func (*rootCmd) Run(configFile string) error {
	config, err := loadSubmissionConfig(configFile)
	if err != nil {
		return err
	}

	if os.Geteuid() != 0 {
		return fmt.Errorf("not running as root: %d", os.Geteuid())
	}

	rotation, err := config.NewRotation()
	if err != nil {
		return err
	}

	if err := rotation.RunWithLock(context.Background(), "root", func(applier Applier) error {
		return applier.ViaStdin("passwd", "root")
	}); err != nil {
		return err
	}

	fmt.Println("Root password rotated successfully.")
	return nil
}
