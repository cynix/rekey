package main

import (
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

	p, err := NewPassword("root", config)
	if err != nil {
		return err
	}

	return p.Apply("passwd")
}
