package main

import (
	"fmt"
	"os"
)


func rootCommand(config Config) error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("not running as root: %d", os.Geteuid())
	}

	p, err := NewPassword("root", config)
	if err != nil {
		return err
	}

	return p.Apply("passwd")
}
