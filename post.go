package main

import (
	"fmt"
)

type postCmd struct{}

func (*postCmd) Run(configFile string) error {
	config, err := loadSubmissionConfig(configFile)
	if err != nil {
		return err
	}

	p, err := NewPassword("p", config)
	if err != nil {
		return err
	}

	fmt.Println(p.password)
	return nil
}
