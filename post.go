package main

import (
	"context"
	"os"
)

type postCmd struct{}

func (*postCmd) Run(configFile string) error {
	config, err := loadSubmissionConfig(configFile)
	if err != nil {
		return err
	}

	rotation, err := config.NewRotation()
	if err != nil {
		return err
	}

	return rotation.Run(context.Background(), "post", func(applier Applier) error {
		return applier.Print(os.Stdout)
	})
}
