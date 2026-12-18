package main

import (
	"context"
	"errors"
	"fmt"
	"sync"
)

type revokeCmd struct {
	Name   string `arg:"" help:"Stable host or viewer name."`
	Viewer bool   `help:"Revoke a viewer's read-only credentials."`
}

func (args *revokeCmd) Run(configFile string) error {
	config, err := loadOperatorConfig(configFile, "enroll.yaml")
	if err != nil {
		return err
	}

	uid, err := enrollmentUID(args.Name, args.Viewer)
	if err != nil {
		return err
	}

	storage := config.Storage
	if storage.Firestore == nil && storage.B2 == nil {
		return errors.New("no storage backends configured for revocation")
	}

	ctx := context.Background()
	var revocations sync.WaitGroup
	var firestoreErr, b2Err error

	if storage.Firestore != nil {
		revocations.Go(func() {
			if err := storage.Firestore.revoke(ctx, uid); err != nil {
				firestoreErr = fmt.Errorf("Firestore: %w", err)
			}
		})
	}

	if storage.B2 != nil {
		revocations.Go(func() {
			if err := storage.B2.revoke(ctx, args.Name, args.Viewer); err != nil {
				b2Err = fmt.Errorf("B2: %w", err)
			}
		})
	}

	revocations.Wait()

	return errors.Join(firestoreErr, b2Err)
}
