package main

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"

	"github.com/goccy/go-yaml"
)

type enrollCmd struct {
	Name    string   `arg:"" help:"Stable host or viewer name."`
	Viewer  bool     `help:"Enroll read-only viewer credentials."`
	Backend []string `enum:"firestore,b2" placeholder:"BACKEND" help:"Enroll firestore or b2. Repeat to select both. Defaults to all configured backends."`
}

func (args *enrollCmd) Run(configFile string) error {
	config, err := loadOperatorConfig(configFile, "enroll.yaml")
	if err != nil {
		return err
	}

	uid, err := enrollmentUID(args.Name, args.Viewer)
	if err != nil {
		return err
	}

	storage := config.Storage

	if len(args.Backend) > 0 {
		if !slices.Contains(args.Backend, "firestore") {
			storage.Firestore = nil
		} else if storage.Firestore == nil {
			return errors.New("storage.firestore is not configured for enrollment")
		}

		if !slices.Contains(args.Backend, "b2") {
			storage.B2 = nil
		} else if storage.B2 == nil {
			return errors.New("storage.b2 is not configured for enrollment")
		}
	}

	if storage.Firestore == nil && storage.B2 == nil {
		return errors.New("no storage backends configured for enrollment")
	}

	ctx := context.Background()
	var enrollments sync.WaitGroup
	var refreshToken string
	var key B2Config
	var firestoreErr, b2Err error

	if storage.Firestore != nil {
		enrollments.Go(func() {
			refreshToken, firestoreErr = storage.Firestore.enroll(ctx, uid)
			if firestoreErr != nil {
				firestoreErr = fmt.Errorf("Firestore: %w", firestoreErr)
			}
		})
	}

	if storage.B2 != nil {
		enrollments.Go(func() {
			key, b2Err = storage.B2.enroll(ctx, args.Name, args.Viewer)
			if b2Err != nil {
				b2Err = fmt.Errorf("B2: %w", b2Err)
			}
		})
	}

	enrollments.Wait()

	enrollErr := errors.Join(firestoreErr, b2Err)
	var credentials StorageConfig

	if storage.Firestore != nil && firestoreErr == nil {
		firestore := *storage.Firestore
		firestore.RefreshToken = refreshToken
		credentials.Firestore = &firestore
	}

	if storage.B2 != nil && b2Err == nil {
		credentials.B2 = &key
	}

	if credentials.Firestore == nil && credentials.B2 == nil {
		return enrollErr
	}

	data, err := yaml.Marshal(map[string]StorageConfig{"storage": credentials})
	if err != nil {
		return errors.Join(enrollErr, err)
	}

	_, err = fmt.Print(string(data))
	return errors.Join(enrollErr, err)
}
