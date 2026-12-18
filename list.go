package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"sync"
	"text/tabwriter"
)

type listCmd struct{}

type provisionedIdentity struct {
	kind string
	name string
}

func (listCmd) Run(configFile string) error {
	config, err := loadOperatorConfig(configFile, "enroll.yaml")
	if err != nil {
		return err
	}

	storage := config.Storage

	if storage.Firestore == nil && storage.B2 == nil {
		return errors.New("no storage backends configured for listing")
	}

	ctx := context.Background()
	var listings sync.WaitGroup
	var firestore, b2 []provisionedIdentity
	var firestoreErr, b2Err error

	if storage.Firestore != nil {
		listings.Go(func() {
			firestore, firestoreErr = storage.Firestore.list(ctx)
			if firestoreErr != nil {
				firestoreErr = fmt.Errorf("Firestore: %w", firestoreErr)
			}
		})
	}

	if storage.B2 != nil {
		listings.Go(func() {
			b2, b2Err = storage.B2.list(ctx)
			if b2Err != nil {
				b2Err = fmt.Errorf("B2: %w", b2Err)
			}
		})
	}

	listings.Wait()

	listErr := errors.Join(firestoreErr, b2Err)
	entries := make(map[provisionedIdentity][]string)

	for _, source := range []struct {
		name       string
		identities []provisionedIdentity
	}{{"Firestore", firestore}, {"B2", b2}} {
		for _, identity := range source.identities {
			if !slices.Contains(entries[identity], source.name) {
				entries[identity] = append(entries[identity], source.name)
			}
		}
	}

	if len(entries) == 0 && listErr != nil {
		return listErr
	}

	identities := slices.SortedFunc(maps.Keys(entries), func(a, b provisionedIdentity) int {
		return cmp.Or(strings.Compare(a.kind, b.kind), strings.Compare(a.name, b.name))
	})

	out := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)

	if _, err := fmt.Fprintln(out, "TYPE\tNAME\tBACKENDS"); err != nil {
		return errors.Join(listErr, err)
	}

	for _, identity := range identities {
		if _, err := fmt.Fprintf(out, "%s\t%s\t%s\n", identity.kind, identity.name, strings.Join(entries[identity], "/")); err != nil {
			return errors.Join(listErr, err)
		}
	}

	return errors.Join(listErr, out.Flush())
}
