package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"golang.org/x/term"
)

type viewCmd struct {
	Identity *string `placeholder:"FILE" help:"Age identity file. Uses the configured identity if omitted."`
	Count    *int32  `short:"n" placeholder:"N" help:"Print the latest N rotations as text."`
	Src      string  `arg:"" help:"Stable host name."`
	Type     string  `arg:"" enum:"root,post,geli" help:"Credential type: root, post, or geli."`
}

func (args *viewCmd) Run(configFile string) error {
	if args.Count != nil && *args.Count < 1 {
		return fmt.Errorf("invalid rotation count %d", *args.Count)
	}

	config, err := loadOperatorConfig(configFile, "view.yaml")
	if err != nil {
		return err
	}

	if args.Identity != nil {
		config.Encryption.Age.Identity = *args.Identity
	}

	if err := validateHostName(args.Src); err != nil {
		return err
	}

	decryptor, err := config.Encryption.Decryptor()
	if err != nil {
		return err
	}

	ctx := context.Background()

	if args.Count == nil && os.Getenv("TERM") != "dumb" &&
		term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stdout.Fd())) {
		return args.interactive(ctx, config.Storage, decryptor)
	}

	stores, err := config.Storage.Reader(ctx)
	if err != nil {
		if len(stores) == 0 {
			return err
		}

		fmt.Fprintln(os.Stderr, err)
	}

	return args.display(ctx, stores, args.Src, decryptor)
}

func (args *viewCmd) display(ctx context.Context, stores RotationStores, host string, decryptor Decryptor) error {
	count := 2
	if args.Count != nil {
		count = int(*args.Count)
	}

	records, err := stores.Latest(ctx, host, args.Type, count, false)
	if err != nil {
		if len(records) == 0 {
			return err
		}

		fmt.Fprintln(os.Stderr, err)
	}

	var errs []error

	if args.Count == nil && needsConfirmedFallback(records) {
		confirmed, err := stores.Latest(ctx, host, args.Type, 1, true)
		if err != nil && len(confirmed) == 0 {
			errs = append(errs, fmt.Errorf("find latest confirmed rotation: %w", err))
		} else if err != nil {
			fmt.Fprintln(os.Stderr, err)
		}

		if len(confirmed) != 0 && confirmed[0].ID < records[len(records)-1].ID {
			records = append(records, confirmed...)
		}
	}

	var batch []decryptionResult

	if args.Count != nil && len(records) > 1 {
		ciphertexts := make([][]byte, len(records))

		for i, record := range records {
			ciphertexts[i] = record.Ciphertext
		}

		batch = decryptor.DecryptBatch(ctx, ciphertexts)
	}

	var confirmedID string

	for i, record := range records {
		if confirmedID != "" && record.ID != confirmedID {
			break
		}

		err := printRotation(record, func() (string, error) {
			if batch != nil {
				return batch[i].plaintext, batch[i].err
			}

			return decryptor.Decrypt(record.Ciphertext)
		})
		if err != nil {
			errs = append(errs, err)
			continue
		}

		if args.Count == nil && record.Confirmed {
			confirmedID = record.ID
		}
	}

	return errors.Join(errs...)
}

func needsConfirmedFallback(records []RotationCandidate) bool {
	if len(records) < 2 || records[0].ID == records[len(records)-1].ID {
		return false
	}

	return !slices.ContainsFunc(records, func(r RotationCandidate) bool { return r.Confirmed })
}

func printRotation(record RotationCandidate, decrypt func() (string, error)) error {
	stamp, err := record.Timestamp()
	if err != nil {
		return err
	}

	password, err := decrypt()
	if err != nil {
		return fmt.Errorf("failed to decrypt rotation %s: %w", record.ID, err)
	}

	status := "pending"
	if record.Confirmed {
		status = "confirmed"
	}

	_, err = fmt.Printf("%s  (%s, %s, %s)\n", password, stamp.Format(time.RFC3339Nano), status, strings.Join(record.Backends, "/"))
	return err
}
