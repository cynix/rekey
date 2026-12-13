package main

import (
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"math/big"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

var rotationLockPath = "/var/run/rekey.lock"

type Rotation struct {
	writer    func(context.Context) (string, RotationStores, error)
	encryptor Encryptor
}

type Applier interface {
	ViaStdin(command string, args ...string) error
	Print(w io.Writer) error
}

type passwordApplier string

const (
	// '1' and 'l' removed to improve visual distinction
	passwordChars = "023456789abcdefghijkmnopqrstuvwxyz"
)

func (c Config) NewRotation() (Rotation, error) {
	encryptor, err := c.Encryption.Encryptor()
	if err != nil {
		return Rotation{}, err
	}

	return Rotation{c.Storage.Writer, encryptor}, nil
}

func generatePassword() (string, error) {
	var password [32]byte
	alphabetSize := big.NewInt(int64(len(passwordChars)))

	for i := range password {
		index, err := rand.Int(rand.Reader, alphabetSize)
		if err != nil {
			return "", err
		}

		password[i] = passwordChars[index.Int64()]
	}

	return string(password[:]), nil
}

func (r Rotation) RunWithLock(ctx context.Context, kind string, apply func(Applier) error) error {
	lock, err := lockRotation()
	if err != nil {
		return err
	}
	defer lock.Close()

	return r.Run(ctx, kind, apply)
}

func (r Rotation) Run(ctx context.Context, kind string, apply func(Applier) error) error {
	host, stores, err := r.writer(ctx)
	if err != nil {
		return err
	}

	password, err := generatePassword()
	if err != nil {
		return fmt.Errorf("generate password: %w", err)
	}

	ciphertext, err := r.encryptor.Encrypt(password)
	if err != nil {
		return fmt.Errorf("encrypt password: %w", err)
	}

	record := RotationRecord{
		ID:         time.Now().UTC().Format(rotationTimeFormat) + "-" + rand.Text(),
		Ciphertext: ciphertext,
		Kind:       kind,
	}

	err = stores.Write(func(store RotationStore) error {
		return store.Stage(ctx, host, record)
	})
	if err != nil {
		return fmt.Errorf("save pending rotation %s: %w", record.ID, err)
	}

	if err := apply(passwordApplier(password)); err != nil {
		return fmt.Errorf("apply %s rotation %s: %w", kind, record.ID, err)
	}

	err = stores.Write(func(store RotationStore) error {
		return store.Confirm(ctx, host, record)
	})
	if err != nil {
		return fmt.Errorf("password applied but confirmation of %s failed: %w", record.ID, err)
	}

	return nil
}

func (c passwordApplier) Print(w io.Writer) error {
	_, err := fmt.Fprintln(w, string(c))
	return err
}

func (c passwordApplier) ViaStdin(command string, args ...string) error {
	password := string(c)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, command, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.Stdin = strings.NewReader(password + "\n" + password + "\n")

	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: %s", err, strings.ReplaceAll(strings.TrimSpace(string(out)), password, "[redacted]"))
	}

	return nil
}

func lockRotation() (*os.File, error) {
	fd, err := unix.Open(rotationLockPath, unix.O_CREAT|unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, fmt.Errorf("open rotation lock: %w", err)
	}

	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("lock rotation: %w", err)
	}

	return os.NewFile(uintptr(fd), rotationLockPath), nil
}
