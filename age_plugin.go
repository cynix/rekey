package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"filippo.io/age/plugin"
)

type agePluginFileKey struct {
	value []byte
	err   error
}

func unwrapAgePluginBatch(ctx context.Context, identity *plugin.Identity, ui *plugin.ClientUI, files []ageBatchFile) ([]agePluginFileKey, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	name := identity.Name()
	cmd := exec.CommandContext(ctx, "age-plugin-"+name, "--age-plugin=identity-v1")
	cmd.Dir = os.TempDir()

	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		return nil, err
	}

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start %s plugin: %w", name, err)
	}

	fileKeys, err := exchangeAgePluginStanzas(stdin, stdout, identity, ui, files)
	if err != nil {
		cancel()
	}

	_ = stdin.Close()
	waitErr := cmd.Wait()

	if err != nil {
		return nil, fmt.Errorf("%s plugin: %w", name, err)
	}
	if waitErr != nil {
		return nil, fmt.Errorf("%s plugin: %w", name, waitErr)
	}

	return fileKeys, nil
}

func exchangeAgePluginStanzas(stdin io.Writer, stdout io.Reader, identity *plugin.Identity, ui *plugin.ClientUI, files []ageBatchFile) ([]agePluginFileKey, error) {
	w := bufio.NewWriter(stdin)
	writeAgePluginStanza(w, "add-identity "+identity.String(), nil)

	for i, file := range files {
		for _, stanza := range file.stanzas {
			args := append([]string{"recipient-stanza", strconv.Itoa(i), stanza.Type}, stanza.Args...)
			writeAgePluginStanza(w, strings.Join(args, " "), stanza.Body)
		}
	}

	writeAgePluginStanza(w, "done", nil)
	if err := w.Flush(); err != nil {
		return nil, err
	}

	name := identity.Name()
	fileKeys := make([]agePluginFileKey, len(files))
	var pluginErr error
	r := bufio.NewScanner(stdout)

	for {
		fields, body, err := readAgePluginStanza(r, ui.WaitTimer, name)
		if err != nil {
			return nil, errors.Join(pluginErr, err)
		}

		reply := "ok"
		var value []byte

		switch fields[0] {
		case "done":
			return fileKeys, pluginErr

		case "file-key":
			if len(fields) != 2 || len(body) != 16 {
				return nil, errors.New("invalid file key from plugin")
			}

			i, err := strconv.Atoi(fields[1])
			if err != nil || i < 0 || i >= len(fileKeys) || fileKeys[i].value != nil || fileKeys[i].err != nil {
				return nil, errors.New("unexpected file index from plugin")
			}

			fileKeys[i].value = body

		case "error":
			message := fmt.Errorf("plugin error: %q", body)

			if len(fields) >= 3 && fields[1] == "stanza" {
				i, err := strconv.Atoi(fields[2])
				if err != nil || i < 0 || i >= len(fileKeys) || fileKeys[i].value != nil {
					return nil, errors.New("unexpected file index from plugin")
				}

				fileKeys[i].err = errors.Join(fileKeys[i].err, message)
			} else {
				pluginErr = errors.Join(pluginErr, message)
			}

		case "msg":
			if ui.DisplayMessage(name, string(body)) != nil {
				reply = "fail"
			}

		case "request-public", "request-secret":
			text, err := ui.RequestValue(name, string(body), fields[0] == "request-secret")
			if err != nil {
				reply = "fail"
			} else {
				value = []byte(text)
			}

		case "confirm":
			if len(fields) != 2 && len(fields) != 3 {
				return nil, errors.New("invalid confirmation from plugin")
			}

			var choices [2]string

			for i, option := range fields[1:] {
				label, err := base64.RawStdEncoding.Strict().DecodeString(option)
				if err != nil {
					return nil, errors.New("invalid confirmation option from plugin")
				}

				choices[i] = string(label)
			}

			yes, err := ui.Confirm(name, string(body), choices[0], choices[1])
			if err != nil {
				reply = "fail"
			} else if yes {
				reply = "ok yes"
			} else {
				reply = "ok no"
			}

		default:
			reply = "unsupported"
		}

		writeAgePluginStanza(w, reply, value)
		if err := w.Flush(); err != nil {
			return nil, err
		}
	}
}

func readAgePluginStanza(r *bufio.Scanner, onWait func(string), name string) ([]string, []byte, error) {
	if onWait != nil {
		defer time.AfterFunc(5*time.Second, func() { onWait(name) }).Stop()
	}

	if !r.Scan() {
		return nil, nil, errors.Join(io.ErrUnexpectedEOF, r.Err())
	}

	fields := strings.Fields(r.Text())
	if len(fields) < 2 || fields[0] != "->" {
		return nil, nil, errors.New("invalid stanza from plugin")
	}

	var encoded strings.Builder

	for r.Scan() {
		line := r.Text()
		if len(line) > 64 {
			return nil, nil, errors.New("invalid stanza body from plugin")
		}

		encoded.WriteString(line)

		if len(line) < 64 {
			body, err := base64.RawStdEncoding.Strict().DecodeString(encoded.String())
			return fields[1:], body, err
		}
	}

	return nil, nil, errors.Join(io.ErrUnexpectedEOF, r.Err())
}

func writeAgePluginStanza(w *bufio.Writer, command string, body []byte) {
	// The caller checks Flush, which returns any buffered write error.
	_, _ = fmt.Fprintf(w, "-> %s\n", command)

	encoded := base64.RawStdEncoding.EncodeToString(body)

	for len(encoded) >= 64 {
		_, _ = fmt.Fprintln(w, encoded[:64])
		encoded = encoded[64:]
	}

	_, _ = fmt.Fprintln(w, encoded)
}
