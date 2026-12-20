package main

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"
)

type testViewBackend struct {
	StorageBackend
	read func(context.Context) (RotationStore, error)
}

func (backend testViewBackend) Reader(ctx context.Context) (RotationStore, error) {
	return backend.read(ctx)
}

func TestRotationViewStreamsAndPages(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()

	const prefix = "20231114T221320.000000000Z-"
	shared := RotationRecord{ID: prefix + "4", Kind: "root", Ciphertext: []byte("shared")}
	third := RotationRecord{ID: prefix + "3", Kind: "root", Ciphertext: []byte("third")}
	older := RotationRecord{ID: prefix + "2", Kind: "root", Ciphertext: []byte("older")}
	newest := RotationRecord{ID: prefix + "5", Kind: "root", Ciphertext: []byte("newest")}
	otherCopy := RotationRecord{ID: third.ID, Kind: "root", Ciphertext: []byte("other copy")}
	confirmedCopy := shared
	confirmedCopy.Confirmed = true

	b2Ready := make(chan struct{})

	firestore := testViewBackend{read: func(context.Context) (RotationStore, error) {
		return &testStore{records: map[string]RotationRecord{shared.ID: shared, third.ID: third, older.ID: older}}, nil
	}}

	b2 := testViewBackend{read: func(ctx context.Context) (RotationStore, error) {
		select {
		case <-b2Ready:
			return &testStore{records: map[string]RotationRecord{newest.ID: newest, shared.ID: confirmedCopy, third.ID: otherCopy}}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}}

	model := &rotationView{
		ctx: ctx, host: "nas01", kind: "root", messages: make(chan tea.Msg), width: 80, height: 24,
		sources: []viewSource{
			{namedBackend: namedBackend{"Firestore", firestore}, cursor: RotationCursor{More: true}},
			{namedBackend: namedBackend{"B2", b2}, cursor: RotationCursor{More: true}},
		},
	}

	cmd := model.Init()
	msg, ok := cmd().(viewRecord)
	if !ok || msg.index != 0 || msg.record.ID != shared.ID {
		t.Fatal("Firestore did not deliver a row while B2 authorization was blocked")
	}

	_, cmd = model.Update(msg)
	selected := model.selected
	view := ansi.Strip(model.View().Content)
	if selected == nil || selected.ID != shared.ID || !strings.Contains(view, "pending  Firestore") {
		t.Fatal("the first backend's row was not visible")
	}

	if !strings.Contains(view, "Loading rotations…") || strings.Contains(view, "more…") {
		t.Fatal("startup should show the initial loading notice without the history marker")
	}

	close(b2Ready)

	drain := func(cmd tea.Cmd) {
		t.Helper()

		for cmd != nil {
			msg := cmd()
			if msg == nil {
				t.Fatal("timed out waiting for a backend")
			}

			_, cmd = model.Update(msg)
		}
	}

	drain(cmd)

	if model.selected != selected || model.rows[0].ID != newest.ID || len(model.rows) != 3 ||
		!strings.Contains(ansi.Strip(model.View().Content), "confirmed  Firestore/B2") {
		t.Fatal("backend updates did not merge or preserve the selection")
	}

	if model.sources[0].cursor.Before != third.ID || model.sources[1].cursor.Before != shared.ID {
		t.Fatal("backends did not retain their respective cursors")
	}

	model.key("down")
	if !strings.Contains(model.View().Content, "\x1b[90mmore…") {
		t.Fatal("the history marker was missing")
	}

	cmd = model.key("down")
	if cmd == nil || model.selected != nil || !strings.Contains(ansi.Strip(model.View().Content), "› loading…") {
		t.Fatal("moving onto the history marker did not start loading")
	}

	if model.key("down") != nil || model.key("enter") != nil {
		t.Fatal("a second input started a concurrent load")
	}

	drain(cmd)

	var ids []string

	for _, row := range model.rows {
		ids = append(ids, row.ID)
	}

	if !slices.Equal(ids, []string{newest.ID, shared.ID, third.ID, third.ID, older.ID}) ||
		!strings.Contains(model.View().Content, "conflict") || model.hasMore() || strings.Contains(model.View().Content, "\x1b[90mmore…") {
		t.Fatal("history did not retain conflicting copies and exhaust both cursors")
	}
}

func TestRotationViewQuitsWhenNoRotationsAreFound(t *testing.T) {
	for _, tt := range []struct {
		name      string
		withRow   bool
		lookupErr error
		wantError string
	}{
		{"empty", false, nil, `no root rotations found for "nas01"`},
		{"lookup failure", false, errors.New("query failed"), "B2: query failed"},
		{"later backend has a row", true, nil, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			model := &rotationView{
				ctx: t.Context(), host: "nas01", kind: "root", pending: 2,
				messages: make(chan tea.Msg, 1),
				sources:  []viewSource{{namedBackend: namedBackend{name: "Firestore"}}, {namedBackend: namedBackend{name: "B2"}}},
			}
			last := viewPageDone{index: 1, source: model.sources[1]}
			last.source.err = tt.lookupErr
			model.messages <- last

			_, cmd := model.Update(viewPageDone{index: 0, source: model.sources[0]})
			if cmd == nil || model.exitErr != nil {
				t.Fatal("the first empty response stopped the lookup")
			}
			if _, ok := cmd().(viewPageDone); !ok {
				t.Fatal("the model did not wait for the remaining backend")
			}

			if tt.withRow {
				model.Update(viewRecord{index: 1, record: RotationRecord{ID: "20231114T221323.000000000Z-a", Kind: "root"}})
			}

			_, cmd = model.Update(last)
			if tt.withRow {
				if cmd != nil || model.exitErr != nil || len(model.rows) != 1 {
					t.Fatal("the viewer did not stay open for the later backend's row")
				}
				return
			}

			if cmd == nil {
				t.Fatal("the viewer did not quit after an empty lookup")
			}
			if _, ok := cmd().(tea.QuitMsg); !ok {
				t.Fatal("the viewer did not issue a quit command")
			}
			if model.exitErr == nil || model.exitErr.Error() != tt.wantError || model.View().Content != "" {
				t.Fatalf("empty viewer left content on screen or returned the wrong error: %v", model.exitErr)
			}
		})
	}
}

func TestRotationViewLayout(t *testing.T) {
	model := &rotationView{
		host: "nas01", kind: "root", width: 80, height: 24,
		sources: []viewSource{{
			namedBackend: namedBackend{name: "Firestore"},
			cursor:       RotationCursor{More: true},
			err:          errors.New("query failed"),
		}},
	}

	model.add(RotationRecord{ID: "20231114T221323.000000000Z-a", Kind: "root", Confirmed: true}, "Firestore")
	model.add(RotationRecord{ID: "20231114T221322.000000000Z-a", Kind: "root"}, "Firestore")

	view := model.View()
	if view.AltScreen {
		t.Error("the rotation list should render inline")
	}

	want := "nas01 / root\n\n" +
		"› 2023-11-14T22:13:23Z  confirmed  Firestore\n" +
		"  2023-11-14T22:13:22Z  pending  Firestore\n" +
		"  more…\n\n" +
		"Firestore: query failed\n\n" +
		"↑/↓ navigate  enter copy  space reveal/hide  q/esc quit"
	if got := ansi.Strip(view.Content); got != want {
		t.Errorf("unexpected layout:\n%s", got)
	}

	for _, styled := range []string{"\x1b[32mconfirmed", "\x1b[33mFirestore: query failed", "\x1b[90mFirestore", "\x1b[90;1menter", "\x1b[90m copy  "} {
		if !strings.Contains(view.Content, styled) {
			t.Errorf("missing terminal style %q", styled)
		}
	}

	model.Update(plaintextReady{value: "fixture-value"})
	view = model.View()
	want = strings.Replace(want, "confirmed  Firestore", "fixture-value", 1)
	if got := ansi.Strip(view.Content); got != want {
		t.Errorf("revealing the passphrase changed more than the selected row's metadata:\n%s", got)
	}

	if !strings.Contains(view.Content, "\x1b[1mfixture-value") {
		t.Error("revealed passphrase was not highlighted")
	}

	model.key("enter")
	want = strings.Replace(want, "fixture-value", "Clipboard request sent", 1)
	if got := ansi.Strip(model.View().Content); got != want {
		t.Errorf("copying did not report the result in the selected row:\n%s", got)
	}

	if !strings.Contains(model.View().Content, "\x1b[36mClipboard request sent") {
		t.Error("copy confirmation was not styled as a notice")
	}

	model.Update(plaintextReady{err: errors.New("no identity")})

	if got := model.View().Content; !strings.Contains(got, "› 2023-11-14T22:13:23Z  \x1b[33mDecrypt failed: no identity") {
		t.Errorf("decrypt failure was not reported in the selected row:\n%s", got)
	}
}

func TestRotationViewRevealsPassphraseInNarrowTerminal(t *testing.T) {
	passphrase := strings.Repeat("fixture-", 4)
	model := &rotationView{host: "nas01", kind: "root", width: len(passphrase), height: 24}

	model.add(RotationRecord{ID: "20231114T221323.123456789Z-a", Kind: "root", Confirmed: true}, "Firestore")

	model.Update(plaintextReady{value: passphrase})

	line := strings.Split(model.View().Content, "\n")[2]
	if ansi.Strip(line) != passphrase || !strings.Contains(line, "\x1b[1m"+passphrase) {
		t.Error("the revealed row should contain the full bold passphrase")
	}
}

func TestRotationViewTerminalText(t *testing.T) {
	const value = "value\x1b]52;c;data\a\nnew line"

	if got := terminalText(value); strings.ContainsAny(got, "\x1b\a\n") {
		t.Error("terminal text contained control characters")
	}
}

func TestRotationViewFindsOlderConfirmation(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()

	const prefix = "20231114T221320.000000000Z-"
	newest := RotationRecord{ID: prefix + "3", Kind: "root", Ciphertext: []byte("newest")}
	pending := RotationRecord{ID: prefix + "2", Kind: "root", Ciphertext: []byte("pending")}
	confirmed := RotationRecord{ID: prefix + "1", Kind: "root", Ciphertext: []byte("confirmed"), Confirmed: true}
	store := &testStore{records: map[string]RotationRecord{newest.ID: newest, pending.ID: pending, confirmed.ID: confirmed}}
	model := &rotationView{
		ctx: ctx, host: "nas01", kind: "root", messages: make(chan tea.Msg),
		sources: []viewSource{{namedBackend: namedBackend{name: "Firestore"}, store: store, cursor: RotationCursor{More: true}}},
	}

	for cmd := model.Init(); cmd != nil; {
		msg := cmd()
		if msg == nil {
			t.Fatal("timed out waiting for the confirmed fallback")
		}

		_, cmd = model.Update(msg)
	}

	if len(model.rows) != 3 || model.rows[2].ID != confirmed.ID || !model.rows[2].Confirmed {
		t.Fatal("the latest confirmed rotation was missing")
	}

	if model.sources[0].cursor.Before != pending.ID || model.selected.ID != newest.ID {
		t.Fatal("the confirmed fallback changed the history cursor or the selected rotation")
	}
}
