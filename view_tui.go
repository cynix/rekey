package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"
)

const viewPageSize = 10

var (
	viewMuted   = ansi.NewStyle().ForegroundColor(ansi.BrightBlack)
	viewNotice  = ansi.NewStyle().ForegroundColor(ansi.Cyan)
	viewWarning = ansi.NewStyle().ForegroundColor(ansi.Yellow)
)

type rotationView struct {
	ctx             context.Context
	host, kind      string
	decryptor       Decryptor
	sources         []viewSource
	messages        chan tea.Msg
	pending         int
	paging          bool
	fallbackChecked bool
	exitErr         error

	rows          []*RotationCandidate
	selected      *RotationCandidate
	selectNew     bool
	revealed      *string
	decrypting    bool
	notice        string
	width, height int
}

type viewSource struct {
	namedBackend
	store  RotationStore
	cursor RotationCursor
	err    error
}

type viewRecord struct {
	index  int
	record RotationRecord
}

type viewPageDone struct {
	index  int
	source viewSource
}

func (args *viewCmd) interactive(ctx context.Context, storage StorageConfig, decryptor Decryptor) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	model := &rotationView{
		ctx: ctx, host: args.Src, kind: args.Type, decryptor: decryptor,
		messages: make(chan tea.Msg), width: 80, height: 24,
	}

	for _, backend := range storage.backends() {
		model.sources = append(model.sources, viewSource{namedBackend: backend, cursor: RotationCursor{More: true}})
	}

	if len(model.sources) == 0 {
		return errors.New("no rotation stores configured")
	}

	program := tea.NewProgram(model, tea.WithContext(ctx), tea.WithFilter(func(_ tea.Model, msg tea.Msg) tea.Msg {
		switch msg.(type) {
		case tea.QuitMsg, tea.InterruptMsg:
			model.revealed = nil
			return tea.QuitMsg{}

		default:
			return msg
		}
	}))

	_, err := program.Run()
	return errors.Join(err, model.exitErr)
}

func (m *rotationView) Init() tea.Cmd {
	return m.load(RotationQuery{Count: 2})
}

func (m *rotationView) load(query RotationQuery) tea.Cmd {
	for index, source := range m.sources {
		if query.ConfirmedOnly {
			if source.store == nil {
				continue
			}
		} else {
			if !source.cursor.More {
				continue
			}

			query.Before = source.cursor.Before
		}

		m.pending++
		go m.readPage(index, source, query)
	}

	if m.pending == 0 {
		return nil
	}

	return m.receive
}

func (m *rotationView) readPage(index int, source viewSource, query RotationQuery) {
	if source.store == nil {
		source.store, source.err = source.Reader(m.ctx)
		if source.err != nil {
			source.cursor.More = false
			m.send(viewPageDone{index, source})
			return
		}
	}

	cursor, err := source.store.Read(m.ctx, m.host, m.kind, query, func(record RotationRecord) {
		m.send(viewRecord{index, record})
	})

	if query.ConfirmedOnly {
		source.err = errors.Join(source.err, err)
	} else {
		source.err = err
		source.cursor = cursor
	}

	m.send(viewPageDone{index, source})
}

func (m *rotationView) send(msg tea.Msg) {
	select {
	case m.messages <- msg:
	case <-m.ctx.Done():
	}
}

func (m *rotationView) receive() tea.Msg {
	select {
	case msg := <-m.messages:
		return msg
	case <-m.ctx.Done():
		return nil
	}
}

func (m *rotationView) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height

	case viewRecord:
		m.add(msg.record, m.sources[msg.index].name)
		return m, m.receive

	case viewPageDone:
		m.sources[msg.index] = msg.source
		m.pending--

		if m.pending > 0 {
			return m, m.receive
		}

		m.paging = false

		if len(m.rows) == 0 {
			for _, source := range m.sources {
				if source.err != nil {
					m.exitErr = errors.Join(m.exitErr, fmt.Errorf("%s: %w", source.name, source.err))
				}
			}

			if m.exitErr == nil {
				m.exitErr = fmt.Errorf("no %s rotations found for %q", m.kind, m.host)
			}

			return m, tea.Quit
		}

		if m.selected == nil {
			m.selected = m.rows[len(m.rows)-1]
		}

		m.selectNew = false

		if m.needsConfirmedFallback() {
			return m, m.load(RotationQuery{Count: 1, ConfirmedOnly: true})
		}

	case plaintextReady:
		m.decrypting = false

		if msg.err != nil {
			m.notice = viewWarning.Styled("Decrypt failed: " + terminalText(msg.err.Error()))
		} else if msg.copy {
			return m, m.copy(msg.value)
		} else {
			m.revealed = &msg.value
		}

	case tea.KeyPressMsg:
		if !m.decrypting {
			return m, m.key(msg.String())
		}
	}

	return m, nil
}

func (m *rotationView) needsConfirmedFallback() bool {
	if m.fallbackChecked {
		return false
	}

	m.fallbackChecked = true

	return len(m.rows) >= 2 && m.rows[0].ID != m.rows[len(m.rows)-1].ID &&
		!slices.ContainsFunc(m.rows, func(row *RotationCandidate) bool { return row.Confirmed })
}

func (m *rotationView) add(record RotationRecord, backend string) {
	index := 0

	for index < len(m.rows) && m.rows[index].ID >= record.ID {
		if m.rows[index].matches(record) {
			m.rows[index].addCopy(backend, record.Confirmed)
			return
		}

		index++
	}

	row := &RotationCandidate{record, []string{backend}}

	if len(m.rows) == 0 || m.selectNew {
		m.selected = row
		m.selectNew = false
	}

	m.rows = slices.Insert(m.rows, index, row)
}

func (m *rotationView) key(key string) tea.Cmd {
	switch key {
	case "q", "ctrl+c", "esc":
		return tea.Quit

	case "up", "down":
		index := m.selection()
		target := index + 1

		if key == "up" {
			target = index - 1
		}

		if target >= 0 && target < len(m.rows) {
			m.selected = m.rows[target]
		} else if target == len(m.rows) && m.pending == 0 && m.hasMore() {
			m.selected = nil
		} else {
			return nil
		}

		m.revealed = nil
		m.notice = ""

		if m.selectNew = m.selected == nil; m.selectNew {
			m.paging = true
			return m.load(RotationQuery{Count: viewPageSize})
		}

	case "enter":
		if revealed := m.revealed; revealed != nil {
			m.revealed = nil
			return m.copy(*revealed)
		}

		if m.selected != nil {
			return m.decrypt(true)
		}

	case "space":
		if m.revealed != nil {
			m.revealed = nil
		} else if m.selected != nil {
			return m.decrypt(false)
		}
	}

	return nil
}

func (m *rotationView) selection() int {
	if m.selected == nil {
		return len(m.rows)
	}

	return slices.Index(m.rows, m.selected)
}

func (m *rotationView) hasMore() bool {
	return slices.ContainsFunc(m.sources, func(source viewSource) bool { return source.cursor.More })
}

func (m *rotationView) copy(value string) tea.Cmd {
	m.notice = viewNotice.Styled("Clipboard request sent")
	return tea.SetClipboard(value)
}

type plaintextReady struct {
	value string
	copy  bool
	err   error
}

func (m *rotationView) decrypt(copy bool) tea.Cmd {
	ciphertext := m.selected.Ciphertext
	m.decrypting = true
	m.notice = ""
	var value string

	// Age plugins may need to prompt through the terminal during decryption.
	return tea.Exec(terminalCall(func() error {
		var err error
		value, err = m.decryptor.Decrypt(ciphertext)
		return err
	}), func(err error) tea.Msg {
		return plaintextReady{value, copy, err}
	})
}

type terminalCall func() error

func (call terminalCall) Run() error     { return call() }
func (terminalCall) SetStdin(io.Reader)  {}
func (terminalCall) SetStdout(io.Writer) {}
func (terminalCall) SetStderr(io.Writer) {}

func (m *rotationView) View() tea.View {
	if m.exitErr != nil {
		return tea.NewView("")
	}

	lines := []string{m.host + " / " + m.kind, ""}
	showPager := len(m.rows) > 0 && (m.paging || (m.pending == 0 && m.hasMore()))
	var notices []string

	if m.pending > 0 && !m.paging {
		notices = append(notices, "Loading rotations…")
	}

	for _, source := range m.sources {
		if source.err != nil {
			notices = append(notices, viewWarning.Styled(source.name+": "+terminalText(source.err.Error())))
		}
	}

	var body []string
	selected := m.selection()
	selectedLine := min(selected, max(0, len(m.rows)-1))

	for i := range m.rows {
		body = append(body, m.rowText(i))
	}

	if showPager {
		marker := "  "
		if selected == len(m.rows) {
			marker = "› "
			selectedLine = len(body)
		}

		label := "more…"
		if m.paging {
			label = "loading…"
		}

		body = append(body, marker+viewMuted.Styled(label))
	}

	space := max(0, m.height-len(lines)-min(len(body), 1))
	var hints []string

	if space >= 2 {
		key := ansi.NewStyle(ansi.AttrBrightBlackForegroundColor, ansi.AttrBold)
		hints = []string{"", key.Styled("↑/↓") + viewMuted.Styled(" navigate  ") +
			key.Styled("enter") + viewMuted.Styled(" copy  ") +
			key.Styled("space") + viewMuted.Styled(" reveal/hide  ") +
			key.Styled("q/esc") + viewMuted.Styled(" quit")}

		space -= len(hints)
	}

	if len(body) > 0 {
		notices = notices[:min(len(notices), max(0, space-1))]
		if len(notices) > 0 {
			notices = append([]string{""}, notices...)
		}
	} else {
		notices = notices[:min(len(notices), space)]
	}

	visible := max(0, m.height-len(lines)-len(notices)-len(hints))
	start := min(max(0, selectedLine-visible+1), max(0, len(body)-visible))
	lines = append(lines, body[start:min(len(body), start+visible)]...)
	lines = append(lines, notices...)
	lines = append(lines, hints...)

	for i, line := range lines {
		lines[i] = ansi.Truncate(line, m.width, "…")
	}

	return tea.NewView(strings.Join(lines, "\n"))
}

func (m *rotationView) rowText(index int) string {
	row := m.rows[index]
	stamp, _ := row.Timestamp()
	timestamp := stamp.Format(time.RFC3339Nano)
	marker := "  "

	if row == m.selected {
		marker = "› "

		if m.revealed != nil {
			passphrase := ansi.NewStyle(ansi.AttrBold).Styled(terminalText(*m.revealed))
			line := marker + timestamp + "  " + passphrase

			if ansi.StringWidth(line) > m.width {
				return passphrase
			}

			return line
		}

		if m.notice != "" {
			return marker + timestamp + "  " + m.notice
		}
	}

	var backends []string

	for _, source := range m.sources {
		if slices.Contains(row.Backends, source.name) {
			backends = append(backends, source.name)
		}
	}

	status := "pending"
	if row.Confirmed {
		status = ansi.NewStyle().ForegroundColor(ansi.Green).Styled("confirmed")
	}

	if (index > 0 && m.rows[index-1].ID == row.ID) || (index+1 < len(m.rows) && m.rows[index+1].ID == row.ID) {
		status += ", " + viewWarning.Styled("conflict")
	}

	return fmt.Sprintf("%s%s  %s  %s", marker, timestamp, status, viewMuted.Styled(strings.Join(backends, "/")))
}

func terminalText(value string) string {
	quoted := strconv.QuoteToGraphic(value)
	return quoted[1 : len(quoted)-1]
}
