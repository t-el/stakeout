// Package tui implements the interactive menu for configuring and running
// stakeout.
package tui

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/spinner"
	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/t-el/stakeout/internal/config"
	"github.com/t-el/stakeout/internal/engine"
	"github.com/t-el/stakeout/internal/filter"
	"github.com/t-el/stakeout/internal/provider"
	"github.com/t-el/stakeout/internal/report"
	"github.com/t-el/stakeout/internal/review"
)

type screen int

const (
	scrMenu screen = iota
	scrFindings
	scrList
	scrChoice
	scrInput
	scrSettings
)

type inputTarget int

const (
	inModel inputTarget = iota
	inAPIKey
	inBaseURL
	inListAdd
	inSetting
)

// Menu entries, in display order.
const (
	miToggle = iota
	miFindings
	miExtensions
	miExcludes
	miProvider
	miModel
	miAPIKey
	miBaseURL
	miSettings
	miSave
	miQuit
	miCount
)

const (
	maxActivity = 500
)

var (
	titleStyle = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("15")).Background(lipgloss.Color("63")).Padding(0, 1)
	dimStyle   = lipgloss.NewStyle().Foreground(lipgloss.Color("8"))
	okStyle    = lipgloss.NewStyle().Foreground(lipgloss.Color("10"))
	errStyle   = lipgloss.NewStyle().Foreground(lipgloss.Color("9"))
	warnStyle  = lipgloss.NewStyle().Foreground(lipgloss.Color("11"))
	selStyle   = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("14"))
	headStyle  = lipgloss.NewStyle().Bold(true)
)

type engineMsg engine.Event
type stoppedMsg struct{}

type activityLine struct {
	at   time.Time
	text string
}

type model struct {
	root, cfgPath string
	cfg           *config.Config
	w, h          int
	scr           screen
	cursor        int
	dirty         bool
	confirmQuit   bool
	status        string
	statusErr     bool

	watching, stopping bool
	cancel             context.CancelFunc
	events             chan engine.Event
	reviewing          map[string]struct{}
	spin               spinner.Model
	findings           []review.Finding
	activity           []activityLine

	fcursor    int // selected row in the findings view (newest first)
	listIsExt  bool
	listCursor int
	input      textinput.Model
	inTarget   inputTarget
	inBack     screen
	inError    string
	settingIdx int
	choiceIdx  int
}

// Run starts the interactive UI and blocks until the user quits.
func Run(root, cfgPath string, cfg *config.Config) error {
	in := textinput.New()
	in.CharLimit = 512
	sp := spinner.New(spinner.WithSpinner(spinner.Dot))
	sp.Style = selStyle
	m := &model{
		root: root, cfgPath: cfgPath, cfg: cfg, input: in, spin: sp,
		reviewing: map[string]struct{}{}, w: 80, h: 24,
	}
	m.reload()
	_, err := tea.NewProgram(m, tea.WithAltScreen()).Run()
	if m.cancel != nil {
		m.cancel()
	}
	return err
}

func (m *model) Init() tea.Cmd { return nil }

func (m *model) setStatus(msg string, isErr bool) { m.status, m.statusErr = msg, isErr }

func (m *model) touch() {
	m.dirty = true
	m.confirmQuit = false
	if m.watching {
		m.setStatus("changed; stop and start watching to apply", false)
	}
}

// ---- watcher control ----

func waitEvent(ch <-chan engine.Event) tea.Cmd {
	return func() tea.Msg {
		ev, ok := <-ch
		if !ok {
			return stoppedMsg{}
		}
		return engineMsg(ev)
	}
}

func (m *model) start() tea.Cmd {
	if m.watching {
		return nil
	}
	if err := m.cfg.ValidateReady(); err != nil {
		m.setStatus(err.Error(), true)
		return nil
	}
	prov, err := provider.New(m.cfg)
	if err != nil {
		m.setStatus(err.Error(), true)
		return nil
	}
	rep, err := report.Open(m.cfg.ReportPath(m.root))
	if err != nil {
		m.setStatus("report: "+err.Error(), true)
		return nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	ch := make(chan engine.Event, 256)
	sink := func(ev engine.Event) {
		select {
		case ch <- ev:
		case <-ctx.Done():
		}
	}
	eng, err := engine.New(m.root, m.cfg, prov, rep, sink)
	if err != nil {
		cancel()
		rep.Close()
		m.setStatus(err.Error(), true)
		return nil
	}
	go func() {
		defer close(ch)
		defer rep.Close()
		if err := eng.Watch(ctx); err != nil {
			sink(engine.Event{Kind: engine.EventError, Message: err.Error()})
		}
	}()
	m.cancel, m.events, m.watching, m.stopping = cancel, ch, true, false
	m.setStatus(fmt.Sprintf("watching with %s / %s", prov.Name(), prov.Model()), false)
	return tea.Batch(waitEvent(ch), m.spin.Tick)
}

func (m *model) stop() {
	if !m.watching || m.stopping {
		return
	}
	m.stopping = true
	m.cancel()
	m.setStatus("stopping…", false)
}

// ---- update ----

func (m *model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.w, m.h = msg.Width, msg.Height
		m.input.Width = max(m.w-8, 20)
		return m, nil
	case spinner.TickMsg:
		if !m.watching {
			return m, nil
		}
		var cmd tea.Cmd
		m.spin, cmd = m.spin.Update(msg)
		return m, cmd
	case engineMsg:
		m.onEvent(engine.Event(msg))
		return m, waitEvent(m.events)
	case stoppedMsg:
		m.watching, m.stopping, m.cancel = false, false, nil
		m.reviewing = map[string]struct{}{}
		m.setStatus("watcher stopped", false)
		m.log(dimStyle.Render("· watcher stopped"))
		return m, nil
	case tea.KeyMsg:
		if msg.String() == "ctrl+c" {
			if m.cancel != nil {
				m.cancel()
			}
			return m, tea.Quit
		}
		switch m.scr {
		case scrMenu:
			return m.updateMenu(msg)
		case scrFindings:
			return m.updateFindings(msg)
		case scrList:
			return m.updateList(msg)
		case scrChoice:
			return m.updateChoice(msg)
		case scrInput:
			return m.updateInput(msg)
		case scrSettings:
			return m.updateSettings(msg)
		}
	}
	return m, nil
}

func (m *model) log(text string) {
	m.activity = append(m.activity, activityLine{time.Now(), text})
	if len(m.activity) > maxActivity {
		m.activity = m.activity[len(m.activity)-maxActivity:]
	}
}

func (m *model) onEvent(ev engine.Event) {
	switch ev.Kind {
	case engine.EventInfo:
		m.log(dimStyle.Render("· " + joinFile(ev.File, ev.Message)))
	case engine.EventReviewing:
		m.reviewing[ev.File] = struct{}{}
		m.log(dimStyle.Render("… reviewing " + ev.File))
	case engine.EventReviewed:
		delete(m.reviewing, ev.File)
		txt := fmt.Sprintf("✓ %s (%d new)", ev.File, ev.Count)
		if ev.Count == 0 {
			m.log(dimStyle.Render(txt))
		} else {
			m.log(okStyle.Render(txt))
		}
	case engine.EventFinding:
		f := ev.Finding
		m.reload()
		m.log(report.Badge(f.Severity) + " " + f.Title + " " + dimStyle.Render(f.Location()))
	case engine.EventError:
		delete(m.reviewing, ev.File)
		m.log(errStyle.Render("! " + joinFile(ev.File, ev.Message)))
	}
}

func joinFile(file, msg string) string {
	if file == "" {
		return msg
	}
	return file + ": " + msg
}

func moveCursor(key string, cur, n int) int {
	switch key {
	case "up", "k":
		return (cur + n - 1) % n
	case "down", "j":
		return (cur + 1) % n
	case "home", "g":
		return 0
	case "end", "G":
		return n - 1
	}
	return cur
}

func (m *model) updateMenu(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	key := msg.String()
	if key != "q" && !(key == "enter" && m.cursor == miQuit) {
		m.confirmQuit = false
	}
	m.cursor = moveCursor(key, m.cursor, miCount)
	switch key {
	case "q":
		return m.quit()
	case "s":
		m.save()
	case "enter", " ":
		switch m.cursor {
		case miToggle:
			if m.watching {
				m.stop()
				return m, nil
			}
			return m, m.start()
		case miFindings:
			m.reload()
			m.scr, m.fcursor = scrFindings, 0
		case miExtensions, miExcludes:
			m.scr, m.listIsExt, m.listCursor = scrList, m.cursor == miExtensions, 0
		case miProvider:
			m.scr, m.choiceIdx = scrChoice, 0
			for i, p := range config.Providers {
				if p == m.cfg.Provider {
					m.choiceIdx = i
				}
			}
		case miModel:
			return m, m.openInput(inModel, m.cfg.Model, scrMenu)
		case miAPIKey:
			return m, m.openInput(inAPIKey, m.cfg.APIKey, scrMenu)
		case miBaseURL:
			return m, m.openInput(inBaseURL, m.cfg.BaseURL, scrMenu)
		case miSettings:
			m.scr, m.settingIdx = scrSettings, 0
		case miSave:
			m.save()
		case miQuit:
			return m.quit()
		}
	}
	return m, nil
}

func (m *model) quit() (tea.Model, tea.Cmd) {
	if m.dirty && !m.confirmQuit {
		m.confirmQuit = true
		m.setStatus("unsaved changes: press s to save, or quit again to discard", true)
		return m, nil
	}
	if m.cancel != nil {
		m.cancel()
	}
	return m, tea.Quit
}

func (m *model) save() {
	if err := m.cfg.Save(m.cfgPath); err != nil {
		m.setStatus("save failed: "+err.Error(), true)
		return
	}
	m.dirty, m.confirmQuit = false, false
	m.setStatus("saved "+m.cfgPath, false)
}

// reload re-reads the findings (with dismissals) from the report directory.
func (m *model) reload() {
	findings, err := report.Load(m.cfg.ReportPath(m.root))
	if err != nil {
		m.setStatus("loading findings: "+err.Error(), true)
		return
	}
	m.findings = findings
	m.fcursor = min(m.fcursor, max(len(findings)-1, 0))
}

// selected returns the finding under the cursor (the view lists newest first).
func (m *model) selected() (review.Finding, bool) {
	if m.fcursor < 0 || m.fcursor >= len(m.findings) {
		return review.Finding{}, false
	}
	return m.findings[len(m.findings)-1-m.fcursor], true
}

func (m *model) updateFindings(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	key := msg.String()
	switch key {
	case "esc", "q", "backspace":
		m.scr = scrMenu
	case "d":
		m.toggleDismiss()
	case "pgup":
		m.fcursor = max(m.fcursor-10, 0)
	case "pgdown":
		m.fcursor = min(m.fcursor+10, max(len(m.findings)-1, 0))
	default:
		if len(m.findings) > 0 {
			m.fcursor = moveCursor(key, m.fcursor, len(m.findings))
		}
	}
	return m, nil
}

// toggleDismiss dismisses the selected finding, or reopens it if dismissed.
func (m *model) toggleDismiss() {
	f, ok := m.selected()
	if !ok {
		return
	}
	dir := m.cfg.ReportPath(m.root)
	var err error
	if f.Status == review.StatusDismissed {
		_, err = report.Reopen(dir, f.ID)
	} else {
		_, err = report.Dismiss(dir, f.ID, "dismissed in TUI")
	}
	if err != nil {
		m.setStatus(err.Error(), true)
		return
	}
	m.reload()
	if f.Status == review.StatusDismissed {
		m.setStatus("reopened "+f.ID, false)
	} else {
		m.setStatus("dismissed "+f.ID, false)
	}
}

func (m *model) list() *[]string {
	if m.listIsExt {
		return &m.cfg.Extensions
	}
	return &m.cfg.Exclude
}

func (m *model) updateList(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	items := m.list()
	key := msg.String()
	if len(*items) > 0 {
		m.listCursor = moveCursor(key, m.listCursor, len(*items))
	}
	switch key {
	case "esc", "q", "backspace":
		m.scr = scrMenu
	case "a", "n":
		return m, m.openInput(inListAdd, "", scrList)
	case "d", "x", "delete":
		if len(*items) > 1 || !m.listIsExt && len(*items) > 0 {
			*items = append((*items)[:m.listCursor], (*items)[m.listCursor+1:]...)
			m.listCursor = min(m.listCursor, max(len(*items)-1, 0))
			m.touch()
		} else if m.listIsExt {
			m.setStatus("at least one extension is required", true)
		}
	case "r":
		if m.listIsExt {
			m.cfg.Extensions = config.DefaultExtensions()
		} else {
			m.cfg.Exclude = config.DefaultExcludes()
		}
		m.listCursor = 0
		m.touch()
	}
	return m, nil
}

func (m *model) updateChoice(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	key := msg.String()
	m.choiceIdx = moveCursor(key, m.choiceIdx, len(config.Providers))
	switch key {
	case "esc", "q", "backspace":
		m.scr = scrMenu
	case "enter", " ":
		p := config.Providers[m.choiceIdx]
		if p != m.cfg.Provider {
			m.cfg.Provider, m.cfg.BaseURL = p, ""
			m.touch()
			m.setStatus(fmt.Sprintf("provider set to %s; confirm model and api_key", p), false)
		}
		m.scr = scrMenu
	}
	return m, nil
}

func (m *model) openInput(t inputTarget, value string, back screen) tea.Cmd {
	m.inTarget, m.inBack, m.inError = t, back, ""
	if t == inAPIKey {
		m.input.EchoMode = textinput.EchoPassword
		m.input.EchoCharacter = '•'
		m.input.CharLimit = 2048
	} else {
		m.input.EchoMode = textinput.EchoNormal
		m.input.CharLimit = 512
	}
	m.input.SetValue(value)
	m.input.CursorEnd()
	m.scr = scrInput
	return m.input.Focus()
}

func (m *model) updateInput(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "esc":
		m.input.Blur()
		m.scr = m.inBack
		return m, nil
	case "enter":
		if err := m.applyInput(strings.TrimSpace(m.input.Value())); err != nil {
			m.inError = err.Error()
			return m, nil
		}
		m.input.Blur()
		m.scr = m.inBack
		return m, nil
	}
	var cmd tea.Cmd
	m.input, cmd = m.input.Update(msg)
	return m, cmd
}

func (m *model) applyInput(v string) error {
	switch m.inTarget {
	case inModel:
		if v == "" {
			return fmt.Errorf("model must not be empty")
		}
		m.cfg.Model = v
	case inAPIKey:
		m.cfg.APIKey = v
	case inBaseURL:
		if v != "" && !strings.HasPrefix(v, "http://") && !strings.HasPrefix(v, "https://") {
			return fmt.Errorf("URL must start with http:// or https://")
		}
		m.cfg.BaseURL = v
	case inListAdd:
		if err := filter.ValidatePattern(v); err != nil {
			return err
		}
		items := m.list()
		for _, it := range *items {
			if it == v {
				return fmt.Errorf("%q is already listed", v)
			}
		}
		*items = append(*items, v)
		m.listCursor = len(*items) - 1
	case inSetting:
		if err := m.setSetting(m.settingIdx, v); err != nil {
			return err
		}
	}
	m.touch()
	return nil
}

// ---- settings ----

type setting struct {
	label string
	get   func(*config.Config) string
	set   func(*config.Config, string) error
}

func intSetting(label string, min int, field func(*config.Config) *int) setting {
	return setting{
		label: label,
		get:   func(c *config.Config) string { return strconv.Itoa(*field(c)) },
		set: func(c *config.Config, v string) error {
			n, err := strconv.Atoi(v)
			if err != nil || n < min {
				return fmt.Errorf("enter a whole number >= %d", min)
			}
			*field(c) = n
			return nil
		},
	}
}

var settings = []setting{
	{
		label: "Severity threshold",
		get:   func(c *config.Config) string { return c.MinSeverity },
	},
	intSetting("Debounce (ms)", 0, func(c *config.Config) *int { return &c.DebounceMS }),
	intSetting("Max file size (KB)", 1, func(c *config.Config) *int { return &c.MaxFileSizeKB }),
	intSetting("Concurrent reviews", 1, func(c *config.Config) *int { return &c.Concurrency }),
	intSetting("Requests per minute", 1, func(c *config.Config) *int { return &c.RequestsPerMinute }),
	{
		label: "Report directory",
		get:   func(c *config.Config) string { return c.ReportDir },
		set: func(c *config.Config, v string) error {
			if v == "" {
				return fmt.Errorf("report directory must not be empty")
			}
			c.ReportDir = v
			return nil
		},
	},
}

var severityOrder = []string{"info", "low", "medium", "high", "critical"}

func (m *model) setSetting(i int, v string) error {
	return settings[i].set(m.cfg, v)
}

func (m *model) cycleSeverity(delta int) {
	cur := 0
	for i, s := range severityOrder {
		if s == m.cfg.MinSeverity {
			cur = i
		}
	}
	m.cfg.MinSeverity = severityOrder[(cur+delta+len(severityOrder))%len(severityOrder)]
	m.touch()
}

func (m *model) updateSettings(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	key := msg.String()
	m.settingIdx = moveCursor(key, m.settingIdx, len(settings))
	switch key {
	case "esc", "q", "backspace":
		m.scr = scrMenu
	case "left", "h":
		if m.settingIdx == 0 {
			m.cycleSeverity(-1)
		}
	case "right", "l":
		if m.settingIdx == 0 {
			m.cycleSeverity(1)
		}
	case "enter", " ":
		if m.settingIdx == 0 {
			m.cycleSeverity(1)
			return m, nil
		}
		return m, m.openInput(inSetting, settings[m.settingIdx].get(m.cfg), scrSettings)
	}
	return m, nil
}

// ---- view ----

func (m *model) header() string {
	state := dimStyle.Render("○ idle")
	switch {
	case m.stopping:
		state = warnStyle.Render("◌ stopping")
	case m.watching && len(m.reviewing) > 0:
		state = okStyle.Render(m.spin.View() + fmt.Sprintf("watching · reviewing %d", len(m.reviewing)))
	case m.watching:
		state = okStyle.Render("● watching")
	}
	cfg := m.cfgPath
	if m.dirty {
		cfg += " *"
	}
	left := titleStyle.Render("stakeout") + " " + dimStyle.Render("security auditor")
	gap := max(m.w-lipgloss.Width(left)-lipgloss.Width(state)-1, 1)
	return left + strings.Repeat(" ", gap) + state + "\n" + dimStyle.Render(truncate(m.root+"  ·  "+cfg, m.w-1)) + "\n"
}

func (m *model) statusLine() string {
	switch {
	case m.status == "":
		return ""
	case m.statusErr:
		return errStyle.Render(truncate(m.status, m.w-1))
	}
	return okStyle.Render(truncate(m.status, m.w-1))
}

func (m *model) View() string {
	var b strings.Builder
	b.WriteString(m.header())
	b.WriteString("\n")
	var help string
	switch m.scr {
	case scrMenu:
		help = m.viewMenu(&b)
		b.WriteString(m.viewActivity(strings.Count(b.String(), "\n")))
	case scrFindings:
		help = m.viewFindings(&b)
	case scrList:
		help = m.viewList(&b)
	case scrChoice:
		b.WriteString(headStyle.Render("Provider") + "\n\n")
		for i, p := range config.Providers {
			mark := " "
			if p == m.cfg.Provider {
				mark = "●"
			}
			b.WriteString(menuLine(i == m.choiceIdx, fmt.Sprintf("%s %-10s %s", mark, p, dimStyle.Render(providerNote(p)))) + "\n")
		}
		help = "↑/↓ move · enter choose · esc back"
	case scrInput:
		help = m.viewInput(&b)
	case scrSettings:
		b.WriteString(headStyle.Render("Settings") + "\n\n")
		for i, s := range settings {
			b.WriteString(menuLine(i == m.settingIdx, fmt.Sprintf("%-22s %s", s.label, selStyle.Render(s.get(m.cfg)))) + "\n")
		}
		help = "↑/↓ move · enter edit (severity: ←/→ or enter cycles) · esc back"
	}
	b.WriteString("\n" + m.statusLine() + "\n" + dimStyle.Render(truncate(help, m.w-1)))
	return b.String()
}

func providerNote(p string) string {
	switch p {
	case config.Anthropic:
		return "Claude · ANTHROPIC_API_KEY"
	case config.XAI:
		return "Grok · XAI_API_KEY"
	case config.OpenAI:
		return "ChatGPT · OPENAI_API_KEY"
	}
	return "Ollama / any OpenAI-compatible server"
}

func menuLine(selected bool, text string) string {
	if selected {
		return selStyle.Render("▸ ") + selStyle.Render(text)
	}
	return "  " + text
}

func (m *model) viewMenu(b *strings.Builder) string {
	base := m.cfg.BaseURL
	if base == "" {
		base = config.DefaultBaseURL(m.cfg.Provider) + " (default)"
	}
	toggle := "Start watching"
	if m.watching {
		toggle = "Stop watching"
	}
	rows := [miCount]string{
		miToggle:     toggle,
		miFindings:   fmt.Sprintf("View findings (%d)", len(m.findings)),
		miExtensions: fmt.Sprintf("Watched extensions   %s", dimStyle.Render(fmt.Sprintf("%d entries", len(m.cfg.Extensions)))),
		miExcludes:   fmt.Sprintf("Excludes             %s", dimStyle.Render(fmt.Sprintf("%d patterns", len(m.cfg.Exclude)))),
		miProvider:   fmt.Sprintf("Provider             %s", selStyle.Render(m.cfg.Provider)),
		miModel:      fmt.Sprintf("Model                %s", renderOrUnset(m.cfg.Model)),
		miAPIKey:     fmt.Sprintf("API key              %s", m.apiKeyStatus()),
		miBaseURL:    fmt.Sprintf("API base URL         %s", dimStyle.Render(truncate(base, max(m.w-30, 10)))),
		miSettings:   fmt.Sprintf("Settings             %s", dimStyle.Render("severity "+m.cfg.MinSeverity+", debounce, limits, report dir")),
		miSave:       "Save config",
		miQuit:       "Quit",
	}
	for i, r := range rows {
		b.WriteString(menuLine(i == m.cursor, r) + "\n")
	}
	return "↑/↓ move · enter select · s save · q quit"
}

func (m *model) viewActivity(used int) string {
	rows := m.h - used - 4
	if rows < 3 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n" + headStyle.Render("Activity") + "\n")
	lines := m.activity
	if len(lines) > rows-2 {
		lines = lines[len(lines)-(rows-2):]
	}
	if len(lines) == 0 {
		b.WriteString(dimStyle.Render("  nothing yet — start watching and edit a file") + "\n")
	}
	for _, l := range lines {
		b.WriteString(dimStyle.Render(l.at.Format("15:04:05")) + " " + truncate(l.text, m.w-10) + "\n")
	}
	return b.String()
}

func (m *model) viewList(b *strings.Builder) string {
	title, hint := "Excludes", "Patterns without a slash match any file or directory name; with a slash they are relative to the root and support **."
	if m.listIsExt {
		title, hint = "Watched extensions", "Entries starting with . are extensions (.go); anything else is a file-name glob (Dockerfile, *.tf)."
	}
	b.WriteString(headStyle.Render(title) + "\n" + dimStyle.Render(truncate(hint, m.w-1)) + "\n\n")
	items := *m.list()
	rows := max(m.h-12, 5)
	start := 0
	if m.listCursor >= rows {
		start = m.listCursor - rows + 1
	}
	for i := start; i < len(items) && i < start+rows; i++ {
		b.WriteString(menuLine(i == m.listCursor, items[i]) + "\n")
	}
	if len(items) == 0 {
		b.WriteString(dimStyle.Render("  (empty)") + "\n")
	}
	return "↑/↓ move · a add · d delete · r reset to defaults · esc back"
}

func (m *model) viewInput(b *strings.Builder) string {
	label := map[inputTarget]string{
		inModel:   "Model name (required; use the id your provider documents)",
		inAPIKey:  "API key (required except for local; input is masked and never printed)",
		inBaseURL: "API base URL (empty = provider default; e.g. http://localhost:11434/v1 for Ollama)",
		inListAdd: "New entry",
	}[m.inTarget]
	if m.inTarget == inSetting {
		label = settings[m.settingIdx].label
	}
	b.WriteString(headStyle.Render(label) + "\n\n" + m.input.View() + "\n")
	if m.inError != "" {
		b.WriteString("\n" + errStyle.Render(m.inError) + "\n")
	}
	return "enter confirm · esc cancel"
}

func (m *model) viewFindings(b *strings.Builder) string {
	st := report.ComputeStats(m.findings)
	b.WriteString(headStyle.Render(fmt.Sprintf("Findings (%d)", st.Total)) +
		dimStyle.Render(fmt.Sprintf("  ·  open %d  ·  dismissed %d  ·  dismissal rate %.1f%%", st.Open, st.Dismissed, st.DismissalRate)) + "\n")
	if len(m.findings) == 0 {
		b.WriteString(dimStyle.Render("No findings yet.") + "\n")
		return "esc back"
	}
	avail := max(m.h-9, 6)
	rows := min(len(m.findings), max(3, avail/3))
	start := 0
	if m.fcursor >= rows {
		start = m.fcursor - rows + 1
	}
	for i := start; i < start+rows && i < len(m.findings); i++ {
		f := m.findings[len(m.findings)-1-i]
		tag := ""
		if f.Status == review.StatusDismissed {
			tag = dimStyle.Render(" [dismissed]")
		}
		b.WriteString(menuLine(i == m.fcursor, truncate(report.Badge(f.Severity)+" "+f.Title+" "+dimStyle.Render(f.Location()), m.w-18)+tag) + "\n")
	}
	b.WriteString("\n")
	if f, ok := m.selected(); ok {
		detail := strings.Split(strings.TrimRight(report.Terminal(f, m.w-2), "\n"), "\n")
		if f.Status == review.StatusDismissed && f.DismissReason != "" {
			detail = append(detail, "  "+dimStyle.Render("dismissed: "+f.DismissReason))
		}
		if limit := avail - rows; len(detail) > limit && limit > 0 {
			detail = append(detail[:limit-1], dimStyle.Render("  …"))
		}
		b.WriteString(strings.Join(detail, "\n") + "\n")
	}
	return "↑/↓ select · d dismiss/reopen · pgup/pgdn · esc back"
}

func renderOrUnset(v string) string {
	if strings.TrimSpace(v) == "" {
		return warnStyle.Render("not set")
	}
	return selStyle.Render(v)
}

func (m *model) apiKeyStatus() string {
	if strings.TrimSpace(m.cfg.APIKey) != "" {
		return selStyle.Render("set")
	}
	if name := config.EnvKeyName(m.cfg.Provider); name != "" && m.cfg.ResolveAPIKey() != "" {
		return dimStyle.Render("from " + name)
	}
	if m.cfg.Provider == config.Local {
		return dimStyle.Render("optional for local")
	}
	return warnStyle.Render("not set")
}

func truncate(s string, w int) string {
	if w <= 1 || lipgloss.Width(s) <= w {
		return s
	}
	r := []rune(s)
	for len(r) > 0 && lipgloss.Width(string(r)) > w-1 {
		r = r[:len(r)-1]
	}
	return string(r) + "…"
}
