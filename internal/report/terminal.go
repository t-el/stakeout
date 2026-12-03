package report

import (
	"strings"

	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"

	"github.com/t-el/stakeout/internal/review"
)

// SeverityStyle returns the Lip Gloss style used to color a severity.
func SeverityStyle(s review.Severity) lipgloss.Style {
	base := lipgloss.NewStyle().Bold(true)
	switch s {
	case review.Critical:
		return base.Foreground(lipgloss.Color("15")).Background(lipgloss.Color("160"))
	case review.High:
		return base.Foreground(lipgloss.Color("9"))
	case review.Medium:
		return base.Foreground(lipgloss.Color("11"))
	case review.Low:
		return base.Foreground(lipgloss.Color("12"))
	}
	return base.Foreground(lipgloss.Color("8"))
}

// Badge renders a colored "[SEVERITY]" tag.
func Badge(s review.Severity) string {
	return SeverityStyle(s).Render(" " + strings.ToUpper(s.String()) + " ")
}

var (
	dim  = lipgloss.NewStyle().Foreground(lipgloss.Color("8"))
	bold = lipgloss.NewStyle().Bold(true)
)

// Terminal renders a finding for terminal output, wrapped to width columns
// (0 disables wrapping).
func Terminal(f review.Finding, width int) string {
	var b strings.Builder
	b.WriteString(Badge(f.Severity) + " " + bold.Render(oneLine(f.Title)) + "\n")
	loc := f.Location()
	if f.CWE != "" {
		loc += "  " + f.CWE
	}
	b.WriteString("  " + dim.Render(loc+"  id:"+f.ID) + "\n")
	wrap := func(s string) string {
		if width > 6 {
			return ansi.Wrap(s, width-4, "")
		}
		return s
	}
	if f.Description != "" {
		b.WriteString(indent(wrap(f.Description)) + "\n")
	}
	if f.Evidence != "" {
		b.WriteString(indent(dim.Render(wrap("Evidence: "+oneLine(f.Evidence)))) + "\n")
	}
	if f.Fix != "" {
		b.WriteString(indent(wrap("Fix: "+f.Fix)) + "\n")
	}
	return b.String()
}

func indent(s string) string {
	lines := strings.Split(s, "\n")
	for i := range lines {
		lines[i] = "  " + lines[i]
	}
	return strings.Join(lines, "\n")
}
