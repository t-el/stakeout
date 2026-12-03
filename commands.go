package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"text/tabwriter"

	"github.com/t-el/stakeout/internal/config"
	"github.com/t-el/stakeout/internal/engine"
	"github.com/t-el/stakeout/internal/mcp"
	"github.com/t-el/stakeout/internal/provider"
	"github.com/t-el/stakeout/internal/report"
	"github.com/t-el/stakeout/internal/review"
)

// reportDir loads the config and returns the project root, config, and the
// absolute report directory.
func (c *common) reportDir() (string, *config.Config, string, error) {
	root, _, cfg, err := c.load()
	if err != nil {
		return "", nil, "", err
	}
	return root, cfg, cfg.ReportPath(root), nil
}

func cmdStats(args []string, stdout, stderr io.Writer) error {
	fs, c := newFlags("stats", stderr)
	if err := fs.Parse(args); err != nil {
		return err
	}
	_, _, dir, err := c.reportDir()
	if err != nil {
		return err
	}
	findings, err := report.Load(dir)
	if err != nil {
		return err
	}
	printStats(stdout, report.ComputeStats(findings))
	return nil
}

func printStats(w io.Writer, st report.Stats) {
	fmt.Fprintf(w, "Total findings:  %d\n", st.Total)
	fmt.Fprintf(w, "Open:            %d\n", st.Open)
	fmt.Fprintf(w, "Dismissed:       %d\n", st.Dismissed)
	fmt.Fprintf(w, "Dismissal rate:  %.1f%%\n\n", st.DismissalRate)
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "SEVERITY\tTOTAL\tOPEN\tDISMISSED")
	for _, name := range report.SeverityOrder {
		sc := st.BySeverity[name]
		fmt.Fprintf(tw, "%s\t%d\t%d\t%d\n", name, sc.Total, sc.Open, sc.Dismissed)
	}
	tw.Flush()
}

func cmdDismiss(args []string, stdout, stderr io.Writer) error {
	fs, c := newFlags("dismiss", stderr)
	reason := fs.String("reason", "", "why the finding is dismissed (e.g. false positive)")
	reopen := fs.Bool("reopen", false, "reopen a dismissed finding instead")
	// The id may come before or after the flags.
	var id string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		id, args = args[0], args[1:]
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if id == "" && fs.NArg() > 0 {
		id = fs.Arg(0)
	}
	if id == "" {
		return errors.New("usage: stakeout dismiss <id> [-reason text] [-reopen]")
	}
	_, _, dir, err := c.reportDir()
	if err != nil {
		return err
	}
	var f review.Finding
	if *reopen {
		f, err = report.Reopen(dir, id)
	} else {
		f, err = report.Dismiss(dir, id, *reason)
	}
	if err != nil {
		return err
	}
	verb := "dismissed"
	if *reopen {
		verb = "reopened"
	}
	fmt.Fprintf(stdout, "%s %s  %s  %s\n", verb, f.ID, f.Location(), f.Title)
	return nil
}

// mcpBackend serves stored findings and audits single files on demand.
type mcpBackend struct {
	root string
	cfg  *config.Config
	dir  string
}

func (b *mcpBackend) Findings() ([]review.Finding, error) { return report.Load(b.dir) }

func (b *mcpBackend) Audit(ctx context.Context, rel string) ([]review.Finding, error) {
	if err := b.cfg.ValidateReady(); err != nil {
		return nil, err
	}
	prov, err := provider.New(b.cfg)
	if err != nil {
		return nil, err
	}
	rep, err := report.Open(b.dir)
	if err != nil {
		return nil, err
	}
	defer rep.Close()
	eng, err := engine.New(b.root, b.cfg, prov, rep, nil)
	if err != nil {
		return nil, err
	}
	eng.Version = version
	return eng.AuditFile(ctx, rel)
}

func cmdMCP(args []string, stderr io.Writer) error {
	fs, c := newFlags("mcp", stderr)
	if err := fs.Parse(args); err != nil {
		return err
	}
	root, cfg, dir, err := c.reportDir()
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	srv := &mcp.Server{Backend: &mcpBackend{root: root, cfg: cfg, dir: dir}, Root: root, Version: version}
	return srv.Serve(ctx, os.Stdin, os.Stdout)
}
