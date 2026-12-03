// Command stakeout watches a codebase and has an LLM review every change for
// security weaknesses.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/charmbracelet/lipgloss"

	"github.com/t-el/stakeout/internal/config"
	"github.com/t-el/stakeout/internal/engine"
	"github.com/t-el/stakeout/internal/provider"
	"github.com/t-el/stakeout/internal/report"
	"github.com/t-el/stakeout/internal/tui"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

const usage = `stakeout - an LLM security auditor that watches your codebase

Usage:
  stakeout [flags]            open the interactive menu (same as "stakeout tui")
  stakeout tui [flags]        open the interactive menu
  stakeout run [flags]        watch the tree and report findings until interrupted
  stakeout scan [flags]       review the whole tree once; exit 1 if findings are at or above the threshold
  stakeout init [flags]       write a starter config file
  stakeout stats [flags]      show finding counts, dismissal rate, and severity breakdown
  stakeout dismiss <id> [-reason text] [-reopen] [flags]
                              dismiss (or reopen) a finding by id
  stakeout mcp [flags]        serve findings to MCP clients over stdio (read-only)
  stakeout version

Common flags (tui, run, scan, stats, dismiss, mcp):
  -C dir          project root (default ".")
  -c file         config file (default: <root>/.stakeout.yaml, then the user config dir)
  -provider name  override provider: anthropic, xai, openai, local
  -model name     override model
  -base-url url   override API base URL

Run "stakeout <command> -h" for command flags.
`

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	cmd := "tui"
	if len(args) > 0 && len(args[0]) > 0 && args[0][0] != '-' {
		cmd, args = args[0], args[1:]
	}
	var err error
	switch cmd {
	case "tui":
		err = cmdTUI(args, stderr)
	case "run":
		err = cmdRun(args, stdout, stderr)
	case "scan":
		return cmdScan(args, stdout, stderr)
	case "init":
		err = cmdInit(args, stdout, stderr)
	case "stats":
		err = cmdStats(args, stdout, stderr)
	case "dismiss":
		err = cmdDismiss(args, stdout, stderr)
	case "mcp":
		err = cmdMCP(args, stderr)
	case "version":
		fmt.Fprintln(stdout, "stakeout", version)
	case "help":
		fmt.Fprint(stdout, usage)
	default:
		fmt.Fprintf(stderr, "stakeout: unknown command %q\n\n%s", cmd, usage)
		return 2
	}
	return exitCode(err, stderr)
}

func exitCode(err error, stderr io.Writer) int {
	switch {
	case err == nil:
		return 0
	case errors.Is(err, flag.ErrHelp):
		return 0
	default:
		fmt.Fprintln(stderr, "stakeout:", err)
		return 2
	}
}

type common struct {
	root, cfgFile, provider, model, baseURL string
}

func (c *common) register(fs *flag.FlagSet) {
	fs.StringVar(&c.root, "C", ".", "project root")
	fs.StringVar(&c.cfgFile, "c", "", "config file")
	fs.StringVar(&c.provider, "provider", "", "override provider")
	fs.StringVar(&c.model, "model", "", "override model")
	fs.StringVar(&c.baseURL, "base-url", "", "override API base URL")
}

// load resolves the root and configuration, applying flag overrides.
func (c *common) load() (root, cfgPath string, cfg *config.Config, err error) {
	if root, err = filepath.Abs(c.root); err != nil {
		return
	}
	if fi, statErr := os.Stat(root); statErr != nil || !fi.IsDir() {
		err = fmt.Errorf("project root %q is not a directory", c.root)
		return
	}
	if cfg, cfgPath, err = config.Resolve(root, c.cfgFile); err != nil {
		return
	}
	if c.provider != "" && c.provider != cfg.Provider {
		cfg.Provider = c.provider
		if c.baseURL == "" {
			cfg.BaseURL = ""
		}
	}
	if c.model != "" {
		cfg.Model = c.model
	}
	if c.baseURL != "" {
		cfg.BaseURL = c.baseURL
	}
	if err = cfg.Validate(); err != nil {
		return
	}
	return
}

func (c *common) loadReady() (root, cfgPath string, cfg *config.Config, err error) {
	root, cfgPath, cfg, err = c.load()
	if err != nil {
		return
	}
	err = cfg.ValidateReady()
	return
}

func newFlags(name string, stderr io.Writer) (*flag.FlagSet, *common) {
	fs := flag.NewFlagSet("stakeout "+name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	c := &common{}
	c.register(fs)
	return fs, c
}

func cmdTUI(args []string, stderr io.Writer) error {
	fs, c := newFlags("tui", stderr)
	if err := fs.Parse(args); err != nil {
		return err
	}
	root, cfgPath, cfg, err := c.load()
	if err != nil {
		return err
	}
	return tui.Run(root, cfgPath, cfg)
}

var (
	dim    = lipgloss.NewStyle().Foreground(lipgloss.Color("8"))
	errTxt = lipgloss.NewStyle().Foreground(lipgloss.Color("9"))
)

// printer renders engine events as plain terminal lines.
func printer(stdout, stderr io.Writer) engine.Sink {
	return func(ev engine.Event) {
		switch ev.Kind {
		case engine.EventInfo:
			fmt.Fprintln(stderr, dim.Render("· "+prefixed(ev)))
		case engine.EventReviewing:
			fmt.Fprintln(stderr, dim.Render("… reviewing "+ev.File))
		case engine.EventReviewed:
			fmt.Fprintln(stderr, dim.Render(fmt.Sprintf("✓ %s (%d new)", ev.File, ev.Count)))
		case engine.EventFinding:
			fmt.Fprint(stdout, report.Terminal(ev.Finding, 100)+"\n")
		case engine.EventError:
			fmt.Fprintln(stderr, errTxt.Render("! "+prefixed(ev)))
		}
	}
}

func prefixed(ev engine.Event) string {
	if ev.File == "" {
		return ev.Message
	}
	return ev.File + ": " + ev.Message
}

// setup builds the provider, report writer, and engine shared by run and scan.
func setup(c *common, stderr io.Writer, sink engine.Sink, needProvider bool) (*engine.Engine, func(), error) {
	var (
		root string
		cfg  *config.Config
		err  error
	)
	if needProvider {
		root, _, cfg, err = c.loadReady()
	} else {
		root, _, cfg, err = c.load()
	}
	if err != nil {
		return nil, nil, err
	}
	var prov provider.Provider
	if needProvider {
		if prov, err = provider.New(cfg); err != nil {
			return nil, nil, err
		}
	}
	var rep *report.Writer
	if needProvider {
		if rep, err = report.Open(cfg.ReportPath(root)); err != nil {
			return nil, nil, err
		}
	}
	closeFn := func() {
		if rep != nil {
			rep.Close()
		}
	}
	eng, err := engine.New(root, cfg, prov, rep, sink)
	if err != nil {
		closeFn()
		return nil, nil, err
	}
	eng.Version = version
	fmt.Fprintf(stderr, "%s\n", dim.Render(fmt.Sprintf("stakeout %s · %s · reports in %s", version, describe(prov), cfg.ReportPath(root))))
	return eng, closeFn, nil
}

func describe(p provider.Provider) string {
	if p == nil {
		return "dry run"
	}
	return p.Name() + "/" + p.Model()
}

func cmdRun(args []string, stdout, stderr io.Writer) error {
	fs, c := newFlags("run", stderr)
	if err := fs.Parse(args); err != nil {
		return err
	}
	eng, closeFn, err := setup(c, stderr, printer(stdout, stderr), true)
	if err != nil {
		return err
	}
	defer closeFn()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return eng.Watch(ctx)
}

// cmdScan returns 0 when clean, 1 when findings at or above the threshold
// exist, and 2 on errors (including failed file reviews).
func cmdScan(args []string, stdout, stderr io.Writer) int {
	fs, c := newFlags("scan", stderr)
	dry := fs.Bool("dry-run", false, "list the files that would be reviewed and exit")
	if err := fs.Parse(args); err != nil {
		return exitCode(err, stderr)
	}
	eng, closeFn, err := setup(c, stderr, printer(io.Discard, stderr), !*dry)
	if err != nil {
		return exitCode(err, stderr)
	}
	defer closeFn()
	if *dry {
		files, err := eng.Files()
		for _, f := range files {
			fmt.Fprintln(stdout, f)
		}
		fmt.Fprintf(stderr, "%d files would be reviewed\n", len(files))
		return exitCode(err, stderr)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	res, err := eng.Scan(ctx)
	for _, f := range res.Findings {
		fmt.Fprintln(stdout, report.Terminal(f, 100))
	}
	fmt.Fprintf(stderr, "%d files reviewed, %d failed, %d findings\n", res.Files, res.Failed, len(res.Findings))
	switch {
	case err != nil:
		return exitCode(err, stderr)
	case res.Failed > 0:
		return 2
	case len(res.Findings) > 0:
		return 1
	}
	return 0
}

func cmdInit(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("stakeout init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	root := fs.String("C", ".", "project root")
	global := fs.Bool("global", false, "write the user-level config instead of a project file")
	force := fs.Bool("force", false, "overwrite an existing file")
	prov := fs.String("provider", config.Anthropic, "provider: anthropic, xai, openai, local")
	if err := fs.Parse(args); err != nil {
		return err
	}
	path := filepath.Join(*root, config.FileName)
	if *global {
		g, err := config.GlobalPath()
		if err != nil {
			return err
		}
		path = g
	}
	if _, err := os.Stat(path); err == nil && !*force {
		return fmt.Errorf("%s already exists (use -force to overwrite)", path)
	}
	if err := config.WriteInit(path, *prov); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "wrote %s\n", path)
	fmt.Fprintln(stdout, "edit model and api_key in that file (or in the TUI), then run: stakeout")
	return nil
}
