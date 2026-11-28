// Package config loads, validates, and saves stakeout configuration.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/t-el/stakeout/internal/filter"
	"github.com/t-el/stakeout/internal/review"
)

// FileName is the per-project configuration file name.
const FileName = ".stakeout.yaml"

// Supported providers.
const (
	Anthropic = "anthropic"
	XAI       = "xai"
	OpenAI    = "openai"
	Local     = "local"
)

// Providers lists the supported provider identifiers.
var Providers = []string{Anthropic, XAI, OpenAI, Local}

// Config is the full stakeout configuration.
type Config struct {
	Provider          string   `yaml:"provider"`
	Model             string   `yaml:"model"`
	BaseURL           string   `yaml:"base_url,omitempty"`
	APIKey            string   `yaml:"api_key"`
	Extensions        []string `yaml:"extensions"`
	Exclude           []string `yaml:"exclude"`
	MaxFileSizeKB     int      `yaml:"max_file_size_kb"`
	DebounceMS        int      `yaml:"debounce_ms"`
	Concurrency       int      `yaml:"concurrency"`
	RequestsPerMinute int      `yaml:"requests_per_minute"`
	MinSeverity       string   `yaml:"min_severity"`
	ReportDir         string   `yaml:"report_dir"`
}

// DefaultExtensions are the file types watched by default. Entries starting
// with "." match file extensions; others are file-name globs.
func DefaultExtensions() []string {
	return []string{
		".go", ".py", ".js", ".jsx", ".mjs", ".ts", ".tsx", ".java", ".kt", ".scala",
		".rb", ".php", ".cs", ".rs", ".c", ".h", ".cc", ".cpp", ".hpp", ".swift",
		".sh", ".bash", ".sql", ".tf", ".yaml", ".yml", "Dockerfile",
	}
}

// DefaultExcludes are the paths ignored by default. Patterns without a slash
// match any path segment; patterns with a slash are relative to the root and
// support "**".
func DefaultExcludes() []string {
	return []string{
		".git", ".hg", ".svn", "node_modules", "vendor", "dist", "build", "out", "target",
		".venv", "venv", "__pycache__", ".idea", ".vscode", ".next", ".cache", "coverage",
		".stakeout", FileName, "*.min.js", "*.map", "*.lock", "*.sum", "package-lock.json",
	}
}

// KnownProvider reports whether name is a supported provider identifier.
func KnownProvider(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case Anthropic, XAI, OpenAI, Local:
		return true
	}
	return false
}

// DefaultBaseURL returns the default API base URL for a provider.
func DefaultBaseURL(provider string) string {
	switch provider {
	case Anthropic:
		return "https://api.anthropic.com"
	case XAI:
		return "https://api.x.ai/v1"
	case OpenAI:
		return "https://api.openai.com/v1"
	case Local:
		return "http://localhost:11434/v1"
	}
	return ""
}

// EnvKeyName returns the environment variable that may supply the provider's
// API key as a fallback when api_key is empty in the config, or "" for
// providers that do not need a key.
func EnvKeyName(provider string) string {
	switch provider {
	case Anthropic:
		return "ANTHROPIC_API_KEY"
	case XAI:
		return "XAI_API_KEY"
	case OpenAI:
		return "OPENAI_API_KEY"
	}
	return ""
}

// Default returns the default configuration. model and api_key are left empty
// and must be set by the user before a review can run.
func Default() *Config {
	return &Config{
		Provider:          Anthropic,
		Extensions:        DefaultExtensions(),
		Exclude:           DefaultExcludes(),
		MaxFileSizeKB:     256,
		DebounceMS:        750,
		Concurrency:       2,
		RequestsPerMinute: 30,
		MinSeverity:       "low",
		ReportDir:         ".stakeout",
	}
}

// ResolveAPIKey returns the API key: the config api_key field first, then the
// provider's environment variable as a fallback.
func (c *Config) ResolveAPIKey() string {
	if v := strings.TrimSpace(c.APIKey); v != "" {
		return v
	}
	if name := EnvKeyName(c.Provider); name != "" {
		return strings.TrimSpace(os.Getenv(name))
	}
	return ""
}

// ReportPath returns the absolute report directory for a project root.
func (c *Config) ReportPath(root string) string {
	if filepath.IsAbs(c.ReportDir) {
		return filepath.Clean(c.ReportDir)
	}
	return filepath.Join(root, c.ReportDir)
}

// EffectiveBaseURL returns the configured base URL or the provider default.
func (c *Config) EffectiveBaseURL() string {
	if u := strings.TrimSpace(c.BaseURL); u != "" {
		return strings.TrimRight(u, "/")
	}
	return DefaultBaseURL(c.Provider)
}

// MinSeverityLevel returns the parsed severity threshold.
func (c *Config) MinSeverityLevel() review.Severity {
	s, _ := review.ParseSeverity(c.MinSeverity)
	return s
}

// Validate checks the structural configuration and normalizes it in place.
// model and api_key are not required here so the TUI can open an incomplete
// config; call ValidateReady before contacting a provider.
func (c *Config) Validate() error {
	c.Provider = strings.ToLower(strings.TrimSpace(c.Provider))
	if !KnownProvider(c.Provider) {
		return fmt.Errorf("provider %q is not one of %s", c.Provider, strings.Join(Providers, ", "))
	}
	c.Model = strings.TrimSpace(c.Model)
	c.APIKey = strings.TrimSpace(c.APIKey)
	if _, ok := review.ParseSeverity(c.MinSeverity); !ok {
		return fmt.Errorf("min_severity %q must be one of info, low, medium, high, critical", c.MinSeverity)
	}
	if c.MaxFileSizeKB < 1 {
		return errors.New("max_file_size_kb must be at least 1")
	}
	if c.DebounceMS < 0 {
		return errors.New("debounce_ms must not be negative")
	}
	if c.Concurrency < 1 {
		return errors.New("concurrency must be at least 1")
	}
	if c.RequestsPerMinute < 1 {
		return errors.New("requests_per_minute must be at least 1")
	}
	if strings.TrimSpace(c.ReportDir) == "" {
		return errors.New("report_dir must not be empty")
	}
	if len(c.Extensions) == 0 {
		return errors.New("extensions must list at least one entry")
	}
	for _, p := range c.Exclude {
		if err := filter.ValidatePattern(p); err != nil {
			return err
		}
	}
	for _, p := range c.Extensions {
		if err := filter.ValidatePattern(p); err != nil {
			return err
		}
	}
	return nil
}

// ValidateReady reports whether the config is complete enough to run a review.
func (c *Config) ValidateReady() error {
	if err := c.Validate(); err != nil {
		return err
	}
	if c.Model == "" {
		return errors.New("model is not set: set model in the config, the TUI, or pass -model")
	}
	if c.Provider != Local && c.ResolveAPIKey() == "" {
		return fmt.Errorf("api_key is not set: set api_key in the config, the TUI, or export %s", EnvKeyName(c.Provider))
	}
	return nil
}

// Parse decodes YAML over the defaults and validates the structure. Unknown
// keys are rejected so typos do not silently disable settings.
func Parse(data []byte) (*Config, error) {
	c := Default()
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(c); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return c, nil
}

// Load reads and validates the config file at path.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

// GlobalPath returns the user-level fallback config path.
func GlobalPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "stakeout", "config.yaml"), nil
}

// Resolve finds the configuration to use. An explicit path must exist.
// Otherwise <root>/.stakeout.yaml is used, then the global config, then the
// defaults. The returned path is where Save should write: the file that was
// loaded, or the project file when only defaults were available.
func Resolve(root, explicit string) (*Config, string, error) {
	if explicit != "" {
		c, err := Load(explicit)
		return c, explicit, err
	}
	project := filepath.Join(root, FileName)
	if c, err := Load(project); err == nil {
		return c, project, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, "", err
	}
	if g, err := GlobalPath(); err == nil {
		if c, err := Load(g); err == nil {
			return c, g, nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, "", err
		}
	}
	return Default(), project, nil
}

// Save writes the config to path with owner-only permissions. Structural
// validation is required; model and api_key may still be empty so an in-progress
// TUI edit can be saved.
func (c *Config) Save(path string) error {
	if err := c.Validate(); err != nil {
		return err
	}
	data, err := yaml.Marshal(c)
	if err != nil {
		return err
	}
	return writeFile(path, data, 0o600)
}

// WriteInit writes a commented starter config with empty model and api_key.
func WriteInit(path, provider string) error {
	data, err := InitTemplate(provider)
	if err != nil {
		return err
	}
	return writeFile(path, data, 0o600)
}

// InitTemplate returns a commented starter configuration. model and api_key
// are left empty for the user to fill in.
func InitTemplate(provider string) ([]byte, error) {
	if provider == "" {
		provider = Anthropic
	}
	provider = strings.ToLower(strings.TrimSpace(provider))
	if !KnownProvider(provider) {
		return nil, fmt.Errorf("provider %q is not one of %s", provider, strings.Join(Providers, ", "))
	}
	c := Default()
	var b strings.Builder
	b.WriteString("# stakeout configuration\n")
	b.WriteString("# Set model (required) and api_key (required except for provider: local).\n")
	b.WriteString("# Do not commit this file: it can contain secrets. Keep it mode 0600.\n")
	b.WriteString("# Environment fallbacks if api_key is left empty: ANTHROPIC_API_KEY, XAI_API_KEY, OPENAI_API_KEY.\n\n")
	fmt.Fprintf(&b, "provider: %s            # anthropic | xai | openai | local\n", provider)
	b.WriteString("model:                         # required: the model id from your provider\n")
	b.WriteString("base_url: \"\"                   # optional; defaults per provider (Ollama: http://localhost:11434/v1)\n")
	b.WriteString("api_key: \"\"                    # required except for local; prefer this over env vars\n")
	b.WriteString("extensions:\n")
	b.WriteString(yamlList(c.Extensions))
	b.WriteString("exclude:\n")
	b.WriteString(yamlList(c.Exclude))
	fmt.Fprintf(&b, "max_file_size_kb: %d          # larger files are skipped\n", c.MaxFileSizeKB)
	fmt.Fprintf(&b, "debounce_ms: %d               # wait for edits to settle per file\n", c.DebounceMS)
	fmt.Fprintf(&b, "concurrency: %d                 # parallel reviews\n", c.Concurrency)
	fmt.Fprintf(&b, "requests_per_minute: %d        # global rate limit\n", c.RequestsPerMinute)
	fmt.Fprintf(&b, "min_severity: %s              # info | low | medium | high | critical\n", c.MinSeverity)
	fmt.Fprintf(&b, "report_dir: %s          # findings.md and findings.jsonl are appended here\n", c.ReportDir)
	return []byte(b.String()), nil
}

func yamlList(items []string) string {
	var b strings.Builder
	for _, it := range items {
		b.WriteString("  - ")
		if needsYAMLQuote(it) {
			b.WriteString(strconv.Quote(it))
		} else {
			b.WriteString(it)
		}
		b.WriteByte('\n')
	}
	return b.String()
}

func needsYAMLQuote(s string) bool {
	if s == "" {
		return true
	}
	if strings.ContainsAny(s, ":#{}[]&*!|>'\"%@`,") {
		return true
	}
	if strings.ContainsAny(s, "*?[]") {
		return true
	}
	return false
}

func writeFile(path string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".stakeout-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), mode); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
