package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseAppliesDefaults(t *testing.T) {
	c, err := Parse([]byte("provider: openai\nmodel: gpt-x\nextensions: [.go]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Provider != OpenAI || c.Model != "gpt-x" {
		t.Errorf("provider/model = %s/%s", c.Provider, c.Model)
	}
	if len(c.Extensions) != 1 {
		t.Errorf("extensions = %v", c.Extensions)
	}
	if c.DebounceMS != Default().DebounceMS || len(c.Exclude) == 0 {
		t.Error("unset fields should keep defaults")
	}
}

func TestParseRejectsBadInput(t *testing.T) {
	for name, in := range map[string]string{
		"unknown key":      "provdier: openai\n",
		"unknown provider": "provider: gemini\n",
		"bad severity":     "min_severity: urgent\n",
		"bad glob":         "exclude: ['[oops']\n",
		"zero concurrency": "concurrency: 0\n",
		"no extensions":    "extensions: []\n",
	} {
		if _, err := Parse([]byte(in)); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestParseEmptyIsDefault(t *testing.T) {
	c, err := Parse(nil)
	if err != nil || c.Provider != Anthropic || c.Model != "" || c.APIKey != "" {
		t.Fatalf("Parse(nil) = %+v, %v", c, err)
	}
}

func TestParseAllowsEmptyModelAndKey(t *testing.T) {
	c, err := Parse([]byte("provider: anthropic\nmodel:\napi_key:\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Model != "" || c.APIKey != "" {
		t.Errorf("expected empty model and api_key, got %q / %q", c.Model, c.APIKey)
	}
}

func TestValidateReadyRequiresModelAndKey(t *testing.T) {
	c := Default()
	t.Setenv("ANTHROPIC_API_KEY", "")
	if err := c.ValidateReady(); err == nil || !strings.Contains(err.Error(), "model") {
		t.Errorf("missing model: %v", err)
	}
	c.Model = "my-model"
	if err := c.ValidateReady(); err == nil || !strings.Contains(err.Error(), "api_key") {
		t.Errorf("missing api_key: %v", err)
	}
	c.APIKey = "sk-test"
	if err := c.ValidateReady(); err != nil {
		t.Errorf("complete config: %v", err)
	}
}

func TestValidateReadyLocalAllowsEmptyKey(t *testing.T) {
	c := Default()
	c.Provider = Local
	if err := c.ValidateReady(); err == nil || !strings.Contains(err.Error(), "model") {
		t.Errorf("local without model: %v", err)
	}
	c.Model = "qwen"
	if err := c.ValidateReady(); err != nil {
		t.Errorf("local with model and no key should be ready: %v", err)
	}
}

func TestValidateReadyEnvFallback(t *testing.T) {
	c := Default()
	c.Model = "my-model"
	t.Setenv("ANTHROPIC_API_KEY", "from-env")
	if err := c.ValidateReady(); err != nil {
		t.Errorf("env fallback should satisfy api_key: %v", err)
	}
}

func TestDefaultExcludesConfigFile(t *testing.T) {
	for _, p := range DefaultExcludes() {
		if p == FileName {
			return
		}
	}
	t.Errorf("DefaultExcludes should include %s so it is never sent for review", FileName)
}

func TestSaveRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", FileName)
	c := Default()
	c.Provider, c.Model, c.BaseURL, c.APIKey = Local, "qwen", "http://localhost:8080/v1/", "unused"
	c.Exclude = append(c.Exclude, "secrets/")
	if err := c.Save(path); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v, want 0600", fi.Mode().Perm())
	}
	got, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.Provider != Local || got.Model != "qwen" || got.EffectiveBaseURL() != "http://localhost:8080/v1" || got.APIKey != "unused" {
		t.Errorf("round trip lost data: %+v", got)
	}
	if got.Exclude[len(got.Exclude)-1] != "secrets/" {
		t.Errorf("exclude = %v", got.Exclude)
	}
}

func TestWriteInitTemplate(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	if err := WriteInit(path, "openai"); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v, want 0600", fi.Mode().Perm())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, want := range []string{"provider: openai", "model:", "api_key:", FileName} {
		if !strings.Contains(text, want) {
			t.Errorf("template missing %q", want)
		}
	}
	if strings.Contains(text, "claude-") || strings.Contains(text, "gpt-5") || strings.Contains(text, "grok-4") || strings.Contains(text, "llama3.1") {
		t.Errorf("template should not embed guessed model names:\n%s", text)
	}
	c, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if c.Provider != OpenAI || c.Model != "" || c.APIKey != "" {
		t.Errorf("parsed init = provider %s model %q key %q", c.Provider, c.Model, c.APIKey)
	}
	if err := c.ValidateReady(); err == nil {
		t.Error("init template must not be ready until the user sets model and api_key")
	}
}

func TestResolvePrefersProjectFile(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, FileName), []byte("provider: xai\nmodel: grok-x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, path, err := Resolve(root, "")
	if err != nil || c.Provider != XAI || path != filepath.Join(root, FileName) {
		t.Fatalf("Resolve = %+v, %q, %v", c, path, err)
	}
	if _, _, err := Resolve(root, filepath.Join(root, "missing.yaml")); err == nil {
		t.Error("explicit missing config should fail")
	}
}

func TestResolveAPIKey(t *testing.T) {
	c := Default()
	c.APIKey = "from-config"
	t.Setenv("ANTHROPIC_API_KEY", "from-env")
	if got := c.ResolveAPIKey(); got != "from-config" {
		t.Errorf("got %q, want config key to win", got)
	}
	c.APIKey = ""
	if got := c.ResolveAPIKey(); got != "from-env" {
		t.Errorf("got %q, want env fallback", got)
	}
	t.Setenv("ANTHROPIC_API_KEY", "")
	if got := c.ResolveAPIKey(); got != "" {
		t.Errorf("got %q, want empty", got)
	}
}
