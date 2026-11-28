// Package provider implements LLM backends over plain net/http.
package provider

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/t-el/stakeout/internal/config"
)

// Provider sends a system prompt and a user message to a model and returns the
// text of its reply.
type Provider interface {
	Name() string
	Model() string
	Complete(ctx context.Context, system, user string) (string, error)
}

// ErrNoAPIKey is returned when a provider needs a key and none is configured.
var ErrNoAPIKey = errors.New("no API key configured")

// APIError is a non-2xx response from a provider.
type APIError struct {
	Status     int
	Message    string
	RetryAfter time.Duration
}

func (e *APIError) Error() string {
	if e.Message == "" {
		return fmt.Sprintf("API error: HTTP %d", e.Status)
	}
	return fmt.Sprintf("API error: HTTP %d: %s", e.Status, e.Message)
}

// Retryable reports whether the request may succeed if repeated later.
func (e *APIError) Retryable() bool {
	return e.Status == http.StatusRequestTimeout || e.Status == http.StatusTooManyRequests || e.Status >= 500
}

// New builds the provider selected by cfg.
func New(cfg *config.Config) (Provider, error) {
	key := cfg.ResolveAPIKey()
	if key == "" && cfg.Provider != config.Local {
		return nil, fmt.Errorf("%w: set api_key in the config (or export %s)",
			ErrNoAPIKey, config.EnvKeyName(cfg.Provider))
	}
	c := client{http: &http.Client{Timeout: 5 * time.Minute}, base: cfg.EffectiveBaseURL(), key: key, model: cfg.Model}
	switch cfg.Provider {
	case config.Anthropic:
		return &anthropic{c}, nil
	case config.XAI, config.OpenAI:
		return &openAICompat{client: c, name: cfg.Provider, jsonMode: true}, nil
	case config.Local:
		return &openAICompat{client: c, name: cfg.Provider}, nil
	}
	return nil, fmt.Errorf("unknown provider %q", cfg.Provider)
}

type client struct {
	http  *http.Client
	base  string
	key   string
	model string
}

func (c client) Model() string { return c.model }

// post sends a JSON request and decodes a JSON response into out.
func (c client) post(ctx context.Context, url string, headers map[string]string, body, out any) error {
	payload, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		// Unwrap *url.Error so the message never repeats the full URL.
		if inner := errors.Unwrap(err); inner != nil {
			err = inner
		}
		return fmt.Errorf("request to %s failed: %w", req.URL.Host, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return fmt.Errorf("reading response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return &APIError{Status: resp.StatusCode, Message: errorMessage(data), RetryAfter: retryAfter(resp.Header)}
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("decoding response: %w", err)
	}
	return nil
}

func errorMessage(body []byte) string {
	var e struct {
		Error json.RawMessage `json:"error"`
	}
	if json.Unmarshal(body, &e) == nil && len(e.Error) > 0 {
		var obj struct {
			Message string `json:"message"`
		}
		if json.Unmarshal(e.Error, &obj) == nil && obj.Message != "" {
			return obj.Message
		}
		var s string
		if json.Unmarshal(e.Error, &s) == nil && s != "" {
			return s
		}
	}
	msg := strings.TrimSpace(string(body))
	if len(msg) > 300 {
		msg = msg[:300] + "…"
	}
	return msg
}

func retryAfter(h http.Header) time.Duration {
	if n, err := strconv.Atoi(strings.TrimSpace(h.Get("Retry-After"))); err == nil && n > 0 {
		return time.Duration(n) * time.Second
	}
	return 0
}
