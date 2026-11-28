package provider

import (
	"context"
	"errors"
	"strings"
)

type anthropic struct{ client }

func (a *anthropic) Name() string { return "anthropic" }

func (a *anthropic) Complete(ctx context.Context, system, user string) (string, error) {
	req := map[string]any{
		"model":      a.model,
		"max_tokens": 8192,
		"system":     system,
		"messages":   []map[string]string{{"role": "user", "content": user}},
	}
	var resp struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
	}
	headers := map[string]string{"x-api-key": a.key, "anthropic-version": "2023-06-01"}
	if err := a.post(ctx, a.base+"/v1/messages", headers, req, &resp); err != nil {
		return "", err
	}
	var b strings.Builder
	for _, c := range resp.Content {
		if c.Type == "text" {
			b.WriteString(c.Text)
		}
	}
	if b.Len() == 0 {
		return "", errors.New("empty response from model")
	}
	return b.String(), nil
}
