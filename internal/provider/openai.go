package provider

import (
	"context"
	"errors"
)

// openAICompat speaks the OpenAI chat-completions protocol, which OpenAI, xAI,
// Ollama, and most local servers implement.
type openAICompat struct {
	client
	name     string
	jsonMode bool
}

func (o *openAICompat) Name() string { return o.name }

func (o *openAICompat) Complete(ctx context.Context, system, user string) (string, error) {
	req := map[string]any{
		"model": o.model,
		"messages": []map[string]string{
			{"role": "system", "content": system},
			{"role": "user", "content": user},
		},
	}
	if o.jsonMode {
		req["response_format"] = map[string]string{"type": "json_object"}
	}
	var resp struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	headers := map[string]string{}
	if o.key != "" {
		headers["Authorization"] = "Bearer " + o.key
	}
	if err := o.post(ctx, o.base+"/chat/completions", headers, req, &resp); err != nil {
		return "", err
	}
	if len(resp.Choices) == 0 || resp.Choices[0].Message.Content == "" {
		return "", errors.New("empty response from model")
	}
	return resp.Choices[0].Message.Content, nil
}
