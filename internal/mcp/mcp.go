// Package mcp implements a minimal, read-only Model Context Protocol server
// over stdio (newline-delimited JSON-RPC 2.0). It exposes stakeout findings
// and a single-file audit; it never modifies the repository's source files.
package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/t-el/stakeout/internal/filter"
	"github.com/t-el/stakeout/internal/report"
	"github.com/t-el/stakeout/internal/review"
)

// Backend supplies the data behind the tools.
type Backend interface {
	// Findings returns all stored findings with dismissals applied, oldest first.
	Findings() ([]review.Finding, error)
	// Audit reviews one repo-relative file and returns its findings.
	Audit(ctx context.Context, relPath string) ([]review.Finding, error)
}

// Server is a stdio MCP server.
type Server struct {
	Backend Backend
	Root    string // project root; audit_file paths must stay inside it
	Version string
}

// JSON-RPC error codes.
const (
	codeParse          = -32700
	codeInvalidRequest = -32600
	codeMethodNotFound = -32601
	codeInvalidParams  = -32602
	codeInternal       = -32603
)

const (
	latestProtocol = "2025-06-18"
	defaultLimit   = 50
	maxLimit       = 500
	maxMessage     = 16 << 20
)

var supportedProtocols = map[string]bool{"2025-06-18": true, "2025-03-26": true, "2024-11-05": true}

type request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

type response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// Serve reads requests from r and writes responses to w until r is exhausted
// or ctx is cancelled. Requests are handled one at a time, in order.
func (s *Server) Serve(ctx context.Context, r io.Reader, w io.Writer) error {
	br := bufio.NewReaderSize(r, 64*1024)
	enc := json.NewEncoder(w) // Encode terminates each message with a newline
	for ctx.Err() == nil {
		line, err := readLine(br)
		if len(bytes.TrimSpace(line)) > 0 {
			if resp := s.handle(ctx, line); resp != nil {
				if werr := enc.Encode(resp); werr != nil {
					return werr
				}
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
	return ctx.Err()
}

func readLine(br *bufio.Reader) ([]byte, error) {
	var buf []byte
	for {
		chunk, err := br.ReadBytes('\n')
		buf = append(buf, chunk...)
		if err != nil || (len(buf) > 0 && buf[len(buf)-1] == '\n') {
			return buf, err
		}
		if len(buf) > maxMessage {
			return nil, errors.New("message too large")
		}
	}
}

func (s *Server) handle(ctx context.Context, raw []byte) *response {
	var req request
	if err := json.Unmarshal(raw, &req); err != nil {
		return fail(nil, codeParse, "parse error")
	}
	isNotification := len(req.ID) == 0
	if req.JSONRPC != "2.0" || req.Method == "" {
		if isNotification {
			return nil
		}
		return fail(req.ID, codeInvalidRequest, "invalid request")
	}
	result, rerr := s.dispatch(ctx, req)
	if isNotification {
		return nil
	}
	if rerr != nil {
		return &response{JSONRPC: "2.0", ID: req.ID, Error: rerr}
	}
	return &response{JSONRPC: "2.0", ID: req.ID, Result: result}
}

func fail(id json.RawMessage, code int, msg string) *response {
	if id == nil {
		id = json.RawMessage("null")
	}
	return &response{JSONRPC: "2.0", ID: id, Error: &rpcError{Code: code, Message: msg}}
}

func (s *Server) dispatch(ctx context.Context, req request) (any, *rpcError) {
	switch req.Method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(req.Params, &p)
		version := latestProtocol
		if supportedProtocols[p.ProtocolVersion] {
			version = p.ProtocolVersion
		}
		return map[string]any{
			"protocolVersion": version,
			"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
			"serverInfo":      map[string]any{"name": "stakeout", "version": s.Version},
			"instructions":    "Read-only access to stakeout security findings. Tools never modify repository files.",
		}, nil
	case "ping":
		return map[string]any{}, nil
	case "tools/list":
		return map[string]any{"tools": tools}, nil
	case "tools/call":
		return s.callTool(ctx, req.Params)
	}
	if strings.HasPrefix(req.Method, "notifications/") {
		return nil, nil
	}
	return nil, &rpcError{Code: codeMethodNotFound, Message: "method not found: " + req.Method}
}

type tool struct {
	Name        string         `json:"name"`
	Title       string         `json:"title"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
	Annotations map[string]any `json:"annotations"`
}

func schema(props map[string]any, required ...string) map[string]any {
	s := map[string]any{"type": "object", "properties": props, "additionalProperties": false}
	if len(required) > 0 {
		s["required"] = required
	}
	return s
}

var readOnly = map[string]any{"readOnlyHint": true, "destructiveHint": false, "idempotentHint": true}

var tools = []tool{
	{
		Name: "list_findings", Title: "List findings",
		Description: "List stored security findings (newest first) with optional filters.",
		InputSchema: schema(map[string]any{
			"severity": map[string]any{"type": "string", "enum": report.SeverityOrder, "description": "Exact severity to match."},
			"file":     map[string]any{"type": "string", "description": "Repo-relative file path, or a directory prefix."},
			"status":   map[string]any{"type": "string", "enum": []string{"open", "dismissed"}},
			"limit":    map[string]any{"type": "integer", "minimum": 1, "maximum": maxLimit, "default": defaultLimit},
		}),
		Annotations: readOnly,
	},
	{
		Name: "get_finding", Title: "Get finding",
		Description: "Return one finding by its id (a unique prefix of at least 4 characters also works).",
		InputSchema: schema(map[string]any{"id": map[string]any{"type": "string"}}, "id"),
		Annotations: readOnly,
	},
	{
		Name: "finding_stats", Title: "Finding statistics",
		Description: "Counts by severity, open versus dismissed totals, and the dismissal rate.",
		InputSchema: schema(map[string]any{}),
		Annotations: readOnly,
	},
	{
		Name: "audit_file", Title: "Audit a file",
		Description: "Run a security review of one repo-relative file with the configured model and return its findings. Does not modify source files; findings are recorded in the stakeout report directory.",
		InputSchema: schema(map[string]any{"path": map[string]any{"type": "string", "description": "Path relative to the project root."}}, "path"),
		Annotations: map[string]any{"readOnlyHint": false, "destructiveHint": false, "idempotentHint": false, "openWorldHint": true},
	},
}

func (s *Server) callTool(ctx context.Context, params json.RawMessage) (any, *rpcError) {
	var p struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(params, &p); err != nil || p.Name == "" {
		return nil, &rpcError{Code: codeInvalidParams, Message: "tools/call requires a tool name"}
	}
	var (
		out any
		err error
	)
	switch p.Name {
	case "list_findings":
		out, err = s.listFindings(p.Arguments)
	case "get_finding":
		out, err = s.getFinding(p.Arguments)
	case "finding_stats":
		out, err = s.stats()
	case "audit_file":
		out, err = s.auditFile(ctx, p.Arguments)
	default:
		return nil, &rpcError{Code: codeInvalidParams, Message: "unknown tool: " + p.Name}
	}
	if err != nil {
		return toolResult(err.Error(), nil, true), nil
	}
	body, merr := json.MarshalIndent(out, "", "  ")
	if merr != nil {
		return nil, &rpcError{Code: codeInternal, Message: merr.Error()}
	}
	return toolResult(string(body), out, false), nil
}

func toolResult(text string, structured any, isError bool) map[string]any {
	res := map[string]any{
		"content": []map[string]any{{"type": "text", "text": text}},
		"isError": isError,
	}
	if structured != nil {
		res["structuredContent"] = structured
	}
	return res
}

func decodeArgs(raw json.RawMessage, v any) error {
	if len(bytes.TrimSpace(raw)) == 0 || string(raw) == "null" {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("invalid arguments: %w", err)
	}
	return nil
}

func (s *Server) listFindings(raw json.RawMessage) (any, error) {
	var a struct {
		Severity string `json:"severity"`
		File     string `json:"file"`
		Status   string `json:"status"`
		Limit    int    `json:"limit"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	var sev review.Severity
	if a.Severity != "" {
		var ok bool
		if sev, ok = review.ParseSeverity(a.Severity); !ok {
			return nil, fmt.Errorf("unknown severity %q", a.Severity)
		}
	}
	if a.Status != "" && a.Status != review.StatusOpen && a.Status != review.StatusDismissed {
		return nil, fmt.Errorf("status must be %q or %q", review.StatusOpen, review.StatusDismissed)
	}
	if a.Limit < 0 || a.Limit > maxLimit {
		return nil, fmt.Errorf("limit must be between 1 and %d", maxLimit)
	}
	if a.Limit == 0 {
		a.Limit = defaultLimit
	}
	all, err := s.Backend.Findings()
	if err != nil {
		return nil, err
	}
	file := strings.Trim(a.File, "/")
	matched := []review.Finding{}
	for i := len(all) - 1; i >= 0; i-- { // newest first
		f := all[i]
		switch {
		case a.Severity != "" && f.Severity != sev,
			a.Status != "" && f.Status != a.Status,
			file != "" && f.File != file && !strings.HasPrefix(f.File, file+"/"):
			continue
		}
		matched = append(matched, f)
	}
	total := len(matched)
	if total > a.Limit {
		matched = matched[:a.Limit]
	}
	return map[string]any{"findings": matched, "returned": len(matched), "total_matching": total}, nil
}

func (s *Server) getFinding(raw json.RawMessage) (any, error) {
	var a struct {
		ID string `json:"id"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	all, err := s.Backend.Findings()
	if err != nil {
		return nil, err
	}
	return report.Resolve(all, a.ID)
}

func (s *Server) stats() (any, error) {
	all, err := s.Backend.Findings()
	if err != nil {
		return nil, err
	}
	return report.ComputeStats(all), nil
}

func (s *Server) auditFile(ctx context.Context, raw json.RawMessage) (any, error) {
	var a struct {
		Path string `json:"path"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	if _, err := filter.ResolveInside(s.Root, a.Path); err != nil {
		return nil, err
	}
	found, err := s.Backend.Audit(ctx, a.Path)
	if err != nil {
		return nil, err
	}
	if found == nil {
		found = []review.Finding{}
	}
	return map[string]any{"path": a.Path, "findings": found, "count": len(found)}, nil
}
