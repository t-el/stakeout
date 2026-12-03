package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/t-el/stakeout/internal/review"
)

type fakeBackend struct {
	findings []review.Finding
	audited  []string
}

func (f *fakeBackend) Findings() ([]review.Finding, error) { return f.findings, nil }
func (f *fakeBackend) Audit(_ context.Context, rel string) ([]review.Finding, error) {
	f.audited = append(f.audited, rel)
	return f.findings[:1], nil
}

func mk(file string, line int, sev review.Severity, title, status string) review.Finding {
	f := review.Finding{File: file, Line: line, Severity: sev, Title: title, CWE: "CWE-89", Status: status, CreatedAt: time.Unix(1, 0).UTC()}
	f.Normalize()
	return f
}

// rpc sends newline-delimited requests and returns the decoded responses.
func rpc(t *testing.T, s *Server, lines ...string) []map[string]any {
	t.Helper()
	var out strings.Builder
	if err := s.Serve(context.Background(), strings.NewReader(strings.Join(lines, "\n")+"\n"), &out); err != nil {
		t.Fatal(err)
	}
	var resps []map[string]any
	sc := bufio.NewScanner(strings.NewReader(out.String()))
	for sc.Scan() {
		var m map[string]any
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			t.Fatalf("bad response line %q: %v", sc.Text(), err)
		}
		resps = append(resps, m)
	}
	return resps
}

func newServer() (*Server, *fakeBackend, []review.Finding) {
	fs := []review.Finding{
		mk("api/a.go", 1, review.High, "SQLi", review.StatusOpen),
		mk("api/b.go", 2, review.Low, "XSS", review.StatusDismissed),
		mk("web/c.js", 3, review.High, "SSRF", review.StatusOpen),
	}
	b := &fakeBackend{findings: fs}
	return &Server{Backend: b, Root: "/tmp/project", Version: "1.2.3"}, b, fs
}

func toolText(t *testing.T, resp map[string]any) (string, bool) {
	t.Helper()
	res := resp["result"].(map[string]any)
	c := res["content"].([]any)[0].(map[string]any)
	return c["text"].(string), res["isError"].(bool)
}

func call(id int, name, args string) string {
	return `{"jsonrpc":"2.0","id":` + string(rune('0'+id)) + `,"method":"tools/call","params":{"name":"` + name + `","arguments":` + args + `}}`
}

func TestLifecycle(t *testing.T) {
	s, _, _ := newServer()
	resps := rpc(t, s,
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":4,"method":"nope"}`,
		`not json`,
	)
	if len(resps) != 5 { // the notification gets no response
		t.Fatalf("got %d responses, want 5: %v", len(resps), resps)
	}
	init := resps[0]["result"].(map[string]any)
	if init["protocolVersion"] != "2025-03-26" || init["serverInfo"].(map[string]any)["version"] != "1.2.3" {
		t.Errorf("initialize = %v", init)
	}
	if _, ok := init["capabilities"].(map[string]any)["tools"]; !ok {
		t.Error("tools capability missing")
	}
	if resps[1]["id"].(float64) != 2 || len(resps[1]["result"].(map[string]any)) != 0 {
		t.Errorf("ping = %v", resps[1])
	}
	names := map[string]bool{}
	for _, tl := range resps[2]["result"].(map[string]any)["tools"].([]any) {
		tm := tl.(map[string]any)
		names[tm["name"].(string)] = true
		if tm["inputSchema"].(map[string]any)["type"] != "object" {
			t.Errorf("tool %v lacks an object schema", tm["name"])
		}
	}
	for _, n := range []string{"list_findings", "get_finding", "finding_stats", "audit_file"} {
		if !names[n] {
			t.Errorf("tools/list missing %s", n)
		}
	}
	if len(names) != 4 {
		t.Errorf("unexpected tools: %v", names)
	}
	if e := resps[3]["error"].(map[string]any); e["code"].(float64) != codeMethodNotFound {
		t.Errorf("unknown method error = %v", e)
	}
	if e := resps[4]["error"].(map[string]any); e["code"].(float64) != codeParse || resps[4]["id"] != nil {
		t.Errorf("parse error = %v", resps[4])
	}
}

func TestInitializeFallsBackToLatestProtocol(t *testing.T) {
	s, _, _ := newServer()
	r := rpc(t, s, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"1999-01-01"}}`)
	if r[0]["result"].(map[string]any)["protocolVersion"] != latestProtocol {
		t.Errorf("got %v", r[0])
	}
}

func TestListFindings(t *testing.T) {
	s, _, fs := newServer()
	resps := rpc(t, s,
		call(1, "list_findings", `{}`),
		call(2, "list_findings", `{"severity":"high","status":"open","limit":1}`),
		call(3, "list_findings", `{"file":"api"}`),
		call(4, "list_findings", `{"status":"bogus"}`),
	)
	parse := func(r map[string]any) map[string]any {
		text, isErr := toolText(t, r)
		if isErr {
			t.Fatalf("unexpected tool error: %s", text)
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(text), &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	all := parse(resps[0])
	list := all["findings"].([]any)
	if len(list) != 3 || list[0].(map[string]any)["id"] != fs[2].ID {
		t.Errorf("all/newest-first = %v", all)
	}
	if _, ok := resps[0]["result"].(map[string]any)["structuredContent"]; !ok {
		t.Error("structuredContent missing")
	}
	hi := parse(resps[1])
	if hi["returned"].(float64) != 1 || hi["total_matching"].(float64) != 2 {
		t.Errorf("high/open limit 1 = %v", hi)
	}
	if got := parse(resps[2])["findings"].([]any); len(got) != 2 {
		t.Errorf("directory prefix filter = %d findings, want 2", len(got))
	}
	if text, isErr := toolText(t, resps[3]); !isErr || !strings.Contains(text, "status") {
		t.Errorf("bad status should be a tool error, got %q", text)
	}
}

func TestGetFindingAndStats(t *testing.T) {
	s, _, fs := newServer()
	resps := rpc(t, s,
		call(1, "get_finding", `{"id":"`+fs[1].ID+`"}`),
		call(2, "get_finding", `{"id":"zzzzzzzz"}`),
		call(3, "finding_stats", `{}`),
	)
	text, isErr := toolText(t, resps[0])
	var f review.Finding
	if isErr || json.Unmarshal([]byte(text), &f) != nil || f.ID != fs[1].ID || f.Status != review.StatusDismissed {
		t.Errorf("get_finding = %q (err=%v)", text, isErr)
	}
	if text, isErr := toolText(t, resps[1]); !isErr || !strings.Contains(text, "no finding") {
		t.Errorf("unknown id = %q", text)
	}
	text, _ = toolText(t, resps[2])
	var st struct {
		Total, Open, Dismissed int
		Rate                   float64                                         `json:"dismissal_rate_percent"`
		BySeverity             map[string]struct{ Total, Open, Dismissed int } `json:"by_severity"`
	}
	if err := json.Unmarshal([]byte(text), &st); err != nil {
		t.Fatal(err)
	}
	if st.Total != 3 || st.Open != 2 || st.Dismissed != 1 || st.Rate != 33.3 || st.BySeverity["high"].Total != 2 {
		t.Errorf("stats = %+v", st)
	}
}

func TestAuditFileRejectsTraversal(t *testing.T) {
	s, b, _ := newServer()
	resps := rpc(t, s,
		call(1, "audit_file", `{"path":"../../etc/passwd"}`),
		call(2, "audit_file", `{"path":"/etc/passwd"}`),
		call(3, "audit_file", `{"path":"a/../../x.go"}`),
		call(4, "audit_file", `{"path":"api/a.go"}`),
		call(5, "audit_file", `{}`),
	)
	for i := 0; i < 3; i++ {
		text, isErr := toolText(t, resps[i])
		if !isErr || (!strings.Contains(text, "escapes") && !strings.Contains(text, "relative")) {
			t.Errorf("case %d not rejected: %q", i, text)
		}
	}
	if len(b.audited) != 1 || b.audited[0] != "api/a.go" {
		t.Errorf("backend audited %v, want only api/a.go", b.audited)
	}
	text, isErr := toolText(t, resps[3])
	if isErr || !strings.Contains(text, `"count": 1`) {
		t.Errorf("valid audit = %q", text)
	}
	if _, isErr := toolText(t, resps[4]); !isErr {
		t.Error("missing path should be a tool error")
	}
}

func TestUnknownToolIsProtocolError(t *testing.T) {
	s, _, _ := newServer()
	r := rpc(t, s, call(1, "write_file", `{}`), `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{}}`)
	for _, resp := range r {
		if e, ok := resp["error"].(map[string]any); !ok || e["code"].(float64) != codeInvalidParams {
			t.Errorf("response = %v", resp)
		}
	}
}

func TestServeStopsOnContextAndEOF(t *testing.T) {
	s, _, _ := newServer()
	pr, pw := io.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, pr, io.Discard) }()
	pw.Write([]byte(`{"jsonrpc":"2.0","id":1,"method":"ping"}` + "\n"))
	cancel()
	pw.Close()
	select {
	case err := <-done:
		if err != nil && !errors.Is(err, context.Canceled) {
			t.Errorf("Serve = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Serve did not return")
	}
}
