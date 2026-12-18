package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// testKey builds a Stripe-shaped key at run time, so no key-like literal
// sits in the source.
func testKey() string {
	const a = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	b := make([]byte, 99)
	x := uint32(0x9e3779b9)
	for i := range b {
		x ^= x << 13
		x ^= x >> 17
		x ^= x << 5
		b[i] = a[int(x)%len(a)]
	}
	return "sk_" + "live_" + string(b)
}

type reply struct {
	ID     json.RawMessage `json:"id"`
	Result json.RawMessage `json:"result"`
	Error  *rpcError       `json:"error"`
}

type client struct {
	t   *testing.T
	in  *io.PipeWriter
	out *bufio.Reader
}

func startServer(t *testing.T) *client {
	t.Helper()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	done := make(chan error, 1)
	go func() {
		done <- Serve(context.Background(), inR, outW)
		outW.Close()
	}()
	t.Cleanup(func() {
		inW.Close()
		go io.Copy(io.Discard, outR)
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("Serve: %v", err)
			}
		case <-time.After(30 * time.Second):
			t.Error("Serve did not return after stdin closed")
		}
	})
	return &client{t: t, in: inW, out: bufio.NewReader(outR)}
}

// roundTrip sends one raw line and reads one reply line.
func (c *client) roundTrip(line string) reply {
	c.t.Helper()
	if _, err := io.WriteString(c.in, line+"\n"); err != nil {
		c.t.Fatal(err)
	}
	type res struct {
		b   []byte
		err error
	}
	ch := make(chan res, 1)
	go func() {
		b, err := c.out.ReadBytes('\n')
		ch <- res{b, err}
	}()
	var r res
	select {
	case r = <-ch:
	case <-time.After(60 * time.Second):
		c.t.Fatalf("no reply to %s", line)
	}
	if r.err != nil {
		c.t.Fatal(r.err)
	}
	var rep reply
	if err := json.Unmarshal(r.b, &rep); err != nil {
		c.t.Fatalf("reply %q: %v", r.b, err)
	}
	return rep
}

func (c *client) send(line string) {
	c.t.Helper()
	if _, err := io.WriteString(c.in, line+"\n"); err != nil {
		c.t.Fatal(err)
	}
}

func TestMCPSession(t *testing.T) {
	key := testKey()
	dir := t.TempDir()
	file := filepath.Join(dir, "app.js")
	if err := os.WriteFile(file, []byte(`const stripe=require("stripe")("`+key+`");`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	c := startServer(t)

	r := c.roundTrip(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"0"}}}`)
	if r.Error != nil {
		t.Fatalf("initialize: %+v", r.Error)
	}
	var init struct {
		ProtocolVersion string `json:"protocolVersion"`
		Capabilities    struct {
			Tools *struct{} `json:"tools"`
		} `json:"capabilities"`
		ServerInfo struct{ Name string } `json:"serverInfo"`
	}
	json.Unmarshal(r.Result, &init)
	if init.ProtocolVersion != ProtocolVersion || init.Capabilities.Tools == nil || init.ServerInfo.Name != "jsift" {
		t.Fatalf("initialize result: %s", r.Result)
	}
	c.send(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)

	if r = c.roundTrip(`{"jsonrpc":"2.0","id":"p","method":"ping"}`); r.Error != nil || string(r.ID) != `"p"` || string(r.Result) != "{}" {
		t.Fatalf("ping: %+v %s", r.Error, r.Result)
	}

	r = c.roundTrip(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	var list struct {
		Tools []struct {
			Name        string         `json:"name"`
			Description string         `json:"description"`
			InputSchema map[string]any `json:"inputSchema"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(r.Result, &list); err != nil || r.Error != nil {
		t.Fatalf("tools/list: %v %+v", err, r.Error)
	}
	names := map[string]bool{}
	for _, tl := range list.Tools {
		names[tl.Name] = true
		if tl.InputSchema["type"] != "object" {
			t.Errorf("tool %s: inputSchema type %v", tl.Name, tl.InputSchema["type"])
		}
	}
	for _, n := range []string{"scan", "list_detectors", "explain", "endpoints"} {
		if !names[n] {
			t.Errorf("tools/list: no %s", n)
		}
	}
	if !strings.Contains(string(r.Result), "only on targets you are authorised to test") {
		t.Error("tools/list: verify description lacks the authorisation warning")
	}

	args, _ := json.Marshal(map[string]any{"name": "scan", "arguments": map[string]any{"targets": []string{file}}})
	r = c.roundTrip(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":` + string(args) + `}`)
	if r.Error != nil {
		t.Fatalf("scan: %+v", r.Error)
	}
	if strings.Contains(string(r.Result), key) || strings.Contains(string(r.Result), key[len(key)-40:]) {
		t.Fatal("scan result holds the secret unredacted")
	}
	var call struct {
		Content []struct{ Type, Text string } `json:"content"`
		IsError bool                          `json:"isError"`
	}
	if err := json.Unmarshal(r.Result, &call); err != nil || call.IsError || len(call.Content) != 1 || call.Content[0].Type != "text" {
		t.Fatalf("scan result: %v %s", err, r.Result)
	}
	var out struct {
		Secrets  string       `json:"secrets"`
		Findings []outFinding `json:"findings"`
	}
	if err := json.Unmarshal([]byte(call.Content[0].Text), &out); err != nil {
		t.Fatalf("scan text: %v\n%s", err, call.Content[0].Text)
	}
	found := false
	for _, f := range out.Findings {
		if strings.HasPrefix(f.Detector, "stripe") && f.Kind == "secret" && f.Source == file {
			found = true
			if f.Secret == key || !strings.Contains(f.Secret, "…") {
				t.Errorf("secret not redacted: %q", f.Secret)
			}
			if f.Score == 0 || len(f.ScoreReasons) == 0 {
				t.Errorf("no risk score: %+v", f)
			}
		}
	}
	if !found || out.Secrets != "redacted" {
		t.Fatalf("no redacted stripe finding:\n%s", call.Content[0].Text)
	}

	r = c.roundTrip(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"explain","arguments":{"id":"` + out.Findings[0].Detector + `"}}}`)
	if r.Error != nil || !strings.Contains(string(r.Result), `\"verified\"`) {
		t.Fatalf("explain: %+v %s", r.Error, r.Result)
	}
	r = c.roundTrip(`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"list_detectors","arguments":{"filter":"stripe"}}}`)
	if r.Error != nil || !strings.Contains(string(r.Result), "stripe") {
		t.Fatalf("list_detectors: %+v %s", r.Error, r.Result)
	}

	// bad arguments are a tool error the model sees, not a protocol error
	r = c.roundTrip(`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"scan","arguments":{"targets":["-"]}}}`)
	if r.Error != nil || !strings.Contains(string(r.Result), `"isError":true`) {
		t.Fatalf("scan stdin: %+v %s", r.Error, r.Result)
	}

	r = c.roundTrip(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"no_such_tool","arguments":{}}}`)
	if r.Error == nil || r.Error.Code != codeInvalidParams || string(r.ID) != "7" {
		t.Fatalf("unknown tool: %+v %s", r.Error, r.Result)
	}
	r = c.roundTrip(`{"jsonrpc":"2.0","id":8,"method":"resources/list"}`)
	if r.Error == nil || r.Error.Code != codeMethodNotFound {
		t.Fatalf("unknown method: %+v", r.Error)
	}
	r = c.roundTrip(`{"jsonrpc":"2.0","id":9,"method":`)
	if r.Error == nil || r.Error.Code != codeParse || string(r.ID) != "null" {
		t.Fatalf("malformed JSON: %+v id %s", r.Error, r.ID)
	}
	// the server keeps going after a parse error
	if r = c.roundTrip(`{"jsonrpc":"2.0","id":10,"method":"ping"}`); r.Error != nil {
		t.Fatalf("ping after parse error: %+v", r.Error)
	}
}

func TestMainHelp(t *testing.T) {
	var out, errw strings.Builder
	if code := Main([]string{"--help"}, strings.NewReader(""), &out, &errw); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if !strings.Contains(errw.String(), `"args": ["mcp"]`) || out.Len() != 0 {
		t.Fatalf("help: stdout %q stderr %q", out.String(), errw.String())
	}
	if code := Main([]string{"x.js"}, strings.NewReader(""), &out, &errw); code != 2 {
		t.Fatalf("stray argument: exit %d", code)
	}
}
