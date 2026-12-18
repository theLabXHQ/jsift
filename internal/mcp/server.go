// Package mcp serves jsift to AI agents over the Model Context Protocol:
// JSON-RPC 2.0 messages, one per line, on stdin and stdout. Only the stdio
// transport and the tools capability are implemented; there are no
// resources, prompts or sampling.
package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"sync"

	"github.com/theLabXHQ/jsift/cli"
)

// ProtocolVersion is the MCP revision this server speaks. A client asking
// for an older revision listed in supported gets that one back.
const ProtocolVersion = "2025-11-25"

var supported = map[string]bool{
	"2025-11-25": true,
	"2025-06-18": true,
	"2025-03-26": true,
	"2024-11-05": true,
}

// JSON-RPC 2.0 error codes.
const (
	codeParse          = -32700
	codeInvalidRequest = -32600
	codeMethodNotFound = -32601
	codeInvalidParams  = -32602
	codeInternal       = -32603
)

const helpText = `jsift mcp - serve jsift to an AI agent over the Model Context Protocol

USAGE
  jsift mcp

  Reads JSON-RPC 2.0 messages, one per line, on stdin and writes the
  replies on stdout (the MCP stdio transport); logs go to stderr. An MCP
  client starts it; it is not meant to be typed at.

TOOLS
  scan            scan files, directories and URLs; findings as JSON
  endpoints       the API endpoints and routes the code names (-o endpoints)
  list_detectors  detectors with kind, severity and verify provider
  explain         one detector: source document, what to check, verification

  Secrets are redacted in results unless the agent asks for show_secrets:
  what a tool returns goes into the model's context. verify is off unless
  asked; it sends each found credential to its provider, so use it only on
  targets you are authorised to test.

CLIENT CONFIG
  {"mcpServers": {"jsift": {"command": "jsift", "args": ["mcp"]}}}
`

// Main runs "jsift mcp": argv are the arguments after "mcp".
func Main(argv []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("jsift mcp", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, helpText) }
	if err := fs.Parse(argv); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "jsift mcp: unexpected argument %q (targets are given by the client, in tool calls)\n", fs.Arg(0))
		return 2
	}
	if err := Serve(context.Background(), stdin, stdout); err != nil {
		fmt.Fprintln(stderr, "jsift mcp:", err)
		return 2
	}
	return 0
}

type message struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type server struct {
	ctx context.Context

	wmu sync.Mutex
	w   io.Writer

	mu      sync.Mutex
	running map[string]context.CancelFunc // request id -> cancel of its tool call
	wg      sync.WaitGroup

	// heavy serialises scans: each one holds parsed files in memory.
	heavy chan struct{}
}

// Serve reads requests from r and writes responses to w until r ends or
// ctx is cancelled. Tool calls run in the background, so ping and
// notifications/cancelled are answered while a scan runs.
func Serve(ctx context.Context, r io.Reader, w io.Writer) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	s := &server{ctx: ctx, w: w, running: map[string]context.CancelFunc{}, heavy: make(chan struct{}, 1)}
	defer s.wg.Wait()
	br := bufio.NewReaderSize(r, 64<<10)
	for {
		line, err := br.ReadBytes('\n')
		if line = bytes.TrimSpace(line); len(line) > 0 {
			s.handle(line)
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if ctx.Err() != nil {
			return nil
		}
	}
}

func (s *server) send(v response) {
	v.JSONRPC = "2.0"
	if v.ID == nil {
		v.ID = json.RawMessage("null")
	}
	b, err := json.Marshal(v)
	if err != nil {
		b, _ = json.Marshal(response{JSONRPC: "2.0", ID: v.ID, Error: &rpcError{codeInternal, err.Error()}})
	}
	s.wmu.Lock()
	defer s.wmu.Unlock()
	s.w.Write(append(b, '\n'))
}

func (s *server) fail(id json.RawMessage, code int, msg string) {
	s.send(response{ID: id, Error: &rpcError{code, msg}})
}

func (s *server) handle(line []byte) {
	if !json.Valid(line) {
		s.fail(nil, codeParse, "parse error: not valid JSON")
		return
	}
	if line[0] != '{' {
		s.fail(nil, codeInvalidRequest, "invalid request: want one JSON-RPC object per line (batches are not supported)")
		return
	}
	var m message
	if err := json.Unmarshal(line, &m); err != nil {
		s.fail(nil, codeInvalidRequest, "invalid request: "+err.Error())
		return
	}
	isRequest := len(m.ID) > 0 && string(m.ID) != "null"
	if m.Method == "" {
		if !isRequest {
			s.fail(nil, codeInvalidRequest, "invalid request: no method")
		}
		return // a response from the client: the server sends no requests
	}
	if m.JSONRPC != "2.0" {
		if isRequest {
			s.fail(m.ID, codeInvalidRequest, `invalid request: jsonrpc must be "2.0"`)
		}
		return
	}
	if !isRequest {
		s.notification(m)
		return
	}
	switch m.Method {
	case "initialize":
		s.send(response{ID: m.ID, Result: s.initialize(m.Params)})
	case "ping":
		s.send(response{ID: m.ID, Result: struct{}{}})
	case "tools/list":
		s.send(response{ID: m.ID, Result: map[string]any{"tools": toolList()}})
	case "tools/call":
		s.call(m)
	default:
		s.fail(m.ID, codeMethodNotFound, "method not found: "+m.Method)
	}
}

func (s *server) notification(m message) {
	if m.Method != "notifications/cancelled" {
		return // notifications/initialized and others need nothing
	}
	var p struct {
		RequestID json.RawMessage `json:"requestId"`
	}
	if json.Unmarshal(m.Params, &p) != nil {
		return
	}
	s.mu.Lock()
	if c := s.running[string(p.RequestID)]; c != nil {
		c()
	}
	s.mu.Unlock()
}

func (s *server) initialize(params json.RawMessage) map[string]any {
	var p struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	json.Unmarshal(params, &p)
	v := ProtocolVersion
	if supported[p.ProtocolVersion] {
		v = p.ProtocolVersion
	}
	return map[string]any{
		"protocolVersion": v,
		"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
		"serverInfo":      map[string]any{"name": "jsift", "title": "jsift secret scanner", "version": strings.TrimPrefix(cli.Version, "v")},
		"instructions": "jsift finds secrets (live credentials, private keys, tokens, leaked build env) in JavaScript, pages, " +
			"source maps, repositories, archives and binaries. Call scan with local paths or URLs. Secrets are redacted in " +
			"results unless show_secrets is set. verify sends each found credential to its provider: use it only on " +
			"targets you are authorised to test.",
	}
}

func (s *server) call(m message) {
	var p struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(m.Params, &p); err != nil || p.Name == "" {
		s.fail(m.ID, codeInvalidParams, "invalid params: want {name, arguments}")
		return
	}
	t := toolByName(p.Name)
	if t == nil {
		s.fail(m.ID, codeInvalidParams, "unknown tool: "+p.Name)
		return
	}
	ctx, cancel := context.WithCancel(s.ctx)
	key := string(m.ID)
	s.mu.Lock()
	s.running[key] = cancel
	s.mu.Unlock()
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer func() {
			s.mu.Lock()
			delete(s.running, key)
			s.mu.Unlock()
			cancel()
		}()
		if t.heavy {
			select {
			case s.heavy <- struct{}{}:
				defer func() { <-s.heavy }()
			case <-ctx.Done():
				return // cancelled: no response is sent
			}
		}
		text, err := t.run(ctx, p.Arguments)
		if ctx.Err() != nil && s.ctx.Err() == nil {
			return // cancelled by the client
		}
		res := map[string]any{"content": []map[string]any{{"type": "text", "text": text}}}
		if err != nil {
			res["content"] = []map[string]any{{"type": "text", "text": err.Error()}}
			res["isError"] = true
		}
		s.send(response{ID: m.ID, Result: res})
	}()
}
