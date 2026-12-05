package mcphttp

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	norma "github.com/mkilijanek/Norma/mcp"
)

// Parity of the tools/call result handling (decodeResult / agentText / renderBlock) with the
// Norma v0.22.0 stdio client (mcp/result.go decodeToolResult). Norma's decoder is unexported, so
// the same result payloads are served by a real stdio MCP server (this test binary re-executed
// as a helper, the way Norma's own tests do, mcp/mcp_test.go TestMCPHelperProcess) and read back
// through Norma's public client: NewStdioClient, Tools and CoreTool.Call. The agent-visible text
// of that call is compared with ARTEX's.
//
// Every row pins Norma's text (so a Norma bump that changes rendering fails here, not silently)
// and ARTEX's text. A row whose two texts differ must say why in `why`.

const parityHelperEnv = "ARTEX_NORMA_PARITY_HELPER"

// parityCases is the shared fixture: raw tools/call results, in the order the helper serves them.
var parityCases = []struct {
	name   string
	result string
	// norma is the exact agent-visible text Norma renders.
	norma string
	// artex is the exact text ARTEX renders; "" means identical to norma.
	artex string
	// why documents an intentional difference (required when artex != "").
	why string
	err bool
}{
	{name: "text only", result: `{"content":[{"type":"text","text":"hello"}]}`, norma: "hello"},
	{name: "several text blocks keep a boundary", result: `{"content":[{"type":"text","text":"a"},{"type":"text","text":"b"}]}`, norma: "a\nb"},
	{name: "empty text block dropped", result: `{"content":[{"type":"text","text":""},{"type":"text","text":"x"}]}`, norma: "x"},
	{name: "empty result", result: `{"content":[]}`, norma: ""},
	{name: "structured only", result: `{"structuredContent":{"b": 1, "a": [1, 2]}}`, norma: `structuredContent: {"b":1,"a":[1,2]}`},
	{name: "text and structured differ", result: `{"content":[{"type":"text","text":"done"}],"structuredContent":{"n":1}}`, norma: "done\n" + `structuredContent: {"n":1}`},
	{name: "text already carries structured", result: `{"content":[{"type":"text","text":"{ \"n\": 1 }"}],"structuredContent":{"n":1}}`, norma: `{ "n": 1 }`},
	{name: "structured null ignored", result: `{"content":[{"type":"text","text":"t"}],"structuredContent":null}`, norma: "t"},
	{name: "isError text", result: `{"isError":true,"content":[{"type":"text","text":"boom"}]}`, norma: "boom", err: true},
	{name: "isError with structured", result: `{"isError":true,"content":[{"type":"text","text":"boom"}],"structuredContent":{"code":7}}`, norma: "boom\n" + `structuredContent: {"code":7}`, err: true},
	{
		name:   "resource_link",
		result: `{"content":[{"type":"resource_link","uri":"file:///a.txt","name":"a","mimeType":"text/plain","description":"d"}]}`,
		norma:  `[MCP resource link: uri=file:///a.txt, name=a, mimeType=text/plain, description=d]`,
		artex:  `[MCP resource link (not fetched): uri=file:///a.txt, name=a, mimeType=text/plain, description=d]`,
		why:    "ARTEX states explicitly that the uri is never fetched; Norma's marker is silent on it. Same fields, same order.",
	},
	{
		name: "resource_link uri only", result: `{"content":[{"type":"resource_link","uri":"x://y"}]}`,
		norma: `[MCP resource link: uri=x://y]`, artex: `[MCP resource link (not fetched): uri=x://y]`,
		why: "same as resource_link: the '(not fetched)' wording",
	},
	{name: "image", result: `{"content":[{"type":"image","data":"AAAA","mimeType":"image/png"}]}`, norma: `[MCP image content not shown: mimeType=image/png, 4 base64 bytes]`},
	{name: "audio", result: `{"content":[{"type":"audio","data":"AAAAAAAA","mimeType":"audio/wav"}]}`, norma: `[MCP audio content not shown: mimeType=audio/wav, 8 base64 bytes]`},
	{name: "embedded text resource", result: `{"content":[{"type":"resource","resource":{"uri":"file:///r","mimeType":"text/plain","text":"body"}}]}`, norma: "[MCP embedded resource: uri=file:///r, mimeType=text/plain]\nbody"},
	{name: "embedded binary resource", result: `{"content":[{"type":"resource","resource":{"uri":"file:///b","mimeType":"application/octet-stream","blob":"AAAAAA=="}}]}`, norma: "[MCP embedded resource: uri=file:///b, mimeType=application/octet-stream, binary content not shown: 8 base64 bytes]"},
	{name: "embedded resource without object", result: `{"content":[{"type":"resource"}]}`, norma: "[MCP embedded resource without a resource object; not shown]"},
	{name: "block without type", result: `{"content":[{"text":"x"}]}`, norma: "[MCP content block 0 has no type (12 bytes); not shown]"},
	{name: "unknown block type", result: `{"content":[{"type":"hologram"}]}`, norma: `[MCP content of unsupported type "hologram" not shown (19 bytes)]`},
	{name: "non-object block", result: `{"content":["str"]}`, norma: "[MCP content block 0 is not an object (5 bytes); not shown]"},
	{
		name:   "mixed blocks and structured",
		result: `{"content":[{"type":"text","text":"t"},{"type":"image","data":"AA","mimeType":"image/gif"},{"type":"resource","resource":{"uri":"u","text":"r"}}],"structuredContent":{"k":"v"}}`,
		norma:  "t\n[MCP image content not shown: mimeType=image/gif, 2 base64 bytes]\n[MCP embedded resource: uri=u]\nr\nstructuredContent: {\"k\":\"v\"}",
	},
}

// TestParityHelperProcess is not a test: the parity test re-executes the test binary with
// parityHelperEnv=1 and this acts as a minimal MCP stdio server (legacy initialize handshake,
// one tool "t"); tools/call answers with the fixture selected by arguments.i.
func TestParityHelperProcess(t *testing.T) {
	if os.Getenv(parityHelperEnv) != "1" {
		return
	}
	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 0, 1<<16), 1<<20)
	enc := json.NewEncoder(os.Stdout)
	for sc.Scan() {
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params struct {
				Arguments struct {
					I int `json:"i"`
				} `json:"arguments"`
			} `json:"params"`
		}
		if json.Unmarshal(sc.Bytes(), &req) != nil || len(req.ID) == 0 {
			continue
		}
		var result any
		switch req.Method {
		case "initialize":
			result = map[string]any{"protocolVersion": "2024-11-05", "capabilities": map[string]any{"tools": map[string]any{}}}
		case "tools/list":
			result = map[string]any{"tools": []any{map[string]any{"name": "t", "description": "d", "inputSchema": map[string]any{"type": "object"}}}}
		case "tools/call":
			result = json.RawMessage(parityCases[req.Params.Arguments.I].result)
		default:
			_ = enc.Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "error": map[string]any{"code": -32601, "message": "method not found"}})
			continue
		}
		_ = enc.Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
	}
	os.Exit(0)
}

func TestResultParityWithNormaStdio(t *testing.T) {
	t.Setenv(parityHelperEnv, "1")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	client, err := norma.NewStdioClient(ctx, "parity", os.Args[0], nil, "-test.run=^TestParityHelperProcess$")
	if err != nil {
		t.Fatalf("NewStdioClient: %v", err)
	}
	defer client.Close()
	tools, err := client.Tools(ctx)
	if err != nil || len(tools) != 1 {
		t.Fatalf("Tools = %v, %v", tools, err)
	}

	for i, c := range parityCases {
		t.Run(c.name, func(t *testing.T) {
			if (c.artex == "") != (c.why == "") {
				t.Fatal("a row must give `why` exactly when its ARTEX text differs from Norma's")
			}
			nres, err := tools[0].Call(ctx, json.RawMessage(`{"i":`+strconv.Itoa(i)+`}`), nil)
			if err != nil {
				t.Fatalf("Norma Call: %v", err)
			}
			if len(nres.Content) > 1 {
				t.Fatalf("Norma returned %d blocks; ARTEX joins into one", len(nres.Content))
			}
			var nb []string
			for _, b := range nres.Content {
				nb = append(nb, b.Text)
			}
			if got := strings.Join(nb, ""); got != c.norma {
				t.Fatalf("Norma text drifted from the pinned rendering (Norma upgrade?):\n got: %q\nwant: %q", got, c.norma)
			}

			res, err := decodeResult(json.RawMessage(c.result), nil)
			if err != nil {
				t.Fatalf("decodeResult: %v", err)
			}
			want := c.artex
			if want == "" {
				want = c.norma
			}
			if got := res.agentText(); got != want {
				t.Fatalf("ARTEX text:\n got: %q\nwant: %q", got, want)
			}
			if res.IsError != nres.IsError || res.IsError != c.err {
				t.Fatalf("isError: artex=%v norma=%v want=%v", res.IsError, nres.IsError, c.err)
			}
		})
	}
}
