package qai

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// Tools returns the QUARTEX host tools exposed to the ARTEX agents. They are
// added through the normal host-tools/augmentation path, so per-agent binding
// and the interception gate keep working exactly as for other tools.
func (e *Engine) Tools() []actool.CoreTool {
	return []actool.CoreTool{
		e.toolVendors(),
		e.toolPQC(),
		e.toolOptimize(),
		e.toolCircuit(),
		e.toolQRNG(),
		e.toolInfer(),
	}
}

func qaiSchema(props map[string]any, required ...string) map[string]any {
	m := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		req := make([]any, len(required))
		for i, r := range required {
			req[i] = r
		}
		m["required"] = req
	}
	return m
}

func qaiStr(desc string) map[string]any { return map[string]any{"type": "string", "description": desc} }

func qaiTool(name, desc string, schema map[string]any, readOnly bool, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: name, Description: desc, Schema: schema,
		ReadOnly:   func(json.RawMessage) bool { return readOnly },
		Concurrent: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return run(ctx, in)
		},
	})
}

func qaiJSON(v any) (actool.Result, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	return actool.Text(string(b)), nil
}

func (e *Engine) toolVendors() actool.CoreTool {
	return qaiTool("qai_vendors",
		"List Quantum AI vendors and configured QUARTEX providers, including their capabilities (circuit, qubo, inference, qrng).",
		qaiSchema(map[string]any{"configured_only": map[string]any{"type": "boolean", "description": "only list configured providers"}}),
		true, func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var args struct {
				ConfiguredOnly bool `json:"configured_only"`
			}
			_ = json.Unmarshal(in, &args)
			if args.ConfiguredOnly {
				return qaiJSON(map[string]any{"providers": e.Providers()})
			}
			return qaiJSON(map[string]any{"vendors": Vendors(), "providers": e.Providers()})
		})
}

func (e *Engine) toolPQC() actool.CoreTool {
	return qaiTool("qai_pqc_assess",
		"Assess text (a finding, captured TLS/cipher output, a config snippet) for classical crypto that is vulnerable to quantum attacks. Returns NIST post-quantum replacement guidance. No network access.",
		qaiSchema(map[string]any{
			"text":      qaiStr("text to scan for quantum-vulnerable cryptography"),
			"checklist": map[string]any{"type": "boolean", "description": "also return the PQC migration checklist"},
		}, "text"), true, func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var args struct {
				Text      string `json:"text"`
				Checklist bool   `json:"checklist"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			out := SummarizePQC(args.Text)
			result := map[string]any{"pqc": out}
			if args.Checklist {
				result["checklist"] = PQCChecklist()
			}
			return qaiJSON(result)
		})
}

func (e *Engine) toolOptimize() actool.CoreTool {
	return qaiTool("qai_optimize",
		"Solve a QUBO/Ising optimization problem on an annealing or hybrid Quantum AI backend (D-Wave, Fujitsu, Toshiba, 1QBit, Azure/Braket annealers). The problem is passed through unchanged to the configured vendor.",
		qaiSchema(map[string]any{
			"problem": qaiStr("QUBO/Ising model as JSON (e.g. {\"Q\":{\"0,0\":-1},\"offset\":0})"),
			"vendor":  qaiStr("optional vendor id; empty uses the active provider"),
			"backend": qaiStr("optional hardware/solver override"),
			"shots":   map[string]any{"type": "integer", "description": "number of reads (default 100)"},
		}, "problem"), false, func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var args struct {
				Problem string `json:"problem"`
				Vendor  string `json:"vendor"`
				Backend string `json:"backend"`
				Shots   int    `json:"shots"`
			}
			if err := json.Unmarshal(in, &args); err != nil || strings.TrimSpace(args.Problem) == "" {
				return actool.Errorf("problem is required (QUBO JSON)"), nil
			}
			job, err := e.Submit(ctx, args.Vendor, Request{
				Kind: JobQUBO, Program: args.Problem, Backend: args.Backend, Shots: args.Shots,
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return qaiJSON(map[string]any{"job": job, "result": UnmarshalResult(job.Result)})
		})
}

func (e *Engine) toolCircuit() actool.CoreTool {
	return qaiTool("qai_circuit",
		"Submit a quantum circuit (OpenQASM 3, Quil, Q#, Cirq JSON or vendor-native text) to a configured gate-based Quantum AI backend and return the sampled counts.",
		qaiSchema(map[string]any{
			"program": qaiStr("quantum program source"),
			"vendor":  qaiStr("optional vendor id; empty uses the active provider"),
			"backend": qaiStr("optional backend/target override"),
			"shots":   map[string]any{"type": "integer", "description": "sampling shots (default 100)"},
		}, "program"), false, func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var args struct {
				Program string `json:"program"`
				Vendor  string `json:"vendor"`
				Backend string `json:"backend"`
				Shots   int    `json:"shots"`
			}
			if err := json.Unmarshal(in, &args); err != nil || strings.TrimSpace(args.Program) == "" {
				return actool.Errorf("program is required"), nil
			}
			job, err := e.Submit(ctx, args.Vendor, Request{
				Kind: JobCircuit, Program: args.Program, Backend: args.Backend, Shots: args.Shots,
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return qaiJSON(map[string]any{"job": job, "result": UnmarshalResult(job.Result)})
		})
}

func (e *Engine) toolQRNG() actool.CoreTool {
	return qaiTool("qai_qrng",
		"Fetch quantum random bytes from a configured QRNG-capable vendor. Useful for nonces, canaries and unguessable identifiers in authorized engagements.",
		qaiSchema(map[string]any{
			"bytes":  map[string]any{"type": "integer", "description": "number of bytes (1-4096, default 32)"},
			"vendor": qaiStr("optional vendor id; empty uses the active provider"),
		}), false, func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var args struct {
				Bytes  int    `json:"bytes"`
				Vendor string `json:"vendor"`
			}
			_ = json.Unmarshal(in, &args)
			b, err := e.Random(ctx, args.Vendor, args.Bytes)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return qaiJSON(map[string]any{
				"hex":    hex.EncodeToString(b),
				"base64": base64.StdEncoding.EncodeToString(b),
				"bytes":  len(b),
			})
		})
}

func (e *Engine) toolInfer() actool.CoreTool {
	return qaiTool("qai_infer",
		"Run a prompt through a configured quantum/hybrid machine-learning inference backend (QAI as an LLM). Use for quantum feature-map/quantum-kernel experiments, not as a replacement for the main LLM profile.",
		qaiSchema(map[string]any{
			"prompt": qaiStr("prompt to send to the QAI backend"),
			"system": qaiStr("optional system instruction"),
			"vendor": qaiStr("optional vendor id; empty uses the active provider"),
		}, "prompt"), false, func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var args struct {
				Prompt string `json:"prompt"`
				System string `json:"system"`
				Vendor string `json:"vendor"`
			}
			if err := json.Unmarshal(in, &args); err != nil || strings.TrimSpace(args.Prompt) == "" {
				return actool.Errorf("prompt is required"), nil
			}
			job, err := e.Submit(ctx, args.Vendor, Request{
				Kind: JobInference, Prompt: args.Prompt, System: args.System,
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			res := UnmarshalResult(job.Result)
			if res.Text == "" {
				res.Text = fmt.Sprint(res.Values["result"])
			}
			return qaiJSON(map[string]any{"job": job, "text": res.Text, "result": res})
		})
}

// ToolMeta is the seedable snapshot of one QUARTEX tool.
type ToolMeta struct {
	Name   string         `json:"name"`
	Desc   string         `json:"description"`
	Schema map[string]any `json:"schema"`
}

// ToolMetas returns tool metadata for seeding the editable tools catalog.
func ToolMetas() []ToolMeta {
	tools := (&Engine{}).Tools()
	out := make([]ToolMeta, 0, len(tools))
	for _, t := range tools {
		out = append(out, ToolMeta{Name: t.Name(), Desc: t.Description(), Schema: t.InputSchema()})
	}
	return out
}
