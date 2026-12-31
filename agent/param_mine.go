package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/artex/wire"
	actool "github.com/Autumn-27/norma/tool"
)

const paramMineTool = "param_mine"

const paramMineNote = "Leads, never findings. active: the answer changed again when the parameter was sent alone, and did not for a random name with the same kind of value; exchange_ids are the first answer, then the one to it alone and the one to the random name. " +
	"unconfirmed: an answer differed and the requests ran out, so call again with these names. A candidate that is in no list made no difference with the value it had: try name=value when the target may expect another one. " +
	"stopped with bot_checkpoint or rate_limit_or_bot_check: do not repeat the call; a browser check is for the browser tools. "

type paramMineInput struct {
	probeRequest
	Candidates []string `json:"candidates"`
}

type paramMineOutput struct {
	In        string   `json:"in"`
	InRequest []string `json:"in_request,omitempty"` // names that the request has already
	wire.MineResult
}

func (t *ToolSet) paramMineTool() actool.CoreTool {
	schema := probeSchema(map[string]any{
		"in": map[string]any{"type": "string", "enum": []any{traffic.ProbeInQuery, traffic.ProbeInJSON, traffic.ProbeInForm, traffic.ProbeInHeader},
			"description": "where the names are added; default: the JSON object or the form in the body, else the query"},
		"candidates": map[string]any{"type": "array", "maxItems": wire.MineMaxCandidates, "items": map[string]any{"type": "string"},
			"description": "names to try, each with an optional =value (role=admin); default: a built-in list of common names. Without a value the name gets a random one"},
	})
	delete(schema["properties"].(map[string]any), "param")
	schema["required"] = []any{}
	return probeTool(paramMineTool,
		"Find hidden parameters: names that the target reads although the request does not show them, in the query, a JSON or form body, or the headers. "+
			"The names are sent in groups, compared in code with the unchanged request and with random names, and each hit is confirmed alone. "+
			fmt.Sprintf("At most %d requests and %d names, all recorded. What did not fit is listed in not_tested.", wire.MineMaxRequests, wire.MineMaxCandidates),
		schema, paramMineNote, runParamMine)
}

func runParamMine(ctx context.Context, in paramMineInput) (any, error) {
	p, err := newProber(ctx, paramMineTool, in.probeRequest)
	if err != nil {
		return nil, err
	}
	fields, notObject := traffic.ProbeFields(p.x, "")
	contentType := ""
	for _, h := range p.x.Headers {
		if strings.EqualFold(h.Name, "Content-Type") {
			contentType = strings.ToLower(h.Value)
		}
	}
	isForm := strings.Contains(contentType, "form-urlencoded")
	out := paramMineOutput{In: in.In}
	switch {
	case in.In == "" && notObject == nil:
		out.In = traffic.ProbeInJSON
	case in.In == "" && isForm:
		out.In = traffic.ProbeInForm
	case in.In == "":
		out.In = traffic.ProbeInQuery
	case in.In == traffic.ProbeInJSON && notObject != nil:
		return nil, errors.New("in=json needs a request whose body is a JSON object")
	case in.In == traffic.ProbeInForm && !isForm:
		return nil, errors.New("in=form needs a request with Content-Type: application/x-www-form-urlencoded")
	case !slices.Contains([]string{traffic.ProbeInQuery, traffic.ProbeInJSON, traffic.ProbeInForm, traffic.ProbeInHeader}, in.In):
		return nil, errors.New("in has to be query, json, form or header")
	}
	candidates, err := wire.MineCandidates(in.Candidates, out.In == traffic.ProbeInHeader)
	if err != nil {
		return nil, err
	}
	add := func(added []wire.MineParam) (traffic.AccessExchange, error) {
		x, err := p.x, error(nil)
		for _, c := range added {
			if out.In != traffic.ProbeInJSON {
				x, err = traffic.WithProbeValue(x, out.In, c.Name, c.Value)
			} else if json.Valid([]byte(c.Value)) {
				x, err = traffic.WithProbeField(x, "", c.Name, json.RawMessage(c.Value)) // true and 1 keep their type
			} else {
				x, err = traffic.WithProbeField(x, "", c.Name, c.Value)
			}
			if err != nil {
				return x, err
			}
		}
		return x, nil
	}
	// Every candidate is checked before the first request is sent.
	var hidden []wire.MineParam
	for _, c := range candidates {
		sent := slices.ContainsFunc(fields, func(f traffic.ProbeField) bool { return f.Name == c.Name })
		if out.In != traffic.ProbeInJSON {
			_, _, err := traffic.FindProbeValue(p.x, out.In, c.Name)
			sent = err == nil
		}
		if sent {
			out.InRequest = append(out.InRequest, c.Name)
			continue
		}
		x, err := add([]wire.MineParam{c})
		if err == nil {
			_, err = probeSafetyCheck(x, p.allowMutations)
		}
		if err != nil {
			return nil, fmt.Errorf("candidate %q: %w", c.Name, err)
		}
		hidden = append(hidden, c)
	}
	if len(hidden) == 0 {
		return nil, errors.New("the request has every candidate already: use batch_probe to try other values")
	}
	credentials, _ := traffic.SplitAccessHeaders(p.x.Headers)
	secrets := append(traffic.ProbeBodySecrets(p.x.Body), graphqlSessionSecrets(credentials)...)
	out.MineResult, err = wire.MineParams(wire.MineRequest{Candidates: hidden, Send: func(added []wire.MineParam) (wire.MineAnswer, error) {
		x, err := add(added)
		if err != nil {
			return wire.MineAnswer{}, err
		}
		answer, step, err := p.deliver("", "", x)
		got := wire.MineAnswer{ExchangeID: step.ExchangeID}
		switch {
		case err != nil:
			return got, err
		case p.sender.stopped != "":
			return got, errors.New(p.sender.stopped)
		case step.Error == "transport_error" || step.Error == "" && !answer.Whole:
			return got, nil
		case step.Error != "":
			return got, errors.New(step.Error)
		}
		// A parameter such as debug can make the page show the session.
		body := string(answer.Body)
		for _, secret := range secrets {
			body = traffic.RedactProbeSecret(body, secret, redactedProbeValue)
		}
		got.Status, got.Body = answer.Status, []byte(body)
		for _, h := range answer.Headers {
			for _, secret := range secrets {
				h.Value = traffic.RedactProbeSecret(h.Value, secret, redactedProbeValue)
			}
			got.Headers = append(got.Headers, wire.Header(h))
		}
		return got, nil
	}})
	if err != nil {
		return nil, err
	}
	out.RequestsSent = p.sender.sent // without one that a check kept back
	return out, nil
}
