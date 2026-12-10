package server

import (
	"context"
	"net/http"
	"time"

	"github.com/Autumn-27/artex/validators"
)

// pageEvaluator is the slice of sharedbrowser.Browser the victim-goto BrowserClient
// needs. An interface (not the concrete *sharedbrowser.Browser) so the client is
// unit-testable without a live Chromium.
type pageEvaluator interface {
	EvalPage(ctx context.Context, scope, proxy, caCertPath, holder, url, expr string) (string, error)
}

// browserClient adapts the shared headless browser to validators.Client: Do() opens
// the request URL in the browser and returns the evaluated marker effect as the
// capture body, so ValidateVictimGoto answers "did the payload execute" rather than
// "was it reflected". scope/proxy/caCert mirror the task's so the navigation rides
// the same recording proxy (the probe lands as captured traffic evidence) and TLS
// verification matches the MITM CA.
type browserClient struct {
	eval   pageEvaluator
	scope  string
	proxy  string
	caCert string
	holder string
}

func (bc *browserClient) Do(ctx context.Context, req *http.Request) (*validators.Capture, error) {
	start := time.Now()
	val, err := bc.eval.EvalPage(ctx, bc.scope, bc.proxy, bc.caCert, bc.holder, req.URL.String(), validators.VictimEffectExpr)
	if err != nil {
		return nil, err
	}
	return &validators.Capture{Status: http.StatusOK, Body: []byte(val), Latency: time.Since(start)}, nil
}