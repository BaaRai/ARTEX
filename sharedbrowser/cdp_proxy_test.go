package sharedbrowser

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

// Onda 17 (achado A11 da auditoria de 2026-12-07): TestSharedBrowserCDPIsolationAndAuth
// cobre 401 sem token, RPC WebSocket, 403 do operator e revogação — todas pela
// camada WS. Este arquivo fixa as camadas HTTP que ficavam descobertas: o lease
// de OUTRO holder barrando com 403 (e o dono passando), o caminho de autenticação
// por Authorization: Bearer, o payload de /json/version, /json/list vazio, 404 em
// rota desconhecida e 503 com o browser parado. Token emission (formato hex de
// 256 bits + endpoint /cdp/<token>/devtools/browser) também é pinado aqui.
func TestCDPProxyHTTPSemantics(t *testing.T) {
	ctx := context.Background()
	b := fakeRunning()

	ep1, revoke1, err := b.IssueMCPEndpoint("t1/i1")
	if err != nil {
		t.Fatalf("IssueMCPEndpoint i1: %v", err)
	}
	ep2, revoke2, err := b.IssueMCPEndpoint("t1/i2")
	if err != nil {
		t.Fatalf("IssueMCPEndpoint i2: %v", err)
	}
	defer func() { revoke1(); revoke2(); b.cdpProxy.Close() }()

	// Formato do token/endpoint: 64 hex chars (256 bits) entre /cdp/ e /devtools/browser.
	prefix := "ws://" + b.cdpProxy.addr + "/cdp/"
	tok1, ok1 := strings.CutSuffix(strings.TrimPrefix(ep1, prefix), "/devtools/browser")
	tok2, ok2 := strings.CutSuffix(strings.TrimPrefix(ep2, prefix), "/devtools/browser")
	if !ok1 || !ok2 || len(tok1) != 64 || len(tok2) != 64 {
		t.Fatalf("unexpected endpoint shapes: %q / %q", ep1, ep2)
	}
	if _, err := hex.DecodeString(tok1); err != nil {
		t.Fatalf("token1 not hex: %v", err)
	}
	if tok1 == tok2 {
		t.Fatal("two issuances must not share the token")
	}
	base := "http://" + b.cdpProxy.addr

	get := func(path string, hdr map[string]string) *http.Response {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, base+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		t.Cleanup(func() { resp.Body.Close() })
		return resp
	}

	// O lease pertence a t1/i1 (primeira run a passar no gate).
	if r := b.AgentGate(ctx, "t1/i1", "task 1 · intent 1", "browser_click"); r != "" {
		t.Fatalf("i1 should hold the lease: %s", r)
	}

	// 1) Dono do lease: /json/version responde 200 com o payload certo, e a URL
	//    websocket embutida aponta para o PRÓPRIO token (holder trocado não vaza).
	resp := get("/cdp/"+tok1+"/json/version", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("owner /json/version = %d, want 200", resp.StatusCode)
	}
	var version map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&version); err != nil {
		t.Fatalf("decode /json/version: %v", err)
	}
	if version["Browser"] != "ARTEX-Shared-Browser" {
		t.Errorf("Browser = %v", version["Browser"])
	}
	wsURL, _ := version["webSocketDebuggerUrl"].(string)
	if want := "/cdp/" + tok1 + "/devtools/browser"; !strings.HasSuffix(wsURL, want) {
		t.Errorf("webSocketDebuggerUrl %q does not end in the caller token path %q", wsURL, want)
	}
	if strings.Contains(wsURL, tok2) {
		t.Errorf("webSocketDebuggerUrl %q leaks the foreign holder token", wsURL)
	}

	// 2) Holder trocado enquanto o lease é do i1: 403 na camada HTTP (o token é
	//    válido, mas o lease ativo de outro run barra — take-over não bypassável).
	if resp := get("/cdp/"+tok2+"/json/version", nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("foreign holder /json/version = %d, want 403", resp.StatusCode)
	}

	// 3) O mesmo request autenticado pelo header Authorization: Bearer passa
	//    (caminho de auth alternativo do authenticate()).
	resp = get("/json/version", map[string]string{"Authorization": "Bearer " + tok1})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("bearer /json/version = %d, want 200", resp.StatusCode)
	}

	// 4) /json e /json/list respondem a lista vazia (o proxy não expõe targets).
	for _, path := range []string{"/cdp/" + tok1 + "/json", "/cdp/" + tok1 + "/json/list"} {
		resp := get(path, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s = %d, want 200", path, resp.StatusCode)
		}
		var list []any
		if err := json.NewDecoder(resp.Body).Decode(&list); err != nil || len(list) != 0 {
			t.Fatalf("GET %s: list = %+v err=%v", path, list, err)
		}
	}

	// 5) Rota desconhecida sob o prefixo do token: 404.
	if resp := get("/cdp/"+tok1+"/nope", nil); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown route = %d, want 404", resp.StatusCode)
	}

	// 6) Revogação vale também para o HTTP puro (o teste anterior provava só WS):
	//    token do i1 morto → 401; i2 continua 403 (lease), não 401 — auth ok.
	revoke1()
	if resp := get("/cdp/"+tok1+"/json/version", nil); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("revoked owner = %d, want 401", resp.StatusCode)
	}
	// O lease de i1 só morre no AgentDone abaixo: entre a revogação e ele, i2
	// segue 403 (auth ok, lease de outro holder) — o que o comentário acima
	// alegava sem assert nunca existiu (auditoria 08/12, C3).
	if resp := get("/cdp/"+tok2+"/json/version", nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("i2 after owner revoke = %d, want 403 (lease still held)", resp.StatusCode)
	}

	// 7) Browser parado: token válido e lease solto (AgentDone libera o run),
	//    mas conn nil → 503.
	b.AgentDone("t1/i1")
	b.mu.Lock()
	savedConn := b.conn
	b.conn = nil
	b.mu.Unlock()
	if resp := get("/cdp/"+tok2+"/json/version", nil); resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("stopped browser = %d, want 503", resp.StatusCode)
	}
	b.mu.Lock()
	b.conn = savedConn
	b.mu.Unlock()
}
