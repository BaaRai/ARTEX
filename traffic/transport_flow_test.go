package traffic

import (
	"errors"
	"net/http"
	"net/url"
	"testing"

	"github.com/google/uuid"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

func TestProxyTransportErrorsReachTransportObserverBeforeForget(t *testing.T) {
	tr, _ := openTraffic(t)
	s := tr.proxy.Addons[0].(*sink)
	got := make(chan Observed, 4)
	tr.AddTransportObserver(func(o Observed) { got <- o })

	cc := &mproxy.ClientConn{Id: uuid.New()}
	tr.routes.Store(cc.Id, &upstreamRoute{taskID: "42", chained: true})
	u, _ := url.Parse("https://app.example.test:8443/users/17?x=1")
	flow := &mproxy.Flow{
		Id:          uuid.New(),
		ConnContext: &mproxy.ConnContext{ClientConn: cc},
		Request:     &mproxy.Request{Method: http.MethodGet, URL: u, Header: http.Header{}},
	}
	s.Requestheaders(flow)
	s.RequestError(flow, errors.New("connection refused"))
	select {
	case o := <-got:
		if o.TaskID != "42" || o.Host != "app.example.test:8443" || o.Method != http.MethodGet ||
			o.Template != "/users/{id}" || o.Status != http.StatusBadGateway || !o.Transport || o.Source != "proxy" {
			t.Fatalf("RequestError observation = %+v", o)
		}
	default:
		t.Fatal("RequestError did not notify transport observers")
	}
	if _, leaked := tr.flowTasks.Load(keyOf(flow)); leaked {
		t.Fatal("RequestError leaked flowTasks")
	}

	// CONNECT failures never pass Requestheaders' rememberFlowTask, so they rely
	// on the live route attribution and must also report before forget.
	connFlow := &mproxy.Flow{
		Id:          uuid.New(),
		ConnContext: &mproxy.ConnContext{ClientConn: cc},
		Request:     &mproxy.Request{Method: http.MethodConnect, URL: &url.URL{Host: "app.example.test:8443"}, Header: http.Header{}},
	}
	s.HTTPConnectError(connFlow, errors.New("dial tcp: refused"))
	select {
	case o := <-got:
		if o.TaskID != "42" || o.Host != "app.example.test:8443" || o.Method != http.MethodConnect ||
			o.Status != http.StatusBadGateway || !o.Transport || o.Source != "proxy" {
			t.Fatalf("HTTPConnectError observation = %+v", o)
		}
	default:
		t.Fatal("HTTPConnectError did not notify transport observers")
	}
	if _, leaked := tr.flowTasks.Load(keyOf(connFlow)); leaked {
		t.Fatal("HTTPConnectError leaked flowTasks")
	}
}
