package server

import "testing"

// Onda-9 T4: the operator route maps engine errors onto statuses without a
// dial — unknown id is the ErrReplayInvalid face, bad json is the decode face.
// The happy-path wire behavior lives in the traffic package suite.

func TestTrafficStreamReplayRouteValidation(t *testing.T) {
	_, request := ingestServer(t)

	w := request("POST", "/api/traffic/stream-replay", `{"id":"ghost"}`)
	if w.Code != 400 {
		t.Fatalf("unknown id = %d %s, want 400", w.Code, w.Body)
	}

	w = request("POST", "/api/traffic/stream-replay", `{bad json`)
	if w.Code != 400 {
		t.Fatalf("bad json = %d %s, want 400", w.Code, w.Body)
	}
}
