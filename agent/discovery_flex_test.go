package agent

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestDiscoveryArtifactAcceptsSingleString(t *testing.T) {
	in := `{"wordlist_run":{"wordlist":"api.txt","entries_tested":80,"discovered":"/login"},"nested_paths":"/a/b","parameters_tested":["id"],"method_matrix":"GET","static_docs_js_reviewed":["app.js"]}`
	var a DiscoveryArtifact
	if err := json.Unmarshal([]byte(in), &a); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(a.WordlistRun.Discovered, []string{"/login"}) || !reflect.DeepEqual(a.NestedPaths, []string{"/a/b"}) || !reflect.DeepEqual(a.MethodMatrix, []string{"GET"}) || !reflect.DeepEqual(a.ParametersTested, []string{"id"}) {
		t.Fatalf("unexpected artifact: %+v", a)
	}
	if err := json.Unmarshal([]byte(`{"nested_paths":5}`), &a); err == nil {
		t.Fatal("expected an error for a non-string list value")
	}
}
