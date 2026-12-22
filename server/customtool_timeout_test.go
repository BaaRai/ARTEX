package server

import (
	"encoding/json"
	"testing"
)

// Bash stops a command after 120s unless its input names a timeout_ms, so a
// command tool's own timeout has to be passed on to it.
func TestCommandToolBashInputTimeout(t *testing.T) {
	var in struct {
		Command   string `json:"command"`
		TimeoutMS int    `json:"timeout_ms"`
	}
	if err := json.Unmarshal(commandToolBashInput("nmap -p- 10.0.0.1", 300000), &in); err != nil {
		t.Fatal(err)
	}
	if in.Command != "nmap -p- 10.0.0.1" || in.TimeoutMS != 300000 {
		t.Fatalf("Bash input = %+v, want the command with timeout_ms 300000", in)
	}
}
