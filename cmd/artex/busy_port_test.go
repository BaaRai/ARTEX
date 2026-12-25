package main

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

// A second start on a port that is already taken must stop before it opens the
// database: opening the stores marks the retests and side questions that the
// live server is still running as interrupted.
func TestBusyPortStopsBeforeDatabase(t *testing.T) {
	if addr := os.Getenv("ARTEX_TEST_BUSY_ADDR"); addr != "" {
		os.Args = []string{os.Args[0], "-addr", addr, "-proxy", "", "-data", os.Getenv("ARTEX_TEST_DATA"), "-exec-uid", "-1"}
		os.Exit(run())
	}

	live, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer live.Close()
	database, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	var dials atomic.Int32
	go func() {
		for {
			c, err := database.Accept()
			if err != nil {
				return
			}
			dials.Add(1)
			c.Close()
		}
	}()

	dir := t.TempDir()
	cmd := exec.Command(os.Args[0], "-test.run=^TestBusyPortStopsBeforeDatabase$")
	cmd.Env = append(os.Environ(),
		"ARTEX_TEST_BUSY_ADDR="+live.Addr().String(),
		"ARTEX_TEST_DATA="+filepath.Join(dir, "data"),
		"ARTEX_PG_DSN=postgres://artex@"+database.Addr().String()+"/artex?sslmode=disable",
		"ARTEX_CONFIG="+filepath.Join(dir, "config.json"),
		"ARTEX_JWT_KEY_DIR="+filepath.Join(dir, "keys"),
		"ARTEX_SKILL_DIR="+filepath.Join(dir, "skills"),
		"ARTEX_ALLOW_UNISOLATED=1",
	)
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("started on a busy port:\n%s", out)
	}
	if n := dials.Load(); n != 0 {
		t.Errorf("connected to the database %d times before failing on the busy port:\n%s", n, out)
	}
	if !strings.Contains(string(out), live.Addr().String()) {
		t.Errorf("the output does not name the busy address %s:\n%s", live.Addr(), out)
	}
}
