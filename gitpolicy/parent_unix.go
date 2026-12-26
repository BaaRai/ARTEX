//go:build unix

package gitpolicy

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// parentCmds records only each ancestor's executable name. Command-line
// arguments can contain environment assignments (TOKEN=secret) or other
// sensitive values, which must not be copied into an incident.
func parentCmds() []string {
	pid := os.Getppid()
	var out []string
	for n := 0; n < 4 && pid > 1; n++ {
		b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cmdline")
		if err != nil || len(b) == 0 {
			break
		}
		argv0, _, _ := strings.Cut(string(b), "\x00")
		name := filepath.Base(strings.TrimSpace(argv0))
		if len(name) > 180 {
			name = name[:180]
		}
		if name != "" && name != "." {
			out = append(out, name)
		}
		next := ppid(pid)
		if next == pid {
			break
		}
		pid = next
	}
	return out
}

func ppid(pid int) int {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return 0
	}
	// comm may contain spaces and parentheses. The field after the last ") " is state, then ppid.
	s := string(b)
	i := strings.LastIndex(s, ") ")
	if i < 0 || i+2 >= len(s) {
		return 0
	}
	fields := strings.Fields(s[i+2:])
	if len(fields) < 2 {
		return 0
	}
	n, err := strconv.Atoi(fields[1])
	if err != nil || n < 0 {
		return 0
	}
	return n
}
