package agent

import (
	"os/exec"
	"strings"
	"sync"
)

// toolAvailabilityHeader starts the code-owned runtime-tools block. The block is
// appended to the worker prompt so the agent knows which recognized security tools
// this environment actually has before it runs one (#339). Like the noise block it
// carries no target data.
const toolAvailabilityHeader = "[Runtime tools: "

// recognizedTools are the external security tools the worker is likely to reach for.
// Presence is probed at runtime, so the list only names the tools worth reporting on
// and never asserts that any of them is installed.
var recognizedTools = []string{
	"nmap", "nuclei", "httpx", "subfinder", "katana", "bbot",
	"ffuf", "dalfox", "sqlmap",
	"hydra", "ncrack", "john", "hashcat", "sshpass", "ssh-audit",
	"whois", "dig", "arp-scan", "netdiscover", "fping",
	"nikto", "gobuster", "feroxbuster", "dirb", "wfuzz",
	"wpscan", "masscan", "amass", "medusa", "dnsrecon",
	"nbtscan", "msfconsole", "searchsploit",
}

// toolSubstitutes maps a tool that may be absent to the installed tool that covers
// the same ground, so the agent switches instead of retrying a missing command.
var toolSubstitutes = map[string]string{
	"nikto":       "nuclei or httpx",
	"gobuster":    "ffuf",
	"feroxbuster": "ffuf",
	"dirb":        "ffuf",
	"wfuzz":       "ffuf",
	"wpscan":      "nuclei",
	"masscan":     "nmap",
	"amass":       "subfinder",
	"medusa":      "hydra or ncrack",
	"dnsrecon":    "dig or bbot",
}

// toolPresence probes the recognized tools once per process and caches the result.
// The runtime image is fixed for the life of the container, so a later probe would
// return the same answer.
var toolPresence = sync.OnceValue(func() map[string]bool {
	present := make(map[string]bool, len(recognizedTools))
	for _, name := range recognizedTools {
		_, err := exec.LookPath(name)
		present[name] = err == nil
	}
	return present
})

// toolAvailabilityBlock returns the runtime-tools block for the current environment,
// or "" when none of the recognized tools resolve (a stripped-down host, where the
// advice would mislead and the prompt stays byte-for-byte unchanged).
func toolAvailabilityBlock() string {
	return renderToolAvailability(toolPresence())
}

// renderToolAvailability renders the block from a presence map. It is pure, so tests
// cover the output without probing the host.
func renderToolAvailability(present map[string]bool) string {
	var have, missing []string
	for _, name := range recognizedTools {
		if present[name] {
			have = append(have, name)
		} else {
			missing = append(missing, name)
		}
	}
	if len(have) == 0 {
		return ""
	}

	var b strings.Builder
	b.WriteString("\n\n")
	b.WriteString(toolAvailabilityHeader)
	b.WriteString("checked in this environment, not a target fact.]\n")
	b.WriteString("Installed here: " + strings.Join(have, ", ") + ".\n")
	if len(missing) > 0 {
		b.WriteString("Not installed: " + strings.Join(missingWithSubstitutes(missing), ", ") + ". Do not run these; use the installed equivalent or report the missing dependency.\n")
	}
	b.WriteString("Custom shell commands stay available for anything else.")
	return b.String()
}

// missingWithSubstitutes annotates each missing tool with its installed substitute
// where one exists, e.g. "nikto (use nuclei or httpx)".
func missingWithSubstitutes(missing []string) []string {
	out := make([]string, 0, len(missing))
	for _, name := range missing {
		if sub := toolSubstitutes[name]; sub != "" {
			out = append(out, name+" (use "+sub+")")
		} else {
			out = append(out, name)
		}
	}
	return out
}
