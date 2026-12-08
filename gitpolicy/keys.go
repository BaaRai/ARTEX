package gitpolicy

import "strings"

// safeOverrides are forced off on the command line and in GIT_CONFIG_*.
// diff.external and core.sshCommand are not here: an empty value makes git
// try to spawn an empty program, which breaks git diff and ssh remotes.
// Those keys are deleted from the file and from caller -c instead.
// Helm admission.yaml workerEnv must match Env() order, which is this list
// plus GIT_CONFIG_NOSYSTEM and GIT_CONFIG_GLOBAL.
func safeOverrides(hooksPath string) [][2]string {
	pairs := [][2]string{
		{"core.fsmonitor", ""},
		{"core.askPass", ""},
		{"credential.helper", ""},
		{"protocol.ext.allow", ""},
	}
	if hooksPath != "" {
		pairs = append(pairs, [2]string{"core.hooksPath", hooksPath})
	}
	return pairs
}

func hostileOverride(kv string) bool {
	key, _, _ := strings.Cut(kv, "=")
	return hostileDotted(strings.ToLower(strings.TrimSpace(key)))
}

func hostileDotted(key string) bool {
	if key == "" {
		return false
	}
	section, rest, ok := strings.Cut(key, ".")
	if !ok {
		return false
	}
	sub, last, hasSub := strings.Cut(rest, ".")
	if !hasSub {
		return dropKey(section, "", rest, "")
	}
	// section.subsection.key (last may itself contain dots: protocol.ext.allow)
	if dropKey(section, "", rest, "") {
		return true
	}
	if dropKey(section, sub, last, "") {
		return true
	}
	// credential.https://host.helper → subsection is the URL, key is helper.
	i := strings.LastIndex(rest, ".")
	if i > 0 && dropKey(section, rest[:i], rest[i+1:], "") {
		return true
	}
	return false
}

func dropKey(section, subsection, key, value string) bool {
	section = strings.ToLower(section)
	key = strings.ToLower(key)
	switch section {
	case "alias", "include", "includeif":
		return true
	case "core":
		switch key {
		case "fsmonitor", "sshcommand", "askpass", "hookspath", "gitproxy",
			"pager", "editor", "alternaterefscommand":
			return true
		}
	case "credential":
		return key == "helper"
	case "diff":
		if subsection == "" {
			return key == "external"
		}
		return key == "textconv" || key == "command" || key == "external"
	case "filter":
		return key == "smudge" || key == "clean" || key == "process"
	case "pager":
		return true
	case "merge":
		return subsection != "" && key == "driver"
	case "mergetool", "difftool", "trailer", "browser", "man":
		return key == "cmd"
	case "gpg":
		return true
	case "sequence":
		return key == "editor"
	case "interactive":
		return key == "difffilter"
	case "protocol":
		return key == "allow"
	case "uploadpack":
		return key == "packobjectshook"
	case "sendemail":
		return key == "sendmailcmd"
	case "http":
		switch key {
		case "proxy", "cookiefile", "extraheader", "sslcainfo":
			return true
		}
	case "url":
		return key == "insteadof" || key == "pushinsteadof"
	case "submodule":
		return key == "update"
	case "remote":
		switch key {
		case "uploadpack", "receivepack", "vcs", "pushurl":
			return true
		case "url":
			return isExtURL(value)
		}
	}
	return false
}

func isExtURL(value string) bool {
	v := strings.ToLower(strings.TrimSpace(configValue(value)))
	return strings.HasPrefix(v, "ext::")
}

func hostileGitEnv(k string) bool {
	u := strings.ToUpper(k)
	switch u {
	case "GIT_CONFIG_COUNT", "GIT_CONFIG_PARAMETERS", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM",
		"GIT_CONFIG", "GIT_CONFIG_NOSYSTEM",
		"GIT_SSH", "GIT_SSH_COMMAND", "GIT_EXEC_PATH",
		"GIT_COMMON_DIR", "GIT_EXTERNAL_DIFF", "GIT_PROXY_COMMAND",
		"GIT_ASKPASS", "GIT_EDITOR", "GIT_PAGER", "GIT_SEQUENCE_EDITOR",
		"GIT_TEMPLATE_DIR", "GIT_DIFF_OPTS":
		return true
	}
	return strings.HasPrefix(u, "GIT_CONFIG_KEY_") || strings.HasPrefix(u, "GIT_CONFIG_VALUE_")
}
