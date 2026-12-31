package vpn

import (
	"encoding/base64"
	"encoding/hex"
	"log"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/Autumn-27/artex/internal/vpnapi"
	"github.com/Autumn-27/artex/internal/vpnconf"
)

const (
	maxLogLines = 200
	maxLogRunes = 500
	redacted    = "[redacted]"
)

// logbook keeps the last lines of the tunnel log. The Manager guards it.
type logbook struct {
	lines []vpnapi.LogLine
}

func (b *logbook) add(text string) {
	if len(b.lines) == maxLogLines {
		b.lines = append(b.lines[:0], b.lines[1:]...)
	}
	b.lines = append(b.lines, vpnapi.LogLine{At: time.Now().UTC(), Text: text})
	log.Printf("[vpn] %s", text)
}

// secretFilter removes the secrets of one connection from text that a tunnel
// reports. Tunnels are written not to report any; this is the second line.
type secretFilter struct{ replacer *strings.Replacer }

func newSecretFilter(cfg *vpnconf.Config, user, pass string) *secretFilter {
	var secrets []string
	add := func(s string) {
		if s = strings.TrimSpace(s); s != "" {
			secrets = append(secrets, s)
		}
	}
	add(user)
	add(pass)
	addKey := func(key string) {
		add(key)
		if raw, err := base64.StdEncoding.DecodeString(key); err == nil {
			add(hex.EncodeToString(raw))
		}
	}
	if cfg.WG != nil {
		addKey(cfg.WG.PrivateKey)
		for _, p := range cfg.WG.Peers {
			addKey(p.PresharedKey)
		}
	}
	for block, line := range inlineBlocks(cfg.OpenVPN) {
		// Certificates are public, and a very short line would blank out
		// unrelated text.
		if block != "ca" && block != "cert" && len(line) >= 8 {
			add(line)
		}
	}
	// At one position the replacer takes the first match, so a secret that
	// starts with another one must come before it.
	slices.SortFunc(secrets, func(a, b string) int { return len(b) - len(a) })
	pairs := make([]string, 0, 2*len(secrets))
	for _, s := range secrets {
		pairs = append(pairs, s, redacted)
	}
	return &secretFilter{replacer: strings.NewReplacer(pairs...)}
}

func (f *secretFilter) clean(s string) string {
	s = f.replacer.Replace(s)
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, s)
	if runes := []rune(s); len(runes) > maxLogRunes {
		s = string(runes[:maxLogRunes])
	}
	return s
}
