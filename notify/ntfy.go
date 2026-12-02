package notify

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// ntfyMessageLimit is the byte budget for one ntfy message body. A default ntfy
// server turns anything above 4096 bytes into an attachment, which most clients
// show as "message too long, open attachment" — useless on a lock screen.
const ntfyMessageLimit = 4000

// ntfyReservedBytes is kept free for the batch intro line.
const ntfyReservedBytes = 200

// ntfyDefaultServer is used when server_url is left empty.
const ntfyDefaultServer = "https://ntfy.sh"

// ntfyTopicRe is ntfy's own topic rule (server/server.go topicRegex).
var ntfyTopicRe = regexp.MustCompile(`^[-_A-Za-z0-9]{1,64}$`)

// Task-progress levels, stored in the channel config as task_progress. They
// decide whether this ntfy channel also receives task lifecycle pushes
// (see SendNtfyProgress) in addition to findings.
const (
	NtfyProgressOff        = ""           // findings only
	NtfyProgressMilestones = "milestones" // task started / finished / failed / timed out
	NtfyProgressVerbose    = "verbose"    // milestones + every finished worker intent
)

// ntfyChannel implements ntfy (https://ntfy.sh, or a self-hosted server) using
// JSON publishing: POST <server>/ with {"topic": ..., "message": ...}.
//
// Platform traits:
//   - JSON publishing instead of header publishing: headers can only carry
//     ASCII, so a Title with an emoji or a non-English vulnerability name would
//     need RFC 2047 encoding; a JSON body carries UTF-8 as-is.
//   - Bodies are sent as **plain text** (markdown off). The content comes from
//     the target and the model; with markdown on, a crafted summary could turn
//     into a clickable link on the phone. The only link is the Click action,
//     built from the admin-configured public_base_url.
//   - Auth: an access token (Bearer) or username/password (Basic); both
//     optional, since public topics on ntfy.sh need none.
type ntfyChannel struct{}

func (ntfyChannel) Kind() string { return KindNtfy }

// ntfy.sh grants a visitor a burst of 60 requests, refilled at one per 5
// seconds: 12/min sustained. Self-hosted servers usually allow more; the rate
// is editable per channel.
func (ntfyChannel) DefaultRatePerMin() int { return 12 }

// On a public server the topic name is the only thing protecting a topic, but
// it is also what the user types into the phone app to subscribe, so it stays
// readable in the UI and is treated as a destination instead.
func (ntfyChannel) SecretKeys() []string { return []string{"token", "password"} }

// Changing the server or topic sends the stored credentials somewhere else, so
// it requires re-entering them (see PrepareConfigUpdate).
func (ntfyChannel) DestinationKeys() []string { return []string{"server_url", "topic"} }

func (ntfyChannel) Validate(cfg map[string]any) error {
	topic := cfgString(cfg, "topic")
	if topic == "" {
		return errors.New("missing topic")
	}
	if !ntfyTopicRe.MatchString(topic) {
		return errors.New("invalid topic: use 1-64 letters, digits, '-' or '_'")
	}
	if base := cfgString(cfg, "server_url"); base != "" {
		if err := validateHTTPURL(base); err != nil {
			return fmt.Errorf("invalid server URL: %w", err)
		}
	}
	if cfgString(cfg, "password") != "" && cfgString(cfg, "username") == "" {
		return errors.New("a password needs a username (or use an access token instead)")
	}
	if p := cfgString(cfg, "priority"); p != "" && p != "auto" {
		if n := cfgInt(cfg, "priority"); n < 1 || n > 5 {
			return errors.New("priority must be 1-5, or auto")
		}
	}
	switch NtfyProgressLevel(cfg) {
	case NtfyProgressOff, NtfyProgressMilestones, NtfyProgressVerbose:
	default:
		return errors.New("invalid task progress level")
	}
	return nil
}

func (c ntfyChannel) Send(ctx context.Context, cfg map[string]any, m Message) (int, error) {
	if err := c.Validate(cfg); err != nil {
		return 0, Permanent(err)
	}
	body, kept := ntfyText(m)
	click := m.HomeURL
	if !m.Batch && len(m.Items) > 0 && m.Items[0].DetailURL != "" {
		click = m.Items[0].DetailURL
	}
	sev := ntfyTopSeverity(m.Items[:kept])
	title := markdownTitle(m)
	if m.Batch {
		title = fmt.Sprintf("Vulnerability digest · %d", kept)
		if kept < len(m.Items) {
			title += fmt.Sprintf(" of %d", len(m.Items))
		}
	}
	err := ntfyPublish(ctx, cfg, ntfyPayload{
		Title:    TruncateBytes(title, 250),
		Message:  body,
		Priority: ntfyPriority(cfg, ntfySeverityPriority(sev)),
		Tags:     []string{"artex", ntfySeverityTag(sev)},
		Click:    click,
	})
	if err != nil {
		return 0, err
	}
	return kept, nil
}

// ProgressEvent is one task lifecycle push (see SendNtfyProgress). Every field
// is plain text; Click must come from trusted configuration, not from task
// output.
type ProgressEvent struct {
	Title string
	Body  string
	Click string
	// Priority is 1-5; 0 means default (3). The channel's own priority setting,
	// when set, wins.
	Priority int
	// Tags are ntfy tags; names matching an emoji shortcode render as emoji.
	Tags []string
}

// NtfyProgressLevel returns the task_progress level of an ntfy channel config;
// "off" (what the UI select stores) reads as NtfyProgressOff.
func NtfyProgressLevel(cfg map[string]any) string {
	if v := cfgString(cfg, "task_progress"); v != "off" {
		return v
	}
	return NtfyProgressOff
}

// SendNtfyProgress pushes one task lifecycle event to an ntfy channel.
//
// Task progress deliberately bypasses the findings outbox: it is a best-effort
// "what is my scan doing" ping, not an auditable record, and every existing
// event table, filter and renderer is keyed on a finding. A lost progress ping
// costs nothing; the findings themselves still go through the outbox.
func SendNtfyProgress(ctx context.Context, cfg map[string]any, ev ProgressEvent) error {
	if err := (ntfyChannel{}).Validate(cfg); err != nil {
		return Permanent(err)
	}
	tags := append([]string{"artex"}, ev.Tags...)
	return ntfyPublish(ctx, cfg, ntfyPayload{
		Title:    TruncateBytes(OneLine(ev.Title, 0), 250),
		Message:  TruncateBytes(ev.Body, ntfyMessageLimit),
		Priority: ntfyPriority(cfg, ev.Priority),
		Tags:     tags,
		Click:    ev.Click,
	})
}

type ntfyPayload struct {
	Topic    string   `json:"topic"`
	Title    string   `json:"title,omitempty"`
	Message  string   `json:"message"`
	Priority int      `json:"priority,omitempty"`
	Tags     []string `json:"tags,omitempty"`
	Click    string   `json:"click,omitempty"`
}

func ntfyPublish(ctx context.Context, cfg map[string]any, p ntfyPayload) error {
	base := cfgString(cfg, "server_url")
	if base == "" {
		base = ntfyDefaultServer
	}
	p.Topic = cfgString(cfg, "topic")
	if p.Message == "" {
		// ntfy replaces an empty message with "triggered"; say something useful.
		p.Message = p.Title
	}
	headers := map[string]string{}
	if tok := cfgString(cfg, "token"); tok != "" {
		headers["Authorization"] = "Bearer " + tok
	} else if user := cfgString(cfg, "username"); user != "" {
		cred := base64.StdEncoding.EncodeToString([]byte(user + ":" + cfgString(cfg, "password")))
		headers["Authorization"] = "Basic " + cred
	}
	_, err := doJSON(ctx, "POST", strings.TrimSuffix(base, "/")+"/", headers, p)
	return err
}

// ntfyPriority applies the channel's fixed priority if one is configured.
func ntfyPriority(cfg map[string]any, auto int) int {
	if n := cfgInt(cfg, "priority"); n >= 1 && n <= 5 {
		return n
	}
	if auto < 1 || auto > 5 {
		return 0
	}
	return auto
}

// ntfySeverityPriority maps severity to ntfy priority: critical rings through
// do-not-disturb (5), high is loud (4), the rest stay quiet.
func ntfySeverityPriority(sev string) int {
	switch sev {
	case "critical":
		return 5
	case "high":
		return 4
	case "medium":
		return 3
	case "low":
		return 2
	default:
		return 3
	}
}

func ntfySeverityTag(sev string) string {
	switch sev {
	case "critical":
		return "rotating_light"
	case "high":
		return "warning"
	case "medium":
		return "large_orange_diamond"
	case "low":
		return "large_blue_diamond"
	default:
		return "mag"
	}
}

// ntfyTopSeverity returns the highest known severity among items.
func ntfyTopSeverity(items []Item) string {
	top := ""
	for _, it := range items {
		if SeverityRank(it.Severity) > SeverityRank(top) {
			top = it.Severity
		}
	}
	return top
}

// ntfyText renders the plain-text body and the number of items it holds.
func ntfyText(m Message) (string, int) {
	lim := m.limits()
	if !m.Batch {
		if len(m.Items) == 0 {
			return "", 0
		}
		it := m.Items[0]
		var lines []string
		if it.IsStatusChange() {
			lines = append(lines, fmt.Sprintf("Status: %s → %s", StatusLabel(it.FromStatus), StatusLabel(it.ToStatus)))
		}
		if it.VulnClass != "" && it.VulnClass != it.Title() {
			lines = append(lines, "Type: "+OneLine(it.VulnClass, 0))
		}
		if a := assetLine(it.Assets, lim.AssetsShown); a != "" {
			lines = append(lines, "Assets: "+OneLine(a, 0))
		}
		if s := OneLine(it.Summary, lim.SummaryRunes); s != "" {
			lines = append(lines, s)
		}
		return TruncateBytes(strings.Join(lines, "\n"), ntfyMessageLimit), 1
	}
	line := func(it Item, idx int) string {
		s := fmt.Sprintf("%d. %s · %s", idx+1, SeverityLabel(it.Severity), OneLine(it.Title(), 0))
		if a := assetLine(it.Assets, lim.AssetsShown); a != "" {
			s += " — " + OneLine(a, 0)
		}
		return s + "\n"
	}
	kept := packItemCount(m.Items, ntfyMessageLimit, ntfyReservedBytes, "", byteSize, line)
	var b strings.Builder
	if m.WindowMinutes > 0 {
		fmt.Fprintf(&b, "%d new in the last %d min", len(m.Items), m.WindowMinutes)
	} else {
		fmt.Fprintf(&b, "%d new", len(m.Items))
	}
	if extra := len(m.Items) - kept; extra > 0 {
		fmt.Fprintf(&b, " (%d more in the next message)", extra)
	}
	b.WriteString("\n\n")
	for i, it := range m.Items[:kept] {
		b.WriteString(line(it, i))
	}
	return TruncateBytes(strings.TrimRight(b.String(), "\n"), ntfyMessageLimit), kept
}
