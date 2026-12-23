package chatbridge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/notify"
)

// KindDiscord is the Discord gateway transport.
const KindDiscord = "discord"

const (
	discordDefaultBase = "https://discord.com/api/v10"
	// discordClientWindow covers one REST call. The gateway has its own
	// long-lived connection.
	discordClientWindow = 30 * time.Second
	// discordPollWindow is how long Poll waits for a gateway event before it
	// returns an empty batch, like a long poll.
	discordPollWindow = 25 * time.Second
	// discordTextLimit is the message limit of a regular bot account.
	discordTextLimit = 2000
	// discordBodyLimit caps a response body.
	discordBodyLimit = 1 << 20
	// discordCustomIDLimit is the limit of a button's custom_id.
	discordCustomIDLimit = 100
	// discordButtonLabelLimit is the limit of a button label.
	discordButtonLabelLimit = 80
	// discordMaxButtonRows and discordMaxButtonsPerRow are the component
	// layout limits.
	discordMaxButtonRows     = 5
	discordMaxButtonsPerRow  = 5
	discordEphemeralFlag     = 64
	discordInteractionUpdate = 6 // DEFERRED_UPDATE_MESSAGE
	discordInteractionReply  = 4 // CHANNEL_MESSAGE_WITH_SOURCE
	// discordDeferredMarker marks a callback ID whose interaction was already
	// acknowledged by the gateway reader.
	discordDeferredMarker = "deferred"
	// discordSuppressEmbeds keeps links in agent output from being fetched
	// and rendered by Discord.
	discordSuppressEmbeds = 4
)

// discordClient is shared by every Discord REST call of the bridge.
var discordClient = notify.NewGuardedClient(discordClientWindow)

// discordUserAgent follows the DiscordBot ($url, $version) form the API
// requires; requests without a valid User-Agent may be blocked by Cloudflare.
const discordUserAgent = "DiscordBot (https://github.com/Robosana/artex, 1.0)"

// A bot token is "<base64 user id>.<timestamp>.<hmac>". Rejecting anything
// else keeps whitespace and control characters out of the Authorization
// header. The token is a header value, not a URL path, so it is never escaped
// into an address.
var discordTokenRe = regexp.MustCompile(`^[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{10,}$`)

// Discord ids are snowflakes: positive integers. Channel, user and message
// ids share the format.
var discordSnowflakeRe = regexp.MustCompile(`^[0-9]{1,20}$`)

type discordTransport struct{}

func (discordTransport) Kind() string { return KindDiscord }

func (discordTransport) SecretKeys() []string      { return []string{"bot_token"} }
func (discordTransport) DestinationKeys() []string { return []string{"base_url"} }

func (discordTransport) Validate(cfg map[string]any) error {
	token := cfgString(cfg, "bot_token")
	if token == "" {
		return errors.New("missing bot token")
	}
	if !discordTokenRe.MatchString(token) {
		return errors.New(`the bot token should look like "MTk4… .Gabcde.…” as the Discord developer portal shows it`)
	}
	if base := cfgString(cfg, "base_url"); base != "" {
		if err := notify.ValidateEndpointURL(base); err != nil {
			return fmt.Errorf("invalid API URL: %w", err)
		}
		if u, err := url.Parse(base); err == nil && strings.EqualFold(u.Scheme, "http") {
			if !notify.AllowLocalTargets() {
				return fmt.Errorf("the API URL must use https (http is allowed only with %s=1, for a local test server)", notify.AllowLocalTargetsEnv)
			}
			if !isLoopbackHost(u.Hostname()) {
				return errors.New("the API URL must use https unless it targets a loopback test server")
			}
		}
	}
	return nil
}

func (discordTransport) ValidateUserID(id string) error {
	if !discordSnowflakeRe.MatchString(id) {
		return errors.New("a Discord user id is a numeric snowflake, for example 123456789012345678 (enable Developer Mode in Discord and use Copy User ID)")
	}
	return nil
}

func (discordTransport) ValidateChatID(id string) error {
	if !discordSnowflakeRe.MatchString(id) {
		return errors.New("a Discord channel id is a numeric snowflake, for example 123456789012345678 (enable Developer Mode in Discord and use Copy Channel ID)")
	}
	return nil
}

func discordBaseURL(cfg map[string]any) string {
	base := strings.TrimRight(cfgString(cfg, "base_url"), "/")
	if base == "" {
		return discordDefaultBase
	}
	return base
}

// isLoopbackHost reports whether host is a literal loopback address.
// Plaintext HTTP/WebSocket is only acceptable to a test server on this
// machine, never to a remote relay or a name that could resolve elsewhere.
func isLoopbackHost(host string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(host))
	return err == nil && addr.IsLoopback()
}

type discordUser struct {
	ID         string `json:"id"`
	Username   string `json:"username"`
	GlobalName string `json:"global_name"`
	Bot        bool   `json:"bot"`
}

func (t discordTransport) Identity(ctx context.Context, cfg map[string]any) (Identity, error) {
	var me discordUser
	if err := t.call(ctx, cfg, "identify", http.MethodGet, "/users/@me", nil, &me); err != nil {
		return Identity{}, err
	}
	name := me.GlobalName
	if name == "" {
		name = me.Username
	}
	// A custom relay is authorized to receive the token, but its successful
	// responses are displayed in status and logs. Do not let it echo the
	// credential into those diagnostics.
	token := cfgString(cfg, "bot_token")
	return Identity{
		ID:       redactDiscordSecrets(me.ID, token),
		UserName: redactDiscordSecrets(me.Username, token),
		Name:     redactDiscordSecrets(name, token),
	}, nil
}

// Poll waits for events from the gateway connection of this bot. The offset is
// the cursor of the previous batch; the transport assigns event ids above it,
// because Discord pushes events instead of serving them from a cursor. The
// server's cursor still guards against acting on a batch twice.
func (t discordTransport) Poll(ctx context.Context, cfg map[string]any, offset int64) ([]Update, error) {
	if err := t.Validate(cfg); err != nil {
		return nil, err
	}
	s, err := discordSessions.lookup(cfg, ctx)
	if err != nil {
		return nil, err
	}
	return s.poll(ctx, offset)
}

func (t discordTransport) Send(ctx context.Context, cfg map[string]any, chatID, text string) error {
	if err := t.ValidateChatID(chatID); err != nil {
		return err
	}
	body := map[string]any{
		"content":          notify.TruncateRunes(text, discordTextLimit),
		"allowed_mentions": map[string]any{"parse": []string{}},
		"flags":            discordSuppressEmbeds,
	}
	return t.call(ctx, cfg, "sendMessage", http.MethodPost, "/channels/"+chatID+"/messages", body, nil)
}

func (t discordTransport) SendButtons(ctx context.Context, cfg map[string]any, chatID, text string, rows [][]Button) (id string, err error) {
	defer func() { err = classifySendError(err) }()
	if err := t.ValidateChatID(chatID); err != nil {
		return "", err
	}
	if len(rows) == 0 || len(rows) > discordMaxButtonRows {
		return "", fmt.Errorf("discord buttons: 1 to %d rows are required", discordMaxButtonRows)
	}
	components := make([]any, 0, len(rows))
	for _, row := range rows {
		if len(row) == 0 || len(row) > discordMaxButtonsPerRow {
			return "", fmt.Errorf("discord buttons: a row holds 1 to %d buttons", discordMaxButtonsPerRow)
		}
		buttons := make([]any, 0, len(row))
		for _, b := range row {
			if b.Data == "" || len(b.Data) > discordCustomIDLimit {
				return "", fmt.Errorf("button %q: data must be 1 to %d bytes", b.Text, discordCustomIDLimit)
			}
			buttons = append(buttons, map[string]any{
				"type":      2,
				"style":     1,
				"label":     notify.TruncateRunes(b.Text, discordButtonLabelLimit),
				"custom_id": b.Data,
			})
		}
		components = append(components, map[string]any{"type": 1, "components": buttons})
	}
	body := map[string]any{
		"content":          notify.TruncateRunes(text, discordTextLimit),
		"components":       components,
		"allowed_mentions": map[string]any{"parse": []string{}},
		"flags":            discordSuppressEmbeds,
	}
	var msg struct {
		ID string `json:"id"`
	}
	if err := t.call(ctx, cfg, "sendMessage", http.MethodPost, "/channels/"+chatID+"/messages", body, &msg); err != nil {
		return "", err
	}
	if msg.ID == "" {
		return "", &DeliveryError{Err: errors.New("discord sendMessage: no message id in the result")}
	}
	return msg.ID, nil
}

// EditText replaces the text and removes the buttons.
func (t discordTransport) EditText(ctx context.Context, cfg map[string]any, chatID, messageID, text string) error {
	if err := t.ValidateChatID(chatID); err != nil {
		return err
	}
	if !discordSnowflakeRe.MatchString(messageID) {
		return fmt.Errorf("invalid message id %q", messageID)
	}
	body := map[string]any{
		"content":          notify.TruncateRunes(text, discordTextLimit),
		"components":       []any{},
		"allowed_mentions": map[string]any{"parse": []string{}},
		"flags":            discordSuppressEmbeds,
	}
	return t.call(ctx, cfg, "editMessage", http.MethodPatch, "/channels/"+chatID+"/messages/"+messageID, body, nil)
}

// AnswerCallback acknowledges a button press. Discord has no toast: a short
// notice is an ephemeral message only the pressing user sees. With no notice,
// the press is acknowledged as a deferred message update, and the caller's
// EditText then replaces the message.
//
// A callback ID with the deferred marker was already acknowledged by the
// gateway reader. Empty text needs no further callback; non-empty text is
// delivered as an ephemeral follow-up through the interaction webhook.
func (t discordTransport) AnswerCallback(ctx context.Context, cfg map[string]any, callbackID, text string) error {
	parts := strings.Split(callbackID, "|")
	if len(parts) == 4 && parts[3] == discordDeferredMarker {
		id, token, appID := parts[0], parts[1], parts[2]
		if !discordSnowflakeRe.MatchString(id) || token == "" || !discordSnowflakeRe.MatchString(appID) {
			return errors.New("invalid Discord interaction id")
		}
		if text == "" {
			return nil
		}
		body := map[string]any{
			"content":          notify.TruncateRunes(text, discordTextLimit),
			"flags":            discordEphemeralFlag,
			"allowed_mentions": map[string]any{"parse": []string{}},
		}
		path := "/webhooks/" + appID + "/" + url.PathEscape(token)
		return discordInteractionAPICall(ctx, discordBaseURL(cfg), cfgString(cfg, "bot_token"), token, "followUpInteraction", http.MethodPost, path, body, nil)
	}
	if len(parts) != 2 {
		return errors.New("invalid Discord interaction id")
	}
	id, token := parts[0], parts[1]
	if !discordSnowflakeRe.MatchString(id) || token == "" {
		return errors.New("invalid Discord interaction id")
	}
	body := map[string]any{"type": discordInteractionUpdate}
	if text != "" {
		body["type"] = discordInteractionReply
		body["data"] = map[string]any{
			"content":          notify.TruncateRunes(text, discordTextLimit),
			"flags":            discordEphemeralFlag,
			"allowed_mentions": map[string]any{"parse": []string{}},
		}
	}
	path := "/interactions/" + id + "/" + url.PathEscape(token) + "/callback"
	return discordInteractionAPICall(ctx, discordBaseURL(cfg), cfgString(cfg, "bot_token"), token, "answerInteraction", http.MethodPost, path, body, nil)
}

// discordAuthError marks a rejected bot token, so the gateway can back off for
// minutes instead of reconnecting in a tight loop with the same credential.
type discordAuthError struct {
	action string
	detail string
}

func (e *discordAuthError) Error() string {
	return fmt.Sprintf("discord %s: the bot token was rejected (401 %s)", e.action, e.detail)
}

type discordErrorBody struct {
	Message    string  `json:"message"`
	Code       int     `json:"code"`
	RetryAfter float64 `json:"retry_after"`
}

// call performs one Discord REST request. Errors never contain the token: it
// travels in a header, and transport errors are reduced to scheme and host.
func (t discordTransport) call(ctx context.Context, cfg map[string]any, action, method, path string, payload, result any) error {
	if err := t.Validate(cfg); err != nil {
		return err
	}
	return discordAPICall(ctx, discordBaseURL(cfg), cfgString(cfg, "bot_token"), action, method, path, payload, result)
}

func discordAPICall(ctx context.Context, base, token, action, method, path string, payload, result any) error {
	return discordAPICallWithAuth(ctx, base, token, action, method, path, payload, result, true, token)
}

// discordInteractionAPICall calls an interaction endpoint. The interaction
// token in the path is the credential, so the bot token is not sent; both are
// still redacted from provider-controlled error text.
func discordInteractionAPICall(ctx context.Context, base, botToken, interactionToken, action, method, path string, payload, result any) error {
	return discordAPICallWithAuth(ctx, base, botToken, action, method, path, payload, result, false, botToken, interactionToken)
}

func discordAPICallWithAuth(ctx context.Context, base, token, action, method, path string, payload, result any, authorize bool, secrets ...string) error {
	var body io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			return fmt.Errorf("discord %s: build request: %w", action, err)
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, base+path, body)
	if err != nil {
		return fmt.Errorf("discord %s: invalid API address", action)
	}
	if authorize {
		req.Header.Set("Authorization", "Bot "+token)
	}
	req.Header.Set("User-Agent", discordUserAgent)
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req, delivery := trackDelivery(req)
	resp, err := discordClient.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			err = ctx.Err()
		} else {
			err = fmt.Errorf("discord %s: %s", action, notify.RedactTransportError(err))
		}
		return transportDeliveryError(err, delivery.connected)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, discordBodyLimit))
	if err != nil {
		// A response arrived, so the request may already have been forwarded.
		return ambiguousDelivery(fmt.Errorf("discord %s: read response: %w", action, err))
	}

	var apiErr discordErrorBody
	_ = json.Unmarshal(raw, &apiErr)
	// Redact before truncating: a token cut in half by OneLine would no longer
	// match its complete form and its prefix would reach errors and logs.
	detail := notify.OneLine(redactDiscordSecrets(apiErr.Message, secrets...), 200)
	if detail == "" {
		detail = notify.OneLine(redactDiscordSecrets(string(raw), secrets...), 200)
	}
	switch {
	case resp.StatusCode == http.StatusTooManyRequests:
		after := time.Duration(apiErr.RetryAfter * float64(time.Second))
		if after <= 0 {
			// The body carries retry_after; the header is the documented
			// fallback and has the same precision.
			if secs, err := strconv.ParseFloat(resp.Header.Get("Retry-After"), 64); err == nil {
				after = time.Duration(secs * float64(time.Second))
			}
		}
		if after <= 0 {
			after = time.Second
		}
		return ambiguousDelivery(&RetryAfterError{After: after, Msg: fmt.Sprintf("discord %s: rate limited, retry after %s", action, after)})
	case resp.StatusCode == http.StatusUnauthorized:
		return ambiguousDelivery(&discordAuthError{action: action, detail: detail})
	case resp.StatusCode < 200 || resp.StatusCode >= 300:
		if resp.StatusCode == http.StatusForbidden {
			return ambiguousDelivery(fmt.Errorf("discord %s: missing access (403 %s); check the bot's permissions in this channel", action, detail))
		}
		return ambiguousDelivery(fmt.Errorf("discord %s: HTTP %d %s", action, resp.StatusCode, detail))
	}
	if result == nil || len(raw) == 0 {
		return nil
	}
	if err := json.Unmarshal(raw, result); err != nil {
		return ambiguousDelivery(fmt.Errorf("discord %s: unexpected response: %w", action, err))
	}
	return nil
}

// redactDiscordSecrets removes credentials from provider-controlled text
// before it reaches an API response or a log line. URL-escaped forms are
// covered because a provider may echo a token from a request path.
func redactDiscordSecrets(text string, secrets ...string) string {
	for _, secret := range secrets {
		if secret == "" {
			continue
		}
		text = strings.ReplaceAll(text, secret, "[redacted]")
		if escaped := url.PathEscape(secret); escaped != secret {
			text = strings.ReplaceAll(text, escaped, "[redacted]")
		}
		if escaped := url.QueryEscape(secret); escaped != secret {
			text = strings.ReplaceAll(text, escaped, "[redacted]")
		}
	}
	return text
}
