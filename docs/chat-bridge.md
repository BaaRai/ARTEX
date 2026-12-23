# Chat Bot (Inbound Chat Bridge)

The chat bot lets an operator talk to ARTEX from a chat app instead of the web UI. Telegram and
Discord are the supported transports. This page covers connecting a bot, who may use it, the task
commands, the main-agent conversation and remote approvals
([issue #5](https://github.com/BaaRai/ARTEX/issues/5)).

Outbound notifications (pushing findings to a chat) are a separate feature under
**System → Notifications** and keep working without the bot.

---

## Setup

Open **System → Chat bot** and pick the transport with the tabs. Both bots can be configured and
run at the same time; each has its own row, allowlists and status.

### Telegram

1. Create a bot with [@BotFather](https://t.me/BotFather) and copy its token. Give ARTEX a bot of
   its own: Telegram allows one consumer per token, so a token already used by another poller or by
   a webhook fails with a conflict error.
2. Paste the token, switch the bot on and save. **Test connection** asks Telegram which bot the
   token belongs to; it sends no message. The status card shows **Online** and the bot's username
   once it is polling.
3. With the allowlist still empty the bot serves no chat. From each chat you want to use (a private
   chat or a group), send the bot any message: it answers once with a refusal that names the chat ID.
4. Add those chat IDs to **Allowed chat IDs** and save. The change applies at once.
5. For a group, also add the user ID of each person who may give the bot commands to **Allowed user
   IDs**. A member who is not listed gets a refusal naming their user ID. The list belongs to the
   bot, not to one group: a listed user can use the bot in every allowed group.

### Discord

1. In the [Discord developer portal](https://discord.com/developers/applications), create an
   application, add a **Bot**, and copy its token. Under **Privileged Gateway Intents**, enable
   **Message Content Intent**: ARTEX always requests it, so until it is enabled Discord closes the
   gateway with code 4013/4014 and the bot cannot connect, even for DM-only use. The intent itself
   only affects guild message text; DM text is not subject to it.
2. Invite the bot to your server with the `bot` scope and the **View Channels**, **Send Messages**,
   **Send Messages in Threads** and **Read Message History** permissions. Replies in a thread need
   **Send Messages in Threads**; Discord ignores **Send Messages** there. Buttons on approval
   messages need no permission beyond the one that lets the bot post in that channel or thread.
3. Open **System → Chat bot**, select **Discord**, paste the token, switch the bot on and save.
   **Test connection** asks Discord which bot the token belongs to; it sends no message. The status
   card shows **Online** once the gateway connection is ready.
4. With the allowlist still empty the bot serves no channel. Message it from each DM or server
   channel you want to use: it answers once with a refusal that names the channel ID.
5. Add those channel IDs to **Allowed channel IDs** and save. These are channel IDs, not server
   IDs: with Developer Mode enabled in Discord, right-click a channel and choose **Copy Channel
   ID**. The change applies at once.
6. For a server channel, also add the user ID of each person who may give the bot commands to
   **Allowed user IDs (servers)** (right-click a member and **Copy User ID**). A member who is not
   listed gets a refusal naming their user ID. The list belongs to the bot, not to one server: a
   listed user can use the bot in every allowed server channel. A DM channel is private and needs
   no user entry.

### Both transports

- Send `/help` to see the commands. `/whoami` shows the chat (channel) ID and your user ID.
- Send `/tasks`, then `/task <id>` to pick the task this chat works on.

## Commands

| Command | What it does |
| --- | --- |
| `/tasks` | The ten most recent tasks (pinned first) with status and finding counts |
| `/task <id>` | Select the task this chat works on. Without an id, show the selected task |
| `/pause [id]` | Pause the task, as the pause button in the web UI does |
| `/resume [id]` | Resume the task. It may be queued if the concurrency limit is reached |
| `/findings [id]` | Finding counts and the ten most severe findings: title, severity and status |
| `/whoami` | The chat ID and your user ID |
| `/help` | The command list |

`[id]` defaults to the selected task. Each chat keeps its own selection, stored in the database, so
it survives a restart and two chats can work on different tasks. The selection is a convenience,
not a limit: like an administrator in the web UI, an allowed user can name any task, for example
`/pause 12`.

Any message that is not a command goes to the **main agent** of the selected task. It is the same
conversation as the task's web chat: the message shows up there, the agent works as it would for a
web message, and when the turn ends the chat is told that it answered, with a link (see
**Text excerpts** below for relaying the answer itself). While the agent is still
answering, a new message is refused; send it again after the answer arrives. Pausing the task stops
the turn in progress, and the chat is told so.

Replies link back to ARTEX when **Link-back URL** is set under **System → Notifications**.

## Approvals

When an interception rule or the target gate asks for a human decision on a task, the request is
sent to every chat that selected the task with `/task`, with **Allow** and **Block** buttons. A
press decides the request as the buttons in ARTEX do, and the approval records name the
chat user as the approver (`telegram:<user id>` or `discord:<user id>`). The message is then edited
to show the outcome and the buttons are removed.

For a target request in required-sandbox mode, the prompt also has an **Allow + egress** button and
previews the host and the addresses recorded on the request. **Allow** clears only the target gate
and writes no scope. **Allow + egress** performs the same transactional grant as the web UI's
**Also allow this target for the task's egress** option: it writes the exact host and the addresses
already shown to the task's egress scope. Those scope rows stay until withdrawn, the proxy may later
connect to a new address for that name, the grant is not limited to the pin's port, and an address
looked up after the press is not included. See [Target-Gate Approval vs. Worker
Egress](SANDBOX.md#target-gate-approval-vs-worker-egress-mvp-behavior). Outside required-sandbox
mode there is no egress choice; Allow only clears the target gate and writes no scope. If an
**Allow + egress** press fails before the decision commits, ARTEX rolls back the decision and the
grant, restores the buttons, and tells the chat user to retry or choose **Allow** without egress.

- The message shows the task, the tool, the agent, the target address for a target request and
  the risk score. The request itself and the rule's reason are free-form, so they are shown only
  with **Send text excerpts** on, filtered.
- The buttons work once, only in the chat and on the message they were sent with, and expire after
  30 minutes. If the request is decided in ARTEX or elsewhere first, or the buttons expire, the
  message is edited and the buttons are removed. After that, decide in ARTEX. Open prompts are tied
  to the bot/API endpoint and sandbox mode they were rendered under. A connection replacement or
  sandbox mode change closes the old buttons without sending the stored approval text to the new
  destination, and a still-pending request is re-pushed with the current disclosure. Telegram rows
  written before connection tracking are accepted only outside required-sandbox mode; in required
  mode they are closed and replaced by a fresh prompt.
- In a group or server channel, only allowed users can press; anyone else gets a notice with their
  user ID. A group or server channel with no allowed users gets no approval requests.
- Requests are looked for every few seconds while the bot is on. When a send is known not to have
  delivered a message, the request is retried on the same connection. An ambiguous outcome is left
  closed so the chat does not get a duplicate prompt: a response lost after the request reached
  the chat app, a non-2xx HTTP error response, a delivered message whose id could not be recorded,
  or a send interrupted before its outcome was known. A non-2xx response is ambiguous because a
  configured API relay may have forwarded the send before returning its own error. The one
  delivered exception is a Telegram Bot API envelope with `ok: true` and a message id: the prompt exists, so
  the row keeps that id and remains usable even when the HTTP status is not 2xx. Discord treats
  only a 2xx response with a message id as delivered; every other Discord response is ambiguous.
  New work is scheduled ahead of retries, and retries rotate by least-recent attempt.

On Discord, the notice for a refused or expired press is an ephemeral message only the pressing
user sees. Telegram shows the same notice as a callback toast. If a save replaces the
configuration while a polled batch is in flight, the old batch is dropped instead of routed; a
Discord user whose acknowledged press was in that batch gets an ephemeral notice to press again.

### Text excerpts

**Send text excerpts** is off by default. Off, everything the bot sends is fixed wording, titles,
statuses, counts and links: a main-agent answer is announced with a link, and an unnamed task is
listed as `(unnamed)` rather than by its description. On, the bot also relays the answer and shows
the description of unnamed tasks, filtered as described below. Turn it on only if the chat may
receive what agents write about the target.

## Security model

- **Only allowlisted chats are served.** A chat that is not listed gets one refusal line, naming its
  chat ID, and is then ignored. The bot remembers up to 1024 refused chats, across saves of the same
  bot; past that it starts over, so a chat may be refused one more time but a new chat always learns
  its ID. An empty allowlist serves no chat at all; that is the state a new bot starts in while you
  collect chat IDs.
- **In a group or server channel, only allowed users give commands.** The sender must also be in
  **Allowed user IDs**, and a shared chat with no allowed users serves nobody. A member who is not
  listed gets one refusal naming their user ID. A private chat (a Telegram private chat or a
  Discord DM) is its own user and needs no entry.
- **An allowed group or server channel is a shared audience.** The user list decides who can give
  commands, not who reads the replies. Every member of an allowed group or channel sees everything
  the bot sends there (task lists, findings, approval requests), including members added later and,
  depending on the chat's history setting, earlier messages too. Allow a shared chat only if every
  member may see that.
- **Allowlisted work has queue priority.** Discord delivers every message the bot can read to the
  gateway, including channels ARTEX does not serve. When the intake buffer fills, messages from
  unallowlisted channels and senders are dropped before allowlisted commands, so that traffic
  cannot displace work from the chats the operator selected. Presses from unallowlisted chats or
  senders are refused before they can reserve queue capacity. Saving an allowlist updates this
  admission snapshot immediately; the next poll refreshes it as well.
- **Summaries and links only by default.** Replies carry task and finding titles, statuses and
  counts, never finding evidence or summaries. Free-form text goes out only with **Send text
  excerpts** on, and then through a filter: code is dropped (fenced and indented blocks, where agents
  put requests, responses and tool output), the task's stored credentials are masked, and so are
  common secret shapes (credentials in URLs, authorization and cookie headers, bearer tokens, JWTs,
  well-known API key formats, `curl -u`, session cookies and `password=…`-style pairs, quoted values
  included). The text is cut to 1500 characters, and the full answer stays in ARTEX. A filter cannot
  know every shape a credential takes, which is why excerpts are opt-in.
- **One-time approval buttons.** Each approval message carries a random nonce in its button data.
  Only the SHA-256 of the nonce is stored, so reading the database does not give a working button.
  A press is checked against the chat, the message, the expiry and whether the nonce was used, and
  the nonce is spent in the same database statement, so a replayed or forwarded press, a second
  press, or a press racing a decision in ARTEX cannot act twice. Presses go through the same access
  rules as messages.
- **Late answers are re-checked.** An answer is dropped if, while the agent worked, the bridge was
  switched off, the chat was removed from the allowlist or, in a group or server channel, the user
  who asked was removed from the user list.
- **No inbound port.** Telegram uses long polling (`getUpdates`) over outbound HTTPS. Discord uses
  an outbound WebSocket gateway connection with the same network guard. Neither transport needs a
  public endpoint.
- **The token is a secret.** It is encrypted at rest with `keys/secret.key` like other stored
  secrets, shown masked in the UI and API, and never written to logs or error messages. A Telegram
  token travels in the API URL path, so changing the API address requires entering the token again;
  a Discord token travels in the `Authorization` header and the gateway identify, and changing the
  API address also requires entering it again. Transport errors keep only the scheme and host of
  the API address.
- **Same network guard as notifications.** Calls refuse loopback and link-local addresses (including
  cloud metadata) unless `ARTEX_NOTIFY_ALLOW_LOCAL=1`, and never follow a cross-host redirect. The
  Discord gateway URL returned by the API is checked with the same dial guard and must stay on the
  configured API host and port, or on Discord's official gateway hosts when the official API is
  used. A relay therefore cannot point the socket at an unrelated destination. For Discord,
  plaintext `http://` and `ws://` endpoints are accepted only for a literal loopback test server
  when that opt-in is set. Telegram also permits a remote `http://` API URL with the opt-in; its
  token travels in the URL path, so use HTTPS for every non-loopback Telegram endpoint.
- **Connection-bound delivery.** Approval buttons and deferred answers belong to the bot and API
  connection that received the request, and approval prompts also bind the sandbox mode they were
  rendered under. Replacing the connection or changing the sandbox mode closes the old buttons
  without sending their stored text to the new destination, and a late answer is dropped instead
  of following the replacement. Telegram approval rows written before connection tracking have no
  fingerprint and are accepted only outside required-sandbox mode; in required mode they are closed
  and replaced by a fresh prompt. Outside required mode such a row remains usable across an API
  replacement, and its expiry cleanup can send stored text through the replacement endpoint.
  Review pending Telegram approvals before changing its API endpoint.
- **No replays.** The update cursor is committed before a batch is acted on, so a crash loses a
  batch rather than running it twice. Messages older than two minutes when they reach ARTEX (for
  example a backlog queued while ARTEX was down) are dropped and logged instead of executed.
- **Message text is not logged.** Logs (tag `[tgbot]` for Telegram, `[discord]` for Discord) record
  the chat, the sender and the decision, plus which user paused, resumed or messaged which task.

## Configuration changes

Saving the form takes effect immediately, without a restart: a poll in progress is interrupted and
the new configuration is read. A new token clears the update cursor, because Telegram update IDs
are per bot and Discord gateway sessions belong to the previous bot. A batch fetched under a
configuration that was replaced during the poll is dropped. Leaving the API URL blank and entering
the transport's built-in default are the same connection: they keep the same gateway session and
approval fingerprint.

For Discord, changing the token or API address also replaces the gateway connection. Other saves
keep the same gateway and its queued events, while switching the bridge off stops it. Approval
messages are bound to the connection and sandbox mode that sent them: after a replacement or mode
change, their buttons are closed without sending the stored text to the new destination, and a
still-pending request is pushed again on the new connection with a fresh nonce and current
disclosure. Legacy Telegram rows without a connection fingerprint are accepted only outside
required-sandbox mode and keep the older behavior described above. ARTEX always requests the
**Message Content Intent**, so the bot must keep it enabled even for DM-only use: until it is,
Discord closes the gateway with code 4013/4014, the status shows an error and the connection
retries after a few minutes. The intent itself only affects guild message text.

**Upgrade and rollback.** Connection tracking and approval retry add migrations 0050 through
0052. An ARTEX image that predates them cannot open the migrated database, even with both bridges
off. Migration 0052 also reclassifies every ID-less `send-failed` approval as `send-ambiguous`,
including failures that happened before delivery. Those approvals are intentionally not retried on
the same connection after the upgrade; review the affected pending requests and decide them in
ARTEX. The sandbox-mode approval fingerprint closes open prompts once after the upgrade; a
still-pending request is re-pushed with the current disclosure. Roll back with an image that
contains those migrations, or restore a verified pre-upgrade database backup; writes made after
that backup are not preserved by the restore.

## API

All routes require the administrator JWT.

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/api/chat-bridges` | Every transport with its masked configuration, allowlist and live status |
| `PUT` | `/api/chat-bridges/{kind}` | Save `enabled`, `config`, `allowed_chats`, `allowed_users` and `share_text`; omitted fields keep their stored value |
| `POST` | `/api/chat-bridges/{kind}/test` | Check the stored token and return the bot identity |

`kind` is `telegram` or `discord`. `config` follows the notification channel convention: a masked
value sent back unchanged keeps the stored secret, and an empty string clears a field. Both
transports use `bot_token` and the optional `base_url`. Telegram's `base_url` points at a
self-hosted Bot API server; Discord's points at a relay or compatible API and defaults to
`https://discord.com/api/v10`. The live `status.state` is `off`, `connecting`, `online` or `error`,
with `last_error` when it fails.