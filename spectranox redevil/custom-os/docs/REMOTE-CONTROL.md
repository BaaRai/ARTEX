# Remote control: what changed

This file is a dated note. The contract of the link is `live-build/security/REMOTE-CONTROL.md`;
the steps to make it live are `docs/REMOTE-CONTROL-LIVE-SETUP.md`.

## 2026-12-24: the link is a working part of the OS

Before, the link only ran inside the conversation page, so the laptop was connected only while
that page was open. Now:

- **A link with no window.** `spectranox-chat --link` keeps the laptop connected. It is meant to be
  started at login. While remote control is off it ends at once: no link is built and nothing is
  sent anywhere. It ends by itself when remote control is turned off or the license stops
  including it. (At first it ran in the session of the person who is logged in; since the next
  note below it is a root service.)
- **The login entry.** `spectranox_remote.autostart_entry()` returns the text of the login entry
  (file name `spectranox_remote.AUTOSTART_NAME`). The home screen package installs it; this
  package writes nothing to `/etc`.
- **One program carries the link.** A lock (`link.lock` beside `link.json`) makes sure a message
  from the website is never run twice. While the conversation page is open, the page carries the
  link, so Allow and Deny on the page reach the step that asked; when the page closes, it hands the
  link back to the windowless program. The hand-over never happens in the middle of a step.
- **State for other programs.** `$XDG_RUNTIME_DIR/spectranox/remote-link.json`, mode 0600:
  `{"on": bool, "online": bool, "updated": <epoch seconds>}`. Written when on or online changes and
  about once a minute; taken away when the program ends. Missing means off.
- **A small interface** in `spectranox_remote` for Settings, the top bar, the terminal and the AI:
  `remote_is_on()`, `remote_set_on(bool)` -> `{"ok", "code", "reason"}`, `remote_status()` ->
  `{"on", "online", "account", "code", "reason"}`. `reason` is always one of seven fixed sentences
  (off, on and connected, connecting, not signed in to an account, the license does not include
  remote control, the website cannot be reached right now, cannot be used from this user account).
  The service's own words are never shown; they go to the detail log (part `remote`).
- **Calm waiting.** When the website or the database does not answer, the link waits 30 seconds,
  then twice as long each time, at most 5 minutes. (Before, it tried again every second once it had
  signed in.) Turning it off does not wait for that.
- **Saving is safe between programs.** The on/off setting and what the link remembers are changed
  under a lock, so one program cannot write an older "on" back over a newer "off".

Nothing in the safety rules changed: off by default, one user's own area, Allow/Deny for actions,
nothing without the license and the account.

Tests: `llm/test_remote_link_state.py` (run with `python3 -m unittest test_remote_link_state`).

### Still to decide or to see on a real start

- Both points that stood here are closed by the next note: an ordinary user now uses the
  conversation page and remote control through the root control service, and Allow or Deny on
  the page reaches a step whichever program runs it.

## 2026-12-24 (later): it works for an ordinary desktop user

The fault: the conversation store (`/var/lib/spectranox/chat`, 0700 root) and the proof of the
license (0600 root) are for root only, and both programs ran as the desktop user. So an ordinary
user could use neither the conversation page nor remote control. The two permissions were NOT
loosened. A user's programs now ask the root control service, the same way Settings does.

- **The link is a root service.** `live-build/security/units/spectranox-remote-link.service`
  runs `spectranox-chat --link` as root. It is not enabled: the control service starts it when a
  person turns remote control on and stops it when it is turned off. It ends at once while remote
  control is off. Only a fault starts it again, 30 seconds later, then later each time up to
  5 minutes, at most 5 times in 10 minutes. Stopped right after "off", it still tells the account
  that the laptop is off.
- **Whose conversations.** Remote control belongs to the person who turned it on. The root service
  carries that person's conversations and nobody else's. While it is on, another user of the
  laptop cannot take it over (they get "Remote control cannot be used from this user account.");
  anyone may turn it off.
- **Operations of the control service** (socket, caller taken from the socket, one budget per user
  and minute for each kind):

  | Operation | Fields | Answer | Per minute |
  |---|---|---|---|
  | `remote.status` | none | `{"on","online","account","code","reason"}` | 120 |
  | `remote.set` | `on` (yes/no) | `{"ok","code","reason"}` | 10 |
  | `chat.list` | none | `{"sessions": [...]}` | 600 (reads together) |
  | `chat.read` | `sid`, `after` | `{"meta","items","more"}`, at most 200 items | 600 (reads together) |
  | `chat.create` | `title` | `{"sid"}` | 300 (changes together) |
  | `chat.append` | `sid`, `item` | `{"item"}` | 300 (changes together) |
  | `chat.state` | `sid`, `state` | `{"state"}` | 300 (changes together) |
  | `chat.answer` | `sid`, `ask`, `allow` | `{"ok"}` | 300 (changes together) |

  Who may call: the same rule as every other operation (root, or a user id from `socket_min_uid`,
  1000). A request with any other field is refused, so a caller cannot name a user: the folder is
  picked from the user id the system reports for the caller. Each user has an own folder,
  `chat/users/<uid>/`; root keeps `chat/sessions/`. `chat.append` takes only what a user's program
  writes itself (user, ai, tool, ask, note); every text is cleaned and cut by the service; an
  answer goes through `chat.answer`, where the first one wins.
- **Turning on is refused** with a fixed sentence when the license does not include remote control
  ("Your license does not include remote control.") or no account is linked ("You are not signed
  in to an account."): the laptop has no proof of its license, or it is not registered to an
  account (an account made on the website, or a sign-in before, counts as linked). The same holds
  for root. New sentences: "Spectranox is not ready yet. Try again in a moment." (the control
  service did not answer), "Remote control could not be started. Restart the computer and try
  again.", "Too many requests were sent in one minute. Wait a minute and try again."
- **`remote_is_on()`, `remote_set_on()`, `remote_status()`** work for root directly and for a user
  through those operations. **`remote_status()` is the one function other programs should call.**
- **The state file.** The root service writes `/run/spectranox/remote-link.json`, mode 0644, with
  only `{"on","online","updated"}` (no account, no ids). A program of a root session writes the
  file in `$XDG_RUNTIME_DIR/spectranox/` IN ADDITION, as before (0600). Reading: the file of the
  session when it is there, otherwise the file for everyone.
- **The conversation page as a user** (`spectranox-chat --open`) keeps and reads the conversations
  through the service and never opens the store. It does not carry the link.
- **Allow and Deny.** An answer is written into the conversation, and the step that waits reads it
  there (it looks twice a second). So the person at the laptop can answer a step the root service
  runs for the website, and the website can answer a step the page runs. The first answer wins.
  With no answer in 10 minutes the step is denied, as before.
- **Two programs, one conversation.** While one program is in the middle of a step in a
  conversation, the other answers "busy" for it. A lock on a file in the store keeps two programs
  from giving two items the same number.
- **After a restart** the service is not started by itself. The login entry
  (`spectranox-chat --link`, now run as the user) asks the control service to start it again when
  remote control is on; only the login of the person it belongs to does that.

Tests: `llm/test_remote_for_users.py` (`python3 -m unittest test_remote_for_users`).

### To see on a real start

- The top bar reads `$XDG_RUNTIME_DIR/spectranox/remote-link.json` today. For an ordinary user
  that file is no longer written (no program of the user carries the link), so the light stays
  dark until the top bar reads `/run/spectranox/remote-link.json` or calls `remote_status()`.
- The steps the website asks for run as root in the service (with Allow/Deny as always), not as
  the desktop user.

## 2026-12-24 (evening): remote control and the AI Chat page are for the paid plans

The owner's decision: remote control is for the paid plans only (Security and Ultimate). A person
on the Free plan still sees the chat and the remote control options, switched off, with an
upgrade screen.

- **One function decides.** `spectranox_remote.remote_included()` returns
  `{"included", "edition_label", "code", "reason"}`. Every screen, the terminal command and the
  root service ask it; nothing else looks at the edition. The rule:
  - a license that is not usable right now (ended, stopped, this computer blocked) includes
    nothing: code `ended`, "Your license is not active right now, so remote control and the AI
    Chat page cannot be used.";
  - a computer with no license does not have it: code `plan`;
  - for a usable license the vendor's signed switch `features.remote` decides when it is there.
    Only a plain yes turns it on (so the vendor can give it to a Free license), anything else
    turns it off (code `license` for a paid edition, "Your license does not include remote
    control.");
  - when the signed config says nothing, it comes with the editions of rank 2 and higher
    (Security, Ultimate) and not with the Free edition: code `plan`, "Remote control and the AI
    Chat page come with Security Edition and Ultimate Security Edition.";
  - anything that cannot be read counts as not included.
- **The root service is the gate.** `remote.set` on is refused as before (code `license`, or the
  new code `ended`), and `chat.create` and `chat.append` are now refused too (code `license`,
  with the sentence of the reason). Nothing is created or stored. Reading old conversations and
  turning remote control off are never refused. A screen is never the gate.
- **Settings, Privacy and feedback, Remote control.** For a license without it the section is
  shown as before, with the switch and "Open the AI Chat page" switched off (not hidden), the tag
  "Paid feature" beside the heading (not for a license that only ended), the one line, and the
  button "See plans and upgrade", which shows the plans on the License page. For a license that
  includes it nothing changed.
- **The conversation page** (`spectranox-chat --open`, also the home screen's "Spectranox AI
  Chat") opens for every license. For one without it the layout is shown with every control
  switched off, and over it a panel: a lock, "A paid feature", the one line, the two plan names
  (with their prices once the website has answered; the page never waits for that), the button
  "See plans and upgrade" (it starts `spectranox-settings --page plans`, a fixed list of
  arguments) and the plans address of the website as text. For a license that ended the heading
  is "Your license is not active" instead. The page's own server refuses every
  request that would read, create, send or change something (`/api/plan` and `/api/plan/open`
  are the two it answers), so no message is sent, no conversation is made and nothing goes to
  the website. The page looks at the plan again every few seconds: after an upgrade it unlocks
  by itself, and it locks when a license ends.
- **The terminal.** `spectranox remote on` on such a license prints the fixed sentence and
  "To see the plans, type: spectranox-settings --page plans" and ends with 1, as every refusal
  of the command does. `spectranox remote status` prints "Remote control is not part of this
  plan." and the same line, and ends with 0.
- **Decided here, for the owner to confirm:** a computer with no license stays without it even
  when a signed switch for everybody says yes (remote control needs a license and an account
  behind it anyway).

Tests: `llm/test_remote_paid_only.py` (`python3 -m unittest test_remote_paid_only`), and the
section of Settings in `llm/test_settings_cover_and_remote.py`. Pictures:
`reports/integration-2026-12-24/paid-*.png`.
