# Emergency protocols page (Settings app): design brief

Date: 24 December 2026. For the writer who builds the page in
`live-build/home-ui/spectranox-settings.py`. Nothing in the project was changed to write this brief.

Files that belong to this brief (same folder):

| File | What it is |
|---|---|
| `settings-page-texts.json` | Every text of the new page, exact. Copy the strings from it, do not retype them. All of them passed `plain_text_checks.problems_in` in the builder on 24 December. |
| `design-new-icons.png`, `design-new-icons.py` | The 15 new line icons, drawn with the same stroke as the app's own icons, and the code that drew them (copy the branches into `draw_icon`). |
| `before-normal-1366x768.png`, `before-locked-…`, `before-carried-…`, `before-armed-…` | Today's page in each of its four states at 1366x768. |
| `before-normal-whole-page.png`, `before-armed-whole-page.png` | Today's whole page (tall window). |

## 1. What must not change

- The page never runs a command. It shows commands and copies them to the clipboard. Nothing else.
- `_protocol_state()`, `PROTO_ARMED`, `PROTO_LOCKED`, `PROTO_CARRIED`, `SPECTRANOX_PROTO_STATE` and the
  order armed > locked > carried > normal stay as they are. `_render_protocols()` stays the function that
  `render()` calls; the banner is rebuilt through a `Slot` when the state changes, as today.
- `llm/spectranox-protocol.py` and `llm/spectranox_doomsday.py` are not touched by this page work.
- The sidebar entry, the page id `protocols` and the `--page protocols` picture mode stay.

## 2. What real products do (references used for comparison, nothing copied)

| Reference | What makes it read as professional | Used here as |
|---|---|---|
| Apple, "About Lockdown Mode" (support.apple.com/105120) and the Lockdown Mode settings screen it describes | One sentence on who it is for; limits as a list grouped by area with a bold label each; a closing "what still works"; turning on as numbered steps with a second confirmation | "Use it when…" promise line; "What it switches off" as labelled icon rows; "What stays"; numbered "How to start" |
| Tails, "Shutting down Tails" (tails.net/doc/first_steps/shutdown) | Two methods under two equal headings so they can be compared; the risky one states its consequence calmly, no shouting | Two cards with the same four blocks in the same order; consequences in plain sentences, no capitals |
| GrapheneOS duress password (forum thread on rewording its settings text, Android Authority article) | Users asked for the plain word "irreversibly" in place of a technical description | The tags "Reversible" / "Made to last" on the cards |
| Bitwarden, "Recovery Code for Two-Step Login" (bitwarden.com/help/two-step-recovery-code) and 1Password Emergency Kit (support.1password.com/emergency-kit) | The recovery code has its own section; "print it, keep the paper safe"; what happens when it is used, as steps | The section "Recovering from doomsday": the code row first, then the steps |
| Windows Security "Security at a glance" (Microsoft support overview; meanings of the green / yellow / red badges from a secondary guide) | One status line with an icon and a colour per state, readable without reading the text | The state banner: icon tile + colour + title |
| GitHub repository settings "Danger Zone" and GitHub Primer "delete" pattern | Destructive actions sit in a red-outlined box apart from the rest; colour is never the only signal, a text label says it too | The Doomsday card has the red outline and the text tag "Made to last" |
| Mullvad "Lockdown mode" and Proton VPN "permanent kill switch" help pages | One-line statement of what is blocked and until when | The one-line promise under each card title |

Not found: the exact on-screen strings of the Mullvad and Proton apps and of the GrapheneOS screen (only help
pages and discussions were readable), and the layout of GitHub's danger zone rows was taken from general
knowledge, not from a page read today.

What today's page lacks against these: no state colour or icon (the state is a text row like any other), the
commands look like headings, limits and steps are paragraphs, the permanent protocol looks the same as the
reversible one, and the recovery code has no place of its own.

## 3. The page, top to bottom

Column width: add `"protocols": 860` to `PAGE_WIDTH` (as the Plans page). All sizes below are design px, to be
passed through `self.px()` / the CSS `px()`.

```
+----------------------------------------------------------------------------------+
| Emergency protocols                                              (page-title)    |
| Two emergency switches on this computer that cut it off from ... (page-desc)     |
|                                                                                  |
| +------------------------------------------------------------------------------+ |
| | [icon]  Lockdown active                                       STATE BANNER   | |
| | [tile]  All networks and ports are down.                                     | |
| |         To bring them back, run this in the root terminal:                   | |
| |         [ sudo protocol lockdown stop        [copy] Copy ]                   | |
| +------------------------------------------------------------------------------+ |
|                                                                                  |
| The two protocols                                                 (section)      |
| +-------------------------------------+ +-------------------------------------+ |
| | [tile] Lockdown        (Reversible) | | [tile] Doomsday      (Made to last) | |  <- red outline
| | Use it when you want this ...       | | Use it when this computer must ...  | |
| |-------------------------------------| |-------------------------------------| |
| | WHAT IT SWITCHES OFF                | | WHAT IT SWITCHES OFF                | |
| | (w) Wi-Fi                           | | (w)(b)(m)(n)(#) Everything lockdown | |
| |     Airplane mode is turned on ...  | |     switches off ...                | |
| | (b) Bluetooth                       | | (d) Network drivers                 | |
| | (m) Mobile data                     | | (a) Network and local AI services   | |
| | (n) Wired network                   | | (k) The license of this computer    | |
| | (#) All traffic and ports           | | (r) After a restart                 | |
| |-------------------------------------| |-------------------------------------| |
| | WHAT STAYS                          | | WHAT STAYS                          | |
| | (f) Your files                      | | (f) Your files                      | |
| | (s) This session                    | | (s) This session, until you restart | |
| |                                     | | (u) On a live USB without persist.  | |
| |-------------------------------------| |-------------------------------------| |
| | HOW TO START                        | | HOW TO START                        | |
| | (1) Open the root terminal: ...     | | (1) Open the root terminal: ...     | |
| | (2) Run this command:               | | (2) Run this command:               | |
| |     [ sudo protocol lockdown  Copy ]| |     [ sudo protocol doomsday  Copy ]| |
| | (3) It says what it is about ...    | | (3) Read what it is about to do ... | |
| |                                     | | (4) With recovery on, it shows ...  | |
| | To see the plan first, ...          | | To see the plan first, ...          | |
| |     [ ... lockdown --dry-run  Copy ]| |     [ ... doomsday --dry-run  Copy ]| |
| |-------------------------------------| |-------------------------------------| |
| | HOW TO UNDO                         | | HOW TO UNDO                         | |
| | Run this in the root terminal:      | | Only its owner can undo it, ...     | |
| |     [ ... lockdown stop       Copy ]| |     [ ... doomsday stop       Copy ]| |
| | It puts back exactly what ...       | | See the recovery steps  (link)      | |
| +-------------------------------------+ +-------------------------------------+ |
|                                                                                  |
| Recovering from doomsday                                          (section)      |
| +------------------------------------------------------------------------------+ |
| | (p) Your recovery code                                                       | |
| |     It is shown once, when you start doomsday ...                            | |
| |------------------------------------------------------------------------------| |
| | (t) Before a restart                                                         | |
| |     Run this in the root terminal. It asks for the recovery code.            | |
| |     [ sudo protocol doomsday stop   Copy ]                                   | |
| |------------------------------------------------------------------------------| |
| | (r) After a restart                                                          | |
| |     Doomsday also deactivates the license, so ... To get back in:            | |
| |     (1) At the boot menu press e, add this word ...   [ spectranox-noactivate ]| |
| |     (2) Open the Spectranox Root Terminal.                                   | |
| |     (3) Run this command. It asks ...   [ sudo protocol doomsday stop Copy ] | |
| |     (4) Restart once more.                                                   | |
| |     Write these four steps down with your recovery code: ...                 | |
| |------------------------------------------------------------------------------| |
| | (v) What recovery brings back                                                | |
| |------------------------------------------------------------------------------| |
| | (u) On a live USB without persistence                                        | |
| +------------------------------------------------------------------------------+ |
|                                                                                  |
| Good to know                                                      (section)      |
| +------------------------------------------------------------------------------+ |
| | (o) Who can run them                                                         | |
| | (t) See the plan first                                                       | |
| | (l) If recovery is switched off on this computer                             | |
| +------------------------------------------------------------------------------+ |
| What they do not protect against                     (bold line, 15 px, soft)    |
| +------------------------------------------------------------------------------+ |
| | (!) A driver built into the kernel                                           | |
| | (!) Someone with the computer in hand                                        | |
| | (!) Raw frames on a link forced back up                                      | |
| +------------------------------------------------------------------------------+ |
+----------------------------------------------------------------------------------+
```

The old headings "Current state", "Lockdown — reversible", "Doomsday — permanent", "How to run them" and the
helper `_when()` go away; their content moves as listed in section 8.

## 4. Elements

### 4.1 State banner

A box directly under the page head, margin-top 18, no section heading above it. Class `proto-banner` plus one
of `good`, `warn`, `info`, `danger`. Padding 14 / 16, radius 11, border 1 px. Inside, a horizontal box,
spacing 14:

1. Icon tile: 44 x 44, radius 10, background = the state colour at 16 %, the icon 22 px in the state colour,
   centred. `valign` START.
2. A vertical box, spacing 3: the title (16 px, weight 700, in the state colour), the text (14 px, white
   `TEXT`, wrap, `chars=70`), then, when the state has a command, margin-top 8: the caption (13.5 px, `SOFT`),
   and under it the command chip (4.3) with `halign` START. For "armed" a link button
   (`self.button(text, "link", …, write=False)`) sits under the chip, margin-top 4; it calls
   `self.reveal(self.proto_recovery_section, "protocols")`.

| State | Class | Colour (border 55 %, background 10 %) | Icon / fallback | Title | Text | Action |
|---|---|---|---|---|---|---|
| normal | `good` | `GOOD` #4deb9e | `shield` / `check` | Normal | No lockdown is in force. Networking is under the usual control. | none |
| locked | `warn` | `WARN` #ffc857 | `netoff` / `warning` | Lockdown active | All networks and ports are down. | caption "To bring them back, run this in the root terminal:" + chip `sudo protocol lockdown stop` |
| carried | `info` | `ACCENT` #1d8fff | `restart` / `info` | Lockdown interrupted by a restart | A lockdown was in force when this computer was last shut down. The start-up clears it by itself. | caption "If the network is still off, run this in the root terminal:" + chip `sudo protocol lockdown stop` |
| armed | `danger` | `ERROR` #ff7385 | `lock` / `warning` | Doomsday armed | This computer is under the doomsday lockdown. It is cut off from every network until its owner recovers it. If this system was started from a USB stick that keeps no changes (a live USB without persistence), a restart ends the lock. | caption "To recover with the recovery code, run this in the root terminal:" + chip `sudo protocol doomsday stop`; link "See the recovery steps" |

Red appears only in the armed banner and on the Doomsday card. Amber is the app's existing warning colour and
is used for the lockdown that can be undone.

### 4.2 The two protocol cards

A `Slot` (`self.proto_cards_slot`) holding one box. Its signature is `self.sig("proto-cards", side)` where
`side` is True when the page column is at least `self.px(640)` wide. Side by side: a horizontal box,
spacing 14, `set_homogeneous(True)`, Lockdown left, Doomsday right, and one `Gtk.SizeGroup(VERTICAL)` per block
(head, off, stays, start) shared by the two cards, so the four block headings stand on the same lines (the way
the plan cards do it). Stacked: a vertical box, spacing 14, Lockdown first, no size groups. The switch is
decided in a `size-allocate` handler on the page column that compares `side` with the last value and, when it
changed, calls the slot update from `GLib.idle_add` (never inside the allocation itself). The decision is a
pure function for the tests: `protocol_cards_side_by_side(column_px, s)` -> `column_px >= round(640 * s)`.

Card: class `card proto` (Lockdown) or `card proto danger` (Doomsday, border `rgba(255,115,133,0.55)`). Each
block is a box with class `pad` (padding 14 / 16); a hair line (`self.hair`) between blocks.

Block "head": a horizontal line: icon tile 36 x 36, radius 9 (Lockdown: background `rgba(29,143,255,0.16)`,
icon `netoff` 18 px in `ACCENT`; Doomsday: background `rgba(255,115,133,0.16)`, icon `lock` 18 px in `ERROR`),
then the title (17 px, weight 700, class `plan-name` can be reused), then at the end the tag: Lockdown
`self.chip("Reversible", "blue")`, Doomsday `self.chip("Made to last", "danger")` (new chip kind, 4.6). Under the
line, margin-top 8: the promise, class `soft`, wrap, `chars=34`.

Block title (all four): 12.5 px, weight 700, letter-spacing 1 px, `SOFT`, written in capitals by the code
(`text.upper()`), margin-bottom 8. Class `proto-block`.

Block "What it switches off" and "What stays": icon rows (4.4), spacing 10 between rows. In the Doomsday card
the first row of "What it switches off" is the icon strip: five 16 px icons in a row with spacing 8 (`wifi`,
`bluetooth`, `mobile`, `wired`, `wall`), under them the title "Everything lockdown switches off" and its text.
The Doomsday card's "What stays" block ends with the row "On a live USB without persistence" (icon `usb`).

Block "How to start": numbered steps (4.5). After the last step, margin-top 10: the caption "To see the plan
first, changing nothing:" (class `soft`) and the `--dry-run` chip.

Block "How to undo": Lockdown: caption, chip, then the three sentences of `lockdown.undo_lines` each as its own
`soft` label, spacing 4. Doomsday: caption, chip, link button "See the recovery steps" (same action as the
banner link).

### 4.3 Command chip with Copy button

New helper `self.command_chip(command, copy=True)`: a horizontal box, class `cmd` (background
`rgba(255,255,255,0.05)`, border 1 px `LINE`, radius 8, padding 5 / 6 / 5 / 10, spacing 10), `halign` START.
Inside: the command as a label with classes `mono` and `title`, `selectable=True`, no wrap; then, when `copy`,
a button with class `copy` (4.6) holding the icon `copy` 14 px and the label "Copy", tooltip "Copy this
command, then paste it in the root terminal". The button is made with `write=False`: it must work when the
settings service is not running, which is the case while doomsday is armed.

Click: `Gtk.Clipboard.get(Gdk.SELECTION_CLIPBOARD).set_text(command, -1)` and `.store()`; the button label
becomes "Copied" and its icon `check` for 2 seconds (`GLib.timeout_add_seconds`; the callback must do nothing
when the button was destroyed by a rebuild). In `--demo` mode it also prints `COPY <command>` to standard
output, the way `open_url` prints `OPEN`. The click goes through one method, `self._copy_command(command)`,
which accepts only a string that is a value of `PROTOCOL_COMMANDS` and does nothing for anything else.

`PROTOCOL_COMMANDS` (module level, the only place the six commands are written):

| Key | Command |
|---|---|
| `lockdown_start` | `sudo protocol lockdown` |
| `lockdown_plan` | `sudo protocol lockdown --dry-run` |
| `lockdown_stop` | `sudo protocol lockdown stop` |
| `doomsday_start` | `sudo protocol doomsday` |
| `doomsday_plan` | `sudo protocol doomsday --dry-run` |
| `doomsday_stop` | `sudo protocol doomsday stop` |

The boot word `spectranox-noactivate` is shown with `command_chip(word, copy=False)`: it is typed at the boot
menu, where nothing can be pasted.

### 4.4 Icon row

New helper `self.icon_row(parent, icon, title, text, fallback="dot", kind=None)`: horizontal box, spacing 10;
the icon 16 px, `valign` START, margin-top 2, colour `SOFT` (class `soft`), or `WARN` when `kind="warn"`; then
a vertical box, spacing 1: title (14 px, `TEXT`, weight 600) and text (13.5 px, class `soft`, wrap, `xalign` 0,
`hexpand`; `chars=30` in the half-width cards, `chars=70` in full-width cards). Returns the row.

In the full-width cards (Recovery, Good to know, limits) each icon row sits in a box with class `row`
(padding 9 / 16) and a hair line before every row but the first, like `self.row` does.

### 4.5 Numbered steps

New helper `self.steps(parent, items)`; an item is a text or a pair (text, widget). Per step a horizontal box,
spacing 10: the number in a 20 x 20 circle (class `step-num`: border 1 px `LINE`, radius 999, 12.5 px,
weight 700, `SOFT`, centred, `valign` START), then a vertical box, spacing 6, with the text (14 px, `TEXT`,
wrap) and, when given, the widget (a command chip) under it with `halign` START. Spacing between steps 10.

### 4.6 New CSS (add to `settings_css`, in the file's style)

```
.spx-settings .proto-banner            padding 14/16; radius 11; border 1px
.spx-settings .proto-banner.good       background rgba(77,235,158,0.10);  border-color rgba(77,235,158,0.55)
.spx-settings .proto-banner.warn       background rgba(255,200,87,0.10);  border-color rgba(255,200,87,0.55)
.spx-settings .proto-banner.info       background rgba(29,143,255,0.10);  border-color rgba(29,143,255,0.55)
.spx-settings .proto-banner.danger     background rgba(255,115,133,0.10); border-color rgba(255,115,133,0.55)
.spx-settings .proto-title             font-size 16; weight 700          (+ .good / .warn / .accent / .error colour)
.spx-settings .accent                  color ACCENT                       (new colour class)
.spx-settings .proto-tile              radius 10                          (+ .good/.warn/.info/.danger backgrounds at 16 %)
.spx-settings .card.proto.danger       border-color rgba(255,115,133,0.55)
.spx-settings .proto-block             font-size 12.5; weight 700; letter-spacing 1; color SOFT
.spx-settings .chip.danger             border-color rgba(255,115,133,0.55); color ERROR; background rgba(255,115,133,0.12)
.spx-settings .cmd                     background rgba(255,255,255,0.05); border 1px LINE; radius 8; padding 5 6 5 10
.spx-settings button.copy              transparent; border 1px LINE; radius 7; padding 3 9; font-size 13; weight 600; color TEXT
.spx-settings button.copy:hover        background ROW_HOVER
.spx-settings .step-num                border 1px LINE; radius 999; min-width 20; min-height 20; font-size 12.5; weight 700; color SOFT
```

No gradients, no shadows, no new fonts.

## 5. Icons

The Settings app does not use the icon theme: it draws its own line icons in `draw_icon` (20 x 20 grid, stroke
1.6, round caps). The new page does the same, so the pictures are the same on the builder, on run 15 and on
any later image, whatever theme is installed. Fifteen names are new; their drawing code is in
`design-new-icons.py` (function `glyph`, one branch per name) and the result is in `design-new-icons.png`.

Fallback rule: add a module-level set `DRAWN_ICONS` with every name `draw_icon` knows, and a function
`icon_or(name, fallback)` that returns `name` when it is in the set, else `fallback`. Every icon of this page
is made through it. The fallback is always one of the icons the app has today.

| Where | Icon | Fallback | Theme icon of the same meaning (present in the builder's Adwaita; for reference, not used) |
|---|---|---|---|
| Banner normal | `shield` (exists) | `check` | security-high-symbolic |
| Banner locked; Lockdown card tile | `netoff` (new) | `warning` | network-wireless-offline-symbolic |
| Banner carried; row "After a restart" (both places) | `restart` (new name, same drawing as `updates`) | `info` | system-reboot-symbolic |
| Banner armed; Doomsday card tile; row "If recovery is switched off" | `lock` (exists) | `warning` | changes-prevent-symbolic |
| Wi-Fi | `wifi` (new) | `dot` | network-wireless-symbolic |
| Bluetooth | `bluetooth` (new) | `dot` | bluetooth-symbolic |
| Mobile data | `mobile` (new) | `dot` | network-cellular-symbolic |
| Wired network | `wired` (new) | `dot` | network-wired-symbolic |
| All traffic and ports | `wall` (new) | `shield` | none (no firewall symbolic icon in the builder) |
| Network drivers | `driver` (new) | `dot` | none |
| Network and local AI services | `ai` (exists) | `dot` | none |
| The license of this computer | `key` (exists) | `dot` | dialog-password-symbolic |
| Your files | `files` (new) | `check` | folder-symbolic |
| This session | `screen` (new) | `check` | none checked |
| On a live USB without persistence (both places) | `usb` (new) | `info` | media-removable-symbolic |
| Your recovery code | `paper` (new) | `key` | document-print-symbolic |
| Before a restart; See the plan first | `terminal` (new) | `info` | utilities-terminal-symbolic |
| What recovery brings back | `check` (exists) | `dot` | object-select-symbolic |
| Who can run them | `person` (new) | `info` | none checked |
| The three limits | `warning` (exists), colour `WARN` | `info` | dialog-warning-symbolic |
| Copy button | `copy` (new); `check` after a click | `dot` | edit-copy-symbolic |

Checked in the builder on 24 December: the theme names in the last column exist in
`/usr/share/icons/Adwaita`; `emblem-ok-symbolic`, `firewall-symbolic` and
`preferences-system-firewall-symbolic` do not. The run 15 image's theme was not looked at, which is the reason
the page draws its own icons.

## 6. Texts

All texts are in `settings-page-texts.json`. Rules for the writer:

- Put them in the program as named constants or one dict (`PROTOCOL_TEXT`), built into a pure function
  `protocols_view(state)` that returns the whole page as data: `head`, `banner` (kind, icon, fallback, title,
  text, caption, command, link), `cards` (two dicts with tag, title, promise, off, stays, steps, plan command,
  undo), `recovery`, `good`. The GTK code only draws that data. This is the app's own three-layer rule and it
  lets the tests read every text without a display.
- Captions that end with a colon stand directly above a command chip. They are the only texts that do not end
  with a full stop.
- "DOOMSDAY" (the word to type), "y", "Proceed?", "e", "Ctrl+X", "'linux'" and "--dry-run" are written exactly
  as the command writes them.

## 7. Sizes and 1366x768

- At 1366x768 the app's scale is 0.816 (`min(768/941, 1366/1672)`). The sidebar takes 220 px, the page area is
  1146 px, the column is 860 x 0.816 = 702 px: the two cards stand side by side, about 344 px each.
- The page scrolls vertically, as today (`_page_scroller`, never a horizontal scroll bar). The first screen at
  1366x768 must show, without scrolling: the page head, the whole banner in every state, both card heads with
  their promise, and at least the first two rows of "What it switches off".
- Column narrower than 640 design px (a window made narrow by hand): the cards stack, Lockdown above
  Doomsday, and the size groups are dropped.
- Nothing may be cut off or ellipsized: every text wraps; the command chips do not wrap and the longest one
  (`sudo protocol doomsday --dry-run`, 32 letters and spaces) must fit a 344 px card with its Copy button. If it does
  not fit in the picture, put the Copy button under the command inside the chip; do not shorten the command.
- Spacing: section heading margins as `self.section` (28 above, 10 below); 14 between the two cards; block
  padding 14 / 16; 10 between rows and between steps; banner 18 under the page head.

## 8. Every fact of today's page and where it is now

| Today's text (short) | New place |
|---|---|
| On-device kill switches … every network, wired, wireless and everything between. Run them from a root terminal. | Page description |
| Normal / No lockdown is in force; networking is under the usual control. | Banner normal |
| Lockdown active / All networks and ports are down. Bring them back with: sudo protocol lockdown stop. | Banner locked + chip |
| Lockdown interrupted by a restart / … The start-up clears it by itself; if the network is still off, run … | Banner carried + caption + chip |
| Doomsday armed / … Recover from a root terminal with the recovery code (see below). | Banner armed + chip + link to the recovery section |
| Use it when you want this computer off every network right now, and back on later. | Lockdown promise |
| Turns on airplane mode, blocks every radio | Lockdown, row Wi-Fi (and Bluetooth, Mobile data) |
| brings every network link down | Lockdown, row Wired network |
| drops all traffic except this computer talking to itself. Nothing goes in or out. | Lockdown, row All traffic and ports |
| lockdown stop: puts back exactly what was on before, never switches on something that was off | Lockdown, How to undo, line 1 |
| Nothing is deleted | Lockdown, What stays, Your files |
| a restart clears the lockdown by itself | Lockdown, How to undo, line 2 |
| Use it when this computer must not go online again until its owner recovers it. | Doomsday promise |
| Everything lockdown does, made permanent | Doomsday, icon strip row |
| drivers unloaded, blocked and their files deleted; start-up image rebuilt on an installed system | Doomsday, row Network drivers |
| network and local-AI services are held off | Doomsday, row Network and local AI services |
| this computer's license is deactivated | Doomsday, row The license of this computer |
| stays cut off after a restart, even if a new network card is fitted later | Doomsday, row After a restart |
| On a live USB without persistence … (three sentences) | Doomsday, What stays, last row (same three sentences) |
| doomsday stop: owner recovery, needs the one-time recovery code shown when doomsday was armed (or the vendor master code) | Recovery, Your recovery code |
| Restores the drivers, services, local AI and license | Recovery, What recovery brings back |
| Getting back in to recover (activation screen, press e, spectranox-noactivate, 'linux', Ctrl+X, root terminal, doomsday stop asks for the code) | Recovery, After a restart, steps 1 to 3 |
| Open a root terminal: Applications menu -> System -> Spectranox Root Terminal | Step 1 of "How to start" in both cards |
| See the plan first: add --dry-run … | Good to know, row 2; and the --dry-run chip in both cards |
| Who can run them: only an administrator (root / sudo). Doomsday also asks you to type DOOMSDAY | Good to know, row 1; and Doomsday step 3 |
| A driver built into the kernel … | Limits, row 1 (same facts, the dash made into sentences) |
| Someone with the computer in hand … | Limits, row 2 |
| Raw frames on a link forced back up … | Limits, row 3 |

Facts that are new on the page. Each one is what the command itself does or prints today
(`llm/spectranox-protocol.py`), none is invented:

| New text | Where it comes from in the command |
|---|---|
| Lockdown step 3: asks "Proceed?", y goes on, any other answer cancels | `_confirm("Proceed?", …)`, `cmd_lockdown` |
| Networks of containers, virtual machines and VPNs may need a restart of their own service | printed after `lockdown stop` |
| Doomsday step 4: the code is shown once, on paper, type its last 4 characters, nothing is changed before that | `cmd_doomsday`, the block before `eng.doomsday()` |
| Not kept anywhere in readable form; on an installed system there is no supported way back without the code (or the vendor master code) | printed by `cmd_doomsday`, which leaves the second half out on a live system without persistence |
| a copy of the driver files is kept for recovery | header of the command ("a checked backup is kept for recovery"), "Doomsday disarmed. The drivers are restored from the backup" |
| After a restart: no login; step 4 "Restart once more"; the word goes to the end of the line | `_recovery_note` |
| Before a restart only the one command is needed | `_recovery_note`, last line |
| The command shows the steps too, when doomsday is armed | `_recovery_note` is printed at the end of arming |
| If recovery is interrupted, run the command again | header of the command ("Can be run again if it was interrupted") |
| Live USB: a restart starts the system fresh, the lock ends there, nothing has to be recovered | `_recovery_note(persistent=False)` |
| If recovery is switched off on this computer, doomsday is one-way, reinstall only; the command says so before you confirm | `cmd_doomsday`, the `recoverable` branch |
| Your desktop and the programs you have open keep running | the engine has no step that touches the desktop session or the user's files (searched for it; not seen running) |
| "Write these four steps down with your recovery code: on an installed system you cannot open this page after a restart." | advice, not a fact of the command: on an installed system there is no login after a restart, so this page cannot be opened (on a live USB without persistence a restart ends the lock). The only sentence of this kind; drop it if the owner does not want advice on the page. |

Two things the page cannot know and therefore does not say: whether doomsday on this computer would be
permanent or hold only until a restart (the command says it before the confirmation), and the stage of an
unfinished arming or recovery (only root can read it; `sudo protocol status` shows it).

## 9. Tests the builder must write

In `llm/test_spectranox_settings_app.py` (pure, no display) unless said otherwise.

1. Banner per state: for each of normal, locked, carried, armed, `protocols_view(state)["banner"]` has the
   kind, icon, title, text, caption and command of the table in 4.1; normal has no command and no link; only
   armed has a link.
2. The state still comes from the flags: the existing `ProtocolState` tests pass unchanged.
3. Every fact present: all texts of `protocols_view("normal")` joined into one string contain each of these
   pieces: `Airplane mode`, `every radio`, `network link is brought down`, `except this computer talking to
   itself`, `Nothing goes in or out`, `exactly what was on before`, `never switches on something that was off`,
   `Nothing is deleted`, `restart clears the lockdown by itself`, `must not go online again until its owner
   recovers it`, `files deleted`, `start-up image is rebuilt`, `local AI`, `license`, `new network card`,
   `live USB without persistence`, `holds only until the next restart`, `says which case applies before you
   confirm`, `vendor master code`, `activation screen`, `press e`, `spectranox-noactivate`, `'linux'`,
   `Ctrl+X`, `asks for the recovery code`, `Applications menu`, `Spectranox Root Terminal`, `--dry-run`,
   `root / sudo`, `type DOOMSDAY`, `built into the kernel`, `Full-disk encryption and Secure Boot`,
   `raw packets`, `last 4 characters`, `Restart once more`.
4. The texts are the brief's: every string in `settings-page-texts.json` (copied into the test as data, the
   report folder is not shipped) appears in the view, and the view holds no other sentence.
5. Plain words: every text of the view, in all four states, passes `plain_text_checks.assert_plain`; every
   text that does not end with a colon and is longer than a title passes it with `sentence=True`.
6. Commands: `PROTOCOL_COMMANDS` equals the table in 4.3 exactly; every command the view shows is one of its
   values; the banner command of locked and carried is `lockdown_stop`, of armed `doomsday_stop`; each value
   parses with the real command's own parser (`spectranox-protocol.py` `build_parser().parse_args(...)` on the
   words after `sudo protocol`; parsing only, nothing is run).
7. Copy copies the exact command: `_copy_command` called with each value of `PROTOCOL_COMMANDS` hands exactly
   that string to the clipboard (replace the clipboard with a stand-in that records `set_text`); called with
   any other string it hands over nothing.
8. The page never runs anything: read the source of `spectranox-settings.py` with `ast`; in the functions of
   the page (`protocols_view`, `_build_protocols`, `_render_protocols`, `_copy_command`, `command_chip`,
   `icon_row`, `steps` and every helper whose name starts with `_proto`) there is no call to `subprocess`,
   `os.system`, `os.popen`, `Popen`, `self.op`, `self.run_bg`, `self.backend.call` or `open_url`, and the
   word `protocol` appears in a call's arguments only inside `PROTOCOL_COMMANDS` / the texts.
9. Icons: every icon name and every fallback in the view is in `DRAWN_ICONS`; every fallback is one of the
   15 icons the app had before; `icon_or("no-such-icon", "dot") == "dot"`; `draw_icon` draws something for
   each new name (draw to a small cairo image surface and check that it is not empty).
10. Layout rule: `protocol_cards_side_by_side(702, 0.816)` is True, `(500, 0.816)` is False, `(640, 1.0)` True,
    `(639, 1.0)` False.
11. Style: `settings_css(1.0)` contains the new classes of 4.6, and the hex red `#ff7385` appears in the
    protocol classes only for `danger`.
12. Works without the settings service: in the `nodaemon` demo scenario the Copy buttons are not in the
    list of controls that get disabled (`self.writes`).

Pictures (in the builder, on a display of its own; display :93 is used by another session's test, take a
free number and check that the virtual display really started):

13. `--page protocols --demo student --size 1366x768` with `SPECTRANOX_PROTO_STATE` = normal, locked, carried,
    armed: four AFTER pictures beside the four BEFORE pictures of this folder; the first-screen rule of
    section 7 holds in each.
14. The same four at 1672x941, and one tall window (1366x2700) per state group (normal, armed) for the whole
    page.
15. One picture with the column narrower than 640 design px (for example `--size 900x768`) showing the cards
    stacked.
16. One picture taken 1 second after a Copy button was pressed (the "Copied" state), and the `COPY …` line in
    the demo output equal to the command on the chip.
17. Look at every picture: no text cut off, no empty icon, block headings of the two cards on the same lines,
    the red outline only on the Doomsday card.

## 10. Not verified in this brief

- The layout itself is a drawing in text; no picture of the new page exists yet. The 344 px card width at
  1366x768 is calculated, not seen.
- The new icons were drawn and looked at on their own (`design-new-icons.png`), not yet inside the page.
- The BEFORE pictures come from the builder container with the app's demo backend, not from the run 15 image;
  fonts there can differ slightly.
- "The desktop keeps running" during a lockdown or doomsday was concluded from reading the command and
  searching the engine for anything that touches the session; no real run was made (none is allowed).

## Sentences changed after the checks of 24 December 2026

Two checks of the finished page found sentences that are not true in two cases the command knows: on a
live USB without persistence a restart ends doomsday, and with recovery switched off there is no recovery
code and `doomsday stop` refuses. The page cannot tell which case applies, so each sentence now holds in
all of them or names its case. `settings-page-texts.json` holds the texts as the page shows them now; the
banners got a `note` and the Doomsday card `undo_lines`. Where a section above still quotes an older
wording, this table is what counts.

| Key in settings-page-texts.json | Before | Now |
|---|---|---|
| `banner.armed.text` | This computer is under the doomsday lockdown. It stays cut off from every network until its owner recovers it with the recovery code. | This computer is under the doomsday lockdown. It is cut off from every network until its owner recovers it. If this system was started from a USB stick that keeps no changes (a live USB without persistence), a restart ends the lock. |
| `banner.armed.caption` | To recover, run this in the root terminal: | To recover with the recovery code, run this in the root terminal: |
| `banner.armed.note` | (not there) | If recovery was switched off when doomsday was started, there is no recovery code and this command refuses. On an installed system only reinstalling it then brings the network back. |
| `doomsday.tag` | Permanent | Made to last |
| `doomsday.off_strip_text` | Wi-Fi, Bluetooth, mobile data, the wired network, all traffic and ports. Here it is made permanent. | Wi-Fi, Bluetooth, mobile data, the wired network, all traffic and ports. Here they stay off: no simple command brings them back. |
| `doomsday.off[3][1]` | After a restart | After a restart, on an installed system |
| `doomsday.stays[1][2]` | After a restart the computer stops at the activation screen, with no network to pass it and no login. | On an installed system the computer then stops at the activation screen, with no network to pass it and no login. |
| `doomsday.start_step_4` | It shows your recovery code, only this once. Write it down on paper, then type the last 4 characters of the code to show that you have it. Nothing is changed before that. | With recovery on, it shows your recovery code, only this once. Write it down on paper, then type the last 4 characters of the code to show that you have it. Nothing is changed before that. With recovery switched off, no code is shown and it starts at once. |
| `doomsday.undo_lines` | (not there) | If recovery is switched off on this computer there is no recovery code. The command then refuses, and on an installed system only reinstalling it brings the network back. / On a live USB without persistence a restart ends it, with or without the code. |
| `recovery.code_text` | It is shown once, when you start doomsday, and it is not kept anywhere in readable form. Write it down on paper and keep the paper safe. Without the code (or the vendor master code) there is no supported way back. | With recovery on, it is shown once, when you start doomsday, and it is not kept anywhere in readable form. Write it down on paper and keep the paper safe. On an installed system there is no supported way back without the code (or the vendor master code). |
| `recovery.after_text` | Doomsday also deactivates the license, so the computer stops at the activation screen, with no network to pass it and no login. To get back in: | Doomsday also deactivates the license. On an installed system the computer then stops at the activation screen after a restart, with no network to pass it and no login. To get back in: |
| `recovery.after_note` | Write these four steps down with your recovery code: after a restart you cannot open this page. The command shows them too, when doomsday is armed. | Write these four steps down with your recovery code: on an installed system you cannot open this page after a restart. The command shows them too, when doomsday is armed. |
| `good.oneway_text` | Then doomsday is one-way: only reinstalling the system brings the network back. The command says so before you confirm. | Then doomsday is one-way: no recovery code is shown, and on an installed system only reinstalling it brings the network back. The command says so before you confirm. |
