# Remote control screen, phone connection and widget (2027-01-01)

Author of Spectranox OS: Manoj Koravangi.

## What changed

1. **Remote control page in Settings** (`live-build/home-ui/spectranox-settings.py`)
   - The description under the title and the card with the long paragraph are gone.
   - The on/off switch sits at the right edge of the title row.
   - One short line under the title says the state ("Remote control is on and connected.").
   - The chat now takes the rest of the page (it was a fixed height with a card below it).
   - New button **Connect a phone** beside the switch. It shows a code to scan, three steps, the
     address with **Copy link**, and the paragraph on what is sent. With remote control off, the
     pop-up says to turn it on first. A plan without remote control does not get the button.
   - The long paragraph is still there for the person to read: as the switch's hint and as the
     small print of the pop-up.
2. **Phone connection**
   - The code holds only the address of the website's remote control page
     (`https://spectranox.in/portal/security-os/remote`). No name, key or number of the computer.
   - The phone opens that page, the person signs in, and the website carries the messages. Nothing
     new listens on the laptop.
   - The code is drawn by the Settings window itself (`qr_matrix()`), so no extra program is needed
     in the image.
3. **Desktop widget "Remote control"** (`live-build/home-ui/spectranox-shell.py`)
   - Shows Off / On, connecting / Connected, a switch, and "Connect a phone".
   - The switch makes the same call as the Settings switch. If it is refused (no plan, no account)
     the Settings page opens and says why.
   - "Connect a phone" opens Settings with the code on screen
     (`spectranox-settings --page remote --phone`).
   - It is not on the desktop until it is added: top-bar menu, Widgets, Remote control. As with
     the clock, adding and removing is for administrators. It can be dragged; its place is kept.
4. **Found on the way:** my optional full-set package list named `wireguard-tools`, against the
   owner's rule that no list brings a VPN program. Removed from the list (the tool can still be
   fetched on request).

## References compared

- WhatsApp "Link a device" (help pages): a code on the computer's screen, numbered steps beside
  it, scanned with the phone.
- Claude Code remote control (official documentation): a session address shown together with a
  code to scan.
- Both show the code and the address together with short numbered steps; the pop-up follows that.
  No screenshots of either were available to compare layout pixel by pixel; only their described
  parts were compared.

## What was looked at (pictures in `pictures/`)

All pictures are from the run 42 image with the changed files put in, in a test session
(1366x768). Settings used its built-in stand-in data for the chat.

| Picture | Shows |
| --- | --- |
| `before-on.png`, `before-free.png` | the page before |
| `new-on.png` | paid plan, on and connected |
| `new-free.png` | free plan: locked, example chat, way to the plans |
| `new-phone-on.png`, `new-phone-off.png` | the phone pop-up, on and off |
| `widget-connected.png`, `widget-states.png` | the widget on the desktop, three states |
| `widget-flow.png` | phone option, refused switch opening Settings, phone button, dragging |

## What was checked

- **The code:** read back from the screen picture by a code reader (zbar): it gives the website
  address. For 15 texts of all sizes the drawing is equal, square for square, to the reference
  library (python-qrcode), and every one decodes.
- **Widget, for real in the test session:** switch pressed (refused there, since the test system
  has no license; Settings opened on the page), phone button pressed (Settings opened), dragged
  (new place saved, no click fired), state follows the link's file within seconds.
- **Website page at phone size (375x812), against a stand-in database:** opens, drawer with
  conversations, a message sent, Allow pressed, answer shown, no sideways scrolling, no button
  smaller than 36 px.
- **Tests:** see the end of this file.

## Not checked

- A real phone scanning the code and signing in on the live website, with a licensed laptop.
  This needs a licensed, activated test laptop and a website account; tests must not touch the
  real license records.
- Not baked into an image (run 42 does not have it).
- The widget on a 1 GB machine (it adds one small window; the library loads only on a switch press).

## Tests

See `tests.txt` in this folder.
