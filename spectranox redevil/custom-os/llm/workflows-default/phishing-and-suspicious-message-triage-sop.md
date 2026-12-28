# Phishing, Scam & Suspicious Message / Email Triage Standard Operating Workflow (SOP)

## Purpose
A **defensive, read-only** workflow for deciding whether an email, SMS, or chat message the user
received is a phishing / scam attempt, and telling them in plain words what to do. It only *reads
and analyses* what the user provides; it never opens attachments, runs anything from the message,
or submits the user's data anywhere.

## When to use
The user says "is this email phishing / a scam?", "check this suspicious message", "did I get
phished?", or asks to triage a message they received.

## Hard safety rules (never break)
- **Never open or download the attachment, and never click or visit a link from the message.** To
  check a link, read its *real* destination as text; only fetch a page if it is clearly a well-known
  safe domain, and never one asking for a login.
- **Never enter the user's password, card, or any credential anywhere** as part of the check.
- Tell the user plainly: if unsure, do not click, do not reply, and contact the real organisation
  through a channel they already trust (not one from the message).

## Step-by-Step Procedure (read-only)
1. **Capture the raw message** — ask the user to paste the message text and, if they have it, the
   full email headers. Work only from what they paste.
2. **Sender check** — extract the From address and its domain. Check the domain's SPF and DMARC with
   the built-in verified DNS check; note if DMARC is missing or the From domain does not align
   (a common spoofing sign). Compare the display name against the real address.
3. **Domain reputation (passive)** — run WHOIS/RDAP on the sender domain and any link domains:
   a very recently registered domain, or one that look-alikes a known brand (typosquat), is a red
   flag. Do not visit the domains.
4. **Link inspection (as text)** — for each link, show the user the real URL (not the display text),
   and flag mismatches (text says the bank, URL is something else), raw IPs, odd TLDs, URL
   shorteners, or `@`/encoded tricks. Do not follow risky links.
5. **Attachment check (metadata only)** — if there is an attachment, report its type and risk from
   the name/type only (e.g. `.exe`, `.scr`, macro-enabled Office, double extensions, password-
   protected zips). Advise the user not to open it. Do not execute or extract it.
6. **Content signals** — note classic phishing tells: urgency/threats, unexpected
   invoices/parcels/refunds, requests for credentials/OTP/payment, generic greetings, grammar/brand
   inconsistencies, and reply-to that differs from the sender.
7. **Verdict & advice (plain words)** — give a clear verdict (likely phishing / suspicious /
   probably legitimate — be honest about uncertainty), the two or three signs it rests on, and the
   safe next step: delete / report it, or verify via a trusted channel. If credentials may already
   have been entered, tell the user to change that password now and enable MFA.

## Boundaries
- This is message *analysis and advice*, not offence: no credential harvesting, no sending a reply
  or a report on the user's behalf without them asking, and no visiting or probing attacker
  infrastructure beyond passive WHOIS/DNS. Reporting to a provider or authority is the user's action.
