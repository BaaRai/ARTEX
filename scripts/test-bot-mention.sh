#!/usr/bin/env bash
# Guards what the triage bot counts as a ping (.github/scripts/bot.sh,
# mentions_bot). Every bot reply ends with a footer that names the mention, so
# a reply by email, which quotes the notification, and a quote reply both carry
# the string. Matching it anywhere in the body made the bot answer comments
# that asked it nothing. Only a mention in the commenter's own words counts:
# outside quoted lines, fenced code blocks and code spans.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

eval "$(sed -n '/^mentions_bot()/,/^}$/p' .github/scripts/bot.sh)"
[ "$(type -t mentions_bot)" = "function" ] || { echo "mentions_bot not found in bot.sh"; exit 1; }

# The footer the bot really posts, so a change to its wording is tested too.
FOOTER=""
eval "$(sed -n "/^FOOTER='/,/'\$/p" .github/scripts/bot.sh)"
case "$FOOTER" in
  *@artex-bot*) ;;
  *) echo "FOOTER with the mention not found in bot.sh"; exit 1 ;;
esac

status=0
check() { # $1 = ping or skip, $2 = case name, $3 = comment body
  local got=skip
  mentions_bot <<<"$3" && got=ping
  [ "$got" = "$1" ] || { echo "$2: expected $1, got $got"; status=1; }
}

# The commenter asks the bot.
check ping "mention first" '@artex-bot how do I rotate the runner token?'
check ping "mention after a greeting" 'Hi @artex-bot, where is the egress proxy configured?'
check ping "mention last" 'Where is the egress proxy configured? cc @artex-bot'
check ping "other capitalisation" '@Artex-Bot which file sets the port?'
check ping "mention next to a code span" '`start.sh` fails on arm64, @artex-bot why?'
check ping "line that starts with a three-backtick code span" '```start.sh``` fails on arm64, @artex-bot why?'
check ping "unpaired backtick before the mention" 'the ` key is broken, @artex-bot is that known?'
check ping "mention after a closed code block" $'```\nexit status 1\n```\n@artex-bot what does this mean?'
check ping "mention after a closed code block, CRLF line endings" $'```\r\nexit status 1\r\n```\r\n@artex-bot what does this mean?\r\n'
check ping "mention after a longer fence that holds a shorter one" $'````\n```\n````\n@artex-bot what does this mean?'
check ping "own mention below a quoted bot reply" "$(sed 's/^/> /' <<<"$FOOTER")"$'\n\n@artex-bot and on Windows?'
check ping "own mention above the reply an email client quoted" $'@artex-bot and on Windows?\r\n\r\nOn Tue, 8 Dec 2026 at 10:03, the bot wrote:\r\n> Use start.sh.\r\n> Ping me in any comment with @artex-bot.\r\n'

# The commenter does not: the string is there, but not in their words.
check skip "no mention" 'Thanks, that fixed it.'
check skip "quote reply to a bot comment" "$(sed 's/^/> /' <<<"$FOOTER")"$'\n\nThanks, that fixed it.'
check skip "reply by email, footer rewrapped without backticks" $'Thanks, that fixed it.\r\n\r\nOn Tue, 8 Dec 2026 at 10:03, the bot wrote:\r\n> A human maintainer reads everything.\r\n> Ping me in any comment with @artex-bot.\r\n'
check skip "footer pasted without the quote marks" "$FOOTER"
check skip "quoted ping of another commenter" $'> @artex-bot how do I rotate the runner token?\n\nSame question here.'
check skip "indented quote" $'   > @artex-bot how do I rotate the runner token?\n\nSame question here.'
check skip "nested quote" $'> > Ping me in any comment with @artex-bot.\n>\n> I did, no answer.\n\nSame here.'
check skip "inside a code span" 'Write `@artex-bot` in a comment to ask it.'
check skip "inside a double-backtick code span" 'Write ``@artex-bot`` in a comment to ask it.'
check skip "inside a fenced code block" $'The log:\n```\nreply to @artex-bot failed\n```\n'
check skip "inside an indented fenced code block" $'1. Run it:\n   ```\n   echo @artex-bot\n   ```\n'
check skip "inside a tilde fence that holds a backtick fence" $'~~~\n```\n@artex-bot\n```\n~~~\n'
check skip "inside a longer fence that holds a shorter one" $'````\n```\n@artex-bot\n```\n````\n'

[ "$status" = 0 ] && echo "ok: the bot answers only a mention in the commenter's own words"
exit "$status"
