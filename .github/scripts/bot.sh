#!/usr/bin/env bash
# Lightweight triage and reply bot for issues and pull requests.
# Runs inside GitHub Actions; no server involved.
#
# Triggers (see bot.yml):
#   - issue opened: exactly one triage comment per issue
#   - comment that mentions @artex-bot outside quoted text and code: answers
#     that comment (works in PR threads too, since issue_comment fires there)
#   - pull request opened: one first-look review comment
# The bot never posts an approving review and never replies to itself,
# to the maintainer, or to other bots (enforced in bot.yml).
set -uo pipefail

MAX_CHARS=8000
FOOTER='---
🤖 automated reply from the repo bot. A human maintainer reads everything. Ping me in any comment with `@artex-bot`.'

log() { echo "[bot] $*"; }

[ -z "${DEEPSEEK_API_KEY:-}" ] && { log "DEEPSEEK_API_KEY secret is not set; skipping."; exit 0; }

ev=$(cat "$GITHUB_EVENT_PATH")
event_name="$GITHUB_EVENT_NAME"
repo="$GITHUB_REPOSITORY"

ask_model() { # $1 = system prompt, $2 = user payload, $3 = "json" for JSON mode; prints the answer
  local body="${2:0:$MAX_CHARS}" extra
  local req resp
  extra='{}'
  [ "${3:-}" = "json" ] && extra='{ "response_format": { "type": "json_object" } }'
  req=$(jq -n --arg sys "$1" --arg body "$body" --argjson extra "$extra" \
    '{model: "deepseek-flash",
      messages: [{role: "system", content: $sys}, {role: "user", content: $body}],
      max_tokens: 900, temperature: 0} * $extra')
  resp=$(curl -sS --max-time 120 https://api.deepseek.com/chat/completions \
    -H "Authorization: Bearer $DEEPSEEK_API_KEY" \
    -H 'Content-Type: application/json' \
    -d "$req")
  if ! jq -e '.choices[0].message.content' <<<"$resp" >/dev/null 2>&1; then
    log "api call failed, raw response: ${resp:0:300}"
    echo ""
    return
  fi
  jq -r '.choices[0].message.content' <<<"$resp"
}

# repo_context prints a bounded, structural view of the tree: the root files,
# every directory with its file count, and the paths a question is usually
# about. It is a summary, not a listing, and the prompts say so: an earlier
# version printed the first 120 paths alphabetically, which stopped at config/
# and made the bot assert that docs/ and scripts/benchmark/ do not exist.
repo_context() {
  local total
  total=$(git ls-files | wc -l | tr -d ' ')
  echo "Tracked files: $total. The directory map below is complete, the file list is not: never conclude that a path does not exist because it is absent from this summary."
  echo
  echo "Root files:"
  git ls-files | awk -F/ 'NF == 1 { print "  " $1 }'
  echo
  echo "Top-level directories, with every file beneath them:"
  git ls-files | awk -F/ 'NF >= 2 { n[$1]++ }
    END { for (k in n) printf "  %s/ %d\n", k, n[k] }' | sort
  echo
  echo "Second level, for the larger ones:"
  git ls-files | awk -F/ 'NF > 2 { n[$1 "/" $2]++ }
    END { for (k in n) printf "  %s/ %d\n", k, n[k] }' | sort
  echo
  echo "Workflows, migrations, docs and scripts:"
  git ls-files '.github/workflows/*' 'db/migrations/*' 'docs/*' 'scripts/*' | sed 's/^/  /'
}

post_comment() { # $1 = issue or PR number, $2 = markdown text
  { echo "$2"; echo; echo "$FOOTER"; } > /tmp/bot-comment.md
  if gh issue view "$1" --json pull_request --jq '.pull_request' | grep -q .; then
    gh pr comment "$1" --body-file /tmp/bot-comment.md
  else
    gh issue comment "$1" --body-file /tmp/bot-comment.md
  fi
}

eyes() { # $1 = issue or PR number
  gh api -X POST "repos/$repo/issues/$1/reactions" -f content=eyes >/dev/null 2>&1 || true
}

# Labels the triage may request; anything else the model names is dropped.
LABEL_COLORS=(bug=d73a4a question=d876e3 feature=a2eeef P1=b60205 P2=fbca04 P3=c5def5)

ensure_label() { # $1 = label name
  local entry color
  for entry in "${LABEL_COLORS[@]}"; do
    [ "${entry%%=*}" = "$1" ] && color="${entry#*=}"
  done
  gh label create "$1" --color "${color:-cccccc}" --force >/dev/null 2>&1 || true
}

apply_labels() { # $1 = issue number, $2 = comma separated label names from the model
  local wanted=() item ok w
  IFS=',' read -ra parts <<<"$2"
  for item in "${parts[@]}"; do
    item=$(echo "$item" | tr -d '[:space:]' | tr '[:upper:]' '[:lower:]')
    ok=0
    for w in bug question feature p1 p2 p3; do [ "$item" = "$w" ] && ok=1; done
    [ "$ok" = 1 ] || continue
    case "$item" in p1|p2|p3) item=${item^^} ;; esac
    wanted+=("$item")
  done
  if [ "${#wanted[@]}" -gt 0 ]; then
    for item in "${wanted[@]}"; do ensure_label "$item"; done
    gh issue edit "$1" --add-label "$(IFS=,; echo "${wanted[*]}")" >/dev/null 2>&1 || log "label apply failed"
    log "applied labels: ${wanted[*]}"
  fi
}

already_triaged() { # $1 = issue number
  gh api "repos/$repo/issues/$1/comments" --jq '.[].body' 2>/dev/null \
    | grep -q 'automated reply from the repo bot'
}

# mention_question reads a comment and prints what it asks the bot. It fails
# when the comment does not ping the bot. A ping is a mention in the
# commenter's own words: outside quoted lines, fenced code blocks and code
# spans. Every bot reply ends with a footer that names the mention, and a
# reply by email or a quote reply carries that footer back in quoted lines, so
# matching the string anywhere in the body made the bot answer people who had
# not asked it anything.
#
# The question is the whole comment, because the mention can come last ("where
# is the proxy configured? cc @artex-bot"). A comment too long for the model's
# input is cut down to half of it, which leaves the other half to the
# repository summary: first its quoted lines and code blocks go, each run
# leaving a one-line note, then the text farthest from the mention on either
# side.
#
# It reads line by line and is not a Markdown parser: a code span ends on the
# line it starts on, and an indented code block is plain text.
mention_question() {
  local limit=$((MAX_CHARS / 2)) body own before after side room
  body=$(cat)
  # awk prints the comment without its quoted lines and code blocks, and puts
  # a unit separator (octal 037) after the mention that counted.
  own=$(awk '
    # blank(s) is s with every code span replaced by spaces, so a position in
    # the result is the same position in s. A run of backticks opens a span
    # that ends at the next run of the same length; without one it is literal.
    function blank(s,    rest, off, n, pos, len, last, i, j, out, done) {
      rest = s
      while (match(rest, /`+/)) { # every run: where it starts, how long it is
        n++
        pos[n] = off + RSTART
        len[n] = RLENGTH
        last[RLENGTH] = n         # the last run of a length has none to close it
        off += RSTART + RLENGTH - 1
        rest = substr(rest, RSTART + RLENGTH)
      }
      for (i = 1; i <= n; i++) {
        if (last[len[i]] == i) continue
        j = i + 1
        while (len[j] != len[i]) j++
        out = out substr(s, done + 1, pos[i] - done - 1) sprintf("%" (pos[j] + len[j] - pos[i]) "s", "")
        done = pos[j] + len[j] - 1 # characters of s dealt with so far
        i = j
      }
      return out substr(s, done + 1)
    }
    # note(what) stands in for a run of quoted lines or for a code block.
    function note(what) { if (gone != what) print "[" what " left out]"; gone = what }
    {
      line = $0
      sub(/\r$/, "", line)
      lead = line
      sub(/[^ \t].*/, "", lead)           # the whitespace the line starts with
      line = substr(line, length(lead) + 1)
      gsub(/\t/, "    ", lead)
      indent = length(lead)               # in columns, a tab counted as four
      # A code block that opens a list item ends with the item, closed or not:
      # at the first line that is not blank and is indented less than its text.
      if (fence_len && line != "" && indent < fence_item) fence_len = 0
      if (fence_len) { # inside a fenced code block, up to a closing fence at least as long
        if (match(line, "^" fence_char "+") && RLENGTH >= fence_len && substr(line, RLENGTH + 1) ~ /^[ \t]*$/) fence_len = 0
        note("code block")
        next
      }
      # List markers: an item can open with a fence or a quote. item is the
      # column where the text of an item that opens on this line starts.
      item = 0
      if (match(line, /^(([-*+]|[0-9]+[.)])[ \t]+)+/)) { item = indent + RLENGTH; line = substr(line, RLENGTH + 1) }
      if (match(line, /^(```+|~~~+)/)) {
        fence_char = substr(line, 1, 1)
        # A backtick fence has no backtick after its opening run; a line that
        # has one is a paragraph starting with a code span.
        if (fence_char == "~" || !index(substr(line, RLENGTH + 1), "`")) { fence_len = RLENGTH; fence_item = item; note("code block"); next }
      }
      if (line ~ /^>/) { note("quoted text"); next }
      gone = ""
      gsub(/\037/, "")                    # the separator below has to be the only one
      if (!asked && match(blank($0), /@[Aa][Rr][Tt][Ee][Xx]-[Bb][Oo][Tt]/)) {
        asked = 1
        print substr($0, 1, RSTART + RLENGTH - 1) "\037" substr($0, RSTART + RLENGTH)
      } else print
    }
    END { exit !asked }' <<<"$body") || return 1
  # The model reads MAX_CHARS characters, 10 of them the "Question:" line.
  if [ "${#body}" -le $((MAX_CHARS - 10)) ]; then printf '%s\n' "$body"; return; fi
  # Split at the separator with read, in one pass: ${own%%...} can take tens of
  # seconds on a comment of the 65,536 characters GitHub allows.
  IFS=$'\037' read -r -d '' before after <<<"$own"
  after=${after%$'\n'} # the newline the here-string adds
  if [ $((${#before} + ${#after})) -gt "$limit" ]; then
    # Each side of the mention may keep half; what one side leaves, the other takes.
    side=$((limit / 2))
    if [ "${#before}" -le "$side" ]; then room=${#before}
    elif [ "${#after}" -le $((limit - side)) ]; then room=$((limit - ${#after}))
    else room=$side; fi
    if [ "${#before}" -gt "$room" ]; then before="[...]${before: -$((room - 5))}"; fi
    room=$((limit - room))
    if [ "${#after}" -gt "$room" ]; then after="${after:0:$((room - 5))}[...]"; fi
  fi
  printf '%s%s\n' "$before" "$after"
}

answer=""

case "$event_name" in
  issues)
    number=$(jq -r '.issue.number' <<<"$ev")
    title=$(jq -r '.issue.title' <<<"$ev")
    body=$(jq -r '.issue.body // ""' <<<"$ev")
    maintainer_opened=false
    [ "$GITHUB_ACTOR" = "BaaRai" ] && maintainer_opened=true
    if [ "$maintainer_opened" = false ] && already_triaged "$number"; then log "issue #$number already triaged"; exit 0; fi
    [ "$maintainer_opened" = false ] && eyes "$number"
    answer=$(ask_model \
      'You are the triage bot of an open-source Go + Next.js repository (an autonomous penetration testing agent system; AGPL-3.0). Respond ONLY with a single JSON object, no markdown, no prose outside the JSON, exactly of this shape: {"comment": "<your triage comment, max 180 words, same language as the report>", "labels": ["<zero or more of: bug, question, feature, P1, P2, P3>"]}. Classify the report as bug, question, or feature request; if it is a question, answer it concisely using the repository file list as context in the comment; if it is a bug report, the comment says what reproduction steps or version information are missing; if it is a feature request, the comment restates it in one sentence; add a priority label (P1 security impact or data loss, P2 core functionality broken, P3 minor or cosmetic) only for bugs; use an empty labels array if nothing fits. The repository summary lists directories with counts and a few key paths, not every file: never state that a file, directory or feature does not exist because it is missing from it, say you are not sure instead.' \
      "Issue title: $title

Issue body:
$body

Repository file list:
$(repo_context)" json)
    [ -z "$answer" ] && { log "model returned nothing"; exit 0; }
    log "raw json: $answer"
    comment=$(jq -r '.comment // empty' <<<"$answer" 2>/dev/null)
    reply_labels=$(jq -r 'if (.labels | type) == "array" then (.labels | map(tostring) | join(",")) else "" end' <<<"$answer" 2>/dev/null)
    [ -z "$reply_labels" ] && reply_labels="none"
    log "parsed labels: $reply_labels"
    if [ "$maintainer_opened" = true ]; then
      log "maintainer issue #$number: labels only, staying silent"
      apply_labels "$number" "$reply_labels"
      exit 0
    fi
    if [ -n "$comment" ]; then
      post_comment "$number" "$comment"
    else
      log "no comment field in JSON; labels only"
    fi
    apply_labels "$number" "$reply_labels"
    ;;

  issue_comment)
    number=$(jq -r '.issue.number' <<<"$ev")
    body=$(jq -r '.comment.body' <<<"$ev")
    question=$(mention_question <<<"$body") || { log "no mention outside quoted text and code; skipping"; exit 0; }
    eyes "$number"
    answer=$(ask_model \
      'You are the helper bot of an open-source Go + Next.js repository (an autonomous penetration testing agent system; AGPL-3.0). Someone pinged you with a question about this repository. Answer it concisely from the repository summary, saying plainly when you are not sure and suggesting a proper issue. Never state that a file, directory or feature does not exist because it is missing from that summary: it lists directories, not every file. Maximum 180 words, plain markdown, reply in the language of the question.' \
      "Question:
$question

Repository file list:
$(repo_context)")
    [ -z "$answer" ] && { log "model returned nothing"; exit 0; }
    post_comment "$number" "$answer"
    ;;

  pull_request)
    number=$(jq -r '.pull_request.number' <<<"$ev")
    title=$(jq -r '.pull_request.title' <<<"$ev")
    body=$(jq -r '.pull_request.body // ""' <<<"$ev")
    eyes "$number"
    diff=$(gh pr diff "$number" 2>/dev/null | head -c 4000)
    answer=$(ask_model \
      'You are the first-look bot of an open-source Go + Next.js repository (an autonomous penetration testing agent system; AGPL-3.0). Summarize what this pull request changes in two or three sentences, then a short checklist: does it include or update tests, does it touch documentation where needed, does anything look inconsistent with the described goal. You are commenting for information only; you do not approve or request changes. Maximum 180 words, plain markdown.' \
      "Pull request title: $title

Pull request description:
$body

Diff (truncated):
$diff")
    [ -z "$answer" ] && { log "model returned nothing"; exit 0; }
    post_comment "$number" "$answer"
    ;;

  *)
    log "unhandled event $event_name; skipping"
    ;;
esac

log "done"
