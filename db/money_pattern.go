package db

// MoneyWritePattern is the canonical pattern for the operator's "money paths"
// ask-rule: escalate to human approval only when a single tool call BOTH
// touches a money path (wallet / balance / ledger / transaction / bet /
// cashier / topup / payment / bonus / credit / refund / kyc) AND shows a
// write indicator in the same request invocation. Read-only sweeps of money
// endpoints — the continuous monitor's IDOR/BOLA probes, plain GETs with
// Bearer auth, header dumps (-D), proxy flags (-x) — must pass silently.
//
// The const lives in package db (onda 7 T4): seedDefaultInterceptRulesV5
// seeds it as the "[built-in] money write" rule and intercept imports db, so
// the home that avoids the cycle is here. intercept.MoneyWritePattern stays
// as the alias every consumer (egress pacing included) already uses.
//
// Matching model (pinned by intercept/money_write_pattern_test.go):
//   - Rules match the raw tool-input JSON (ruleMatches: subject = string(input)),
//     so command bytes arrive shell/JSON-escaped: quotes as \", backslashes as
//     \\, real newlines as the two-char sequence \n, and & as \u0026 (Go's
//     json.Marshal HTML escaping). Ampersand-equality therefore means either
//     a literal & or the six-char sequence \u0026.
//   - A money word counts ONLY as a URL path segment: it must be preceded by /
//     AND followed by a non-alphanumeric char. This keeps the TLD ".bet" in the
//     primary target host bet065.bet/ from reading as a money path, and the
//     "bet" in bet065 (digit suffix) from matching anywhere else.
//   - ALT1: write indicator (HTTP verb POST/PUT/PATCH/DELETE, or a data flag
//     -d/-F/-J/-T/--data*/--form/--json/--upload-file/--request/--post-data)
//     followed, within the same logical line, by a money URL. The span may
//     cross backslash-continued lines (\ + newline -> four chars in input)
//     but NOT plain newlines, so one curl's -d cannot pair with the next
//     curl's URL in a multi-command sweep.
//   - ALT2: money URL carrying a value query param (topup?amount=...) — some
//     stacks accept writes via GET params. The money word may be followed by a
//     path tail (/wallet/topup?). Reads with paging params (?limit=, ?page=)
//     stay silent: the param name list contains values only.
//   - ALT3: URL-first style (JS fetch(url, {method:"PUT"})).
//   - Flag letters are deliberately CASE-SENSITIVE (base pattern is not /i;
//     only the verb and query-param alternations are): -D (dump headers),
//     -x (proxy), -o (output file) must not read as write indicators.

const MoneyWritePattern = `(?:(?i:\b(?:POST|PUT|PATCH|DELETE)\b)|-(?:d|F|J|T)(?:[= ]|$)|--(?:data(?:-binary|-raw|-urlencode)?|form|json|upload-file|request|post-data)(?:[= ]|$))(?:[^\\]|\\[^n]|\\\\\\n){0,400}?\/(?:wallet|balance|ledger|transaction|bet|cashier|topup|payment|bonus|credit|refund|kyc)[^\p{L}\p{N}_]|\/(?:wallet|balance|ledger|transaction|bet|cashier|topup|payment|bonus|credit|refund|kyc)[^\p{L}\p{N}_][^\s"',;()&\\?]*\?(?:[^\\&\s"',;)]*(?:&|\\u0026))*?(?i:amount|value|price|quantity|qty|total|sum|fee|rate|deposit|withdraw|topup|credit|debit)(?:=|&|\\u0026)|\/(?:wallet|balance|ledger|transaction|bet|cashier|topup|payment|bonus|credit|refund|kyc)[^\p{L}\p{N}_](?:[^\\]|\\[^n]|\\\\\\n){0,60}?method[\\\",;\s:=']{0,5}(?i:POST|PUT|PATCH|DELETE)\b`
