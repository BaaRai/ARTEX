package db

// MoneyWritePattern matches a single tool call that BOTH touches a money path
// AND shows a write indicator in the same request invocation. Read-only sweeps
// of money endpoints — the continuous monitor's IDOR/BOLA probes, plain GETs
// with Bearer auth, header dumps (-D), proxy flags (-x) — must not match.
//
// The const lives in package db because intercept imports db, so this is the
// home every layer can share without an import cycle.
// intercept.MoneyWritePattern is the alias consumers use (egress pacing).
//
// Matching model (pinned by intercept/money_write_pattern_test.go):
//   - Rules match the raw tool-input JSON (ruleMatches: subject = string(input)),
//     so command bytes arrive shell/JSON-escaped: quotes as \", backslashes as
//     \\, real newlines as the two-char sequence \n, and & as \u0026 (Go's
//     json.Marshal HTML escaping). Ampersand-equality therefore means either
//     a literal & or the six-char sequence \u0026.
//   - A money word counts ONLY as a URL path segment: it must be preceded by /
//     AND followed by a non-alphanumeric char. This keeps the TLD ".bet" in the
//     target host (e.g. bet000.bet/) from reading as a money path, and the
//     "bet" in bet000 (digit suffix) from matching anywhere else.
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
//
// Vocabulary (onda 13): the lexical axis covers the operator's five target
// classes, not just the casino one — casino/betting (wallet, balance, ledger,
// transaction, bet, cashier, topup, payment, bonus, credit, refund, kyc,
// deposit, withdrawal), broker/exchange (order, trade, fill, settlement,
// position, swap, slippage-side fees, invoice, transfer), miner/wallet
// (payout, pool, mining, hash rate, address-shaped transfers) and SaaS-ish
// money (fee, billing, subscription). Every word takes an optional trailing
// "s": /order AND /orders both count, which the singular-only list never did
// (a plural segment failed the "followed by a non-alphanumeric" test).
const (
	// moneyWords is the money-path vocabulary, one URL path segment each.
	moneyWords = `wallet|balances?|ledgers?|transactions?|bets?|cashiers?|topups?|` +
		`payments?|bonuses?|credits?|refunds?|kyc|orders?|trades?|fills?|settlements?|` +
		`payouts?|positions?|swaps?|stakes?|pools?|mining|hashrates?|invoices?|transfers?|` +
		`deposits?|withdrawals?|fees?|billing|subscriptions?`

	// moneySegment is ONE money path segment: a slash, a vocabulary word
	// (optionally plural) and a non-word terminator, so TLDs and digit-suffixed
	// hosts never read as money.
	moneySegment = `/(?:` + moneyWords + `)[^\p{L}\p{N}_]`

	// moneyAmountParams is the amount-like query-param family.
	moneyAmountParams = `amount|values?|prices?|quantit(?:y|ies)|qtys?|totals?|sums?|fees?|rates?|` +
		`deposits?|withdrawals?|topups?|credits?|debits?|slippage|spreads?|payouts?|shar(?:e|es)|units?|lots?|costs?|balances?`
)

// MoneyWritePattern composes the three alternatives around the shared money
// segment. Keep the pieces named above: the vocabulary is edited in one place.
const MoneyWritePattern = `(?:(?i:\b(?:POST|PUT|PATCH|DELETE)\b)|-(?:d|F|J|T)(?:[= ]|$)|--(?:data(?:-binary|-raw|-urlencode)?|form|json|upload-file|request|post-data)(?:[= ]|$))(?:[^\\]|\\[^n]|\\\\\\n){0,400}?` +
	moneySegment +
	`|` + moneySegment + `[^\s"',;()&\\?]*\?(?:[^\\&\s"',;)]*(?:&|\\u0026))*?(?i:` + moneyAmountParams + `)(?:=|&|\\u0026)` +
	`|` + moneySegment + `(?:[^\\]|\\[^n]|\\\\\\n){0,60}?method[\\\",;\s:=']{0,5}(?i:POST|PUT|PATCH|DELETE)\b`
