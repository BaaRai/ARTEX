package intercept

import (
	"regexp"
	"strings"
)

// configFileOrAbbreviatedOptionMutating reports whether a curl or wget
// invocation sends a mutating request through a channel the literal flag
// patterns in stateful_guard.go do not spell out:
//
//   - a config file: curl -K/--config and wget --config name a file whose
//     contents the static guard cannot see, and that file can carry the
//     method and the body (curl request = "POST" with data, wgetrc
//     post_data), so any config option fails closed. wget -e/--execute sets
//     one wgetrc command inline; that value is visible, so only an
//     assignment that sends a body or a mutating method counts, and a
//     read-only one (wget -e robots=off) stays read-only.
//   - an unambiguous abbreviation of a long option: curl accepts --conf,
//     --jso and --upload, wget accepts --conf, --post-d and --meth=POST.
//     Ambiguous prefixes (--con, --j, --dat, --for, --req) are rejected by
//     the client and send nothing, so they are not counted.
//   - a curl --expand- form of a body, method or config option
//     (--expand-data, --expand-json, --expand-upload-file,
//     --expand-request, --expand-config), which sends the same request as
//     the plain option with variable expansion in its value.
//
// The arguments are read as parsed words, not command text, so a quoted
// header value that merely contains "--config" and an option after -- do
// not count, and --config on a program that is not curl or wget is never
// seen here. A value that needs runtime expansion (curl -K "$CFG",
// wget --meth="$M") still shows the option was given, so it fails closed.
// The default ~/.curlrc and ~/.wgetrc are read without any option at all;
// that residual is not visible to a static guard and is not closed here.
//
// prog is already lower-cased and reduced to the program name.
func configFileOrAbbreviatedOptionMutating(prog string, rest []callWord) bool {
	switch prog {
	case "curl", "curlie":
		return curlConfigOrAbbreviatedOptionMutating(rest)
	case "wget", "wget2":
		return wgetConfigOrAbbreviatedOptionMutating(rest)
	}
	return false
}

// abbreviatedOption reports whether name is an accepted abbreviation of the
// long option full: a prefix of it at least min characters long, where min
// is the shortest prefix the client accepts as unambiguous.
func abbreviatedOption(name, full string, min int) bool {
	return len(name) >= min && len(name) <= len(full) && strings.HasPrefix(full, name)
}

// optionValue returns the value of a long option: the part after "=" when
// present, otherwise the next word. known is false when the value needs
// runtime expansion or is missing, so the caller can fail closed: an
// attached value in a non-literal word (--meth=P"$M") is only the literal
// prefix, and the shell supplies the rest. consumed reports whether the
// next word was taken as the value. A non-literal word with no "=" in its
// literal prefix (--execute"$COMMAND", -e"$COMMAND") carries the value in
// the expansion itself, so the value is unknown and the next word is not
// consumed: it is still an option of its own.
func optionValue(rest []callWord, i int, val string, hasVal bool) (value string, known, consumed bool) {
	if hasVal {
		return val, val != "" && rest[i].Literal, false
	}
	if !rest[i].Literal {
		return "", false, false
	}
	if i+1 >= len(rest) {
		return "", false, false
	}
	if rest[i+1].Literal {
		return rest[i+1].Value, true, true
	}
	return "", false, true
}

// methodValueMutating decides an explicit method option value. An unknown
// value fails closed, because the client sends whatever it expands to. A
// curl variable expression (--expand-request '{{m}}') is unknown for the
// same reason: curl substitutes the variable before sending.
func methodValueMutating(value string, known bool) bool {
	if !known || strings.Contains(value, "{{") {
		return true
	}
	return isMutatingHTTPMethod(strings.Trim(value, `"'`))
}

// longOptionTakesValue reports whether a long option consumes the next word
// as its value. Exact names come from the option tables in
// target_command.go; an abbreviation consumes a value only when every
// option it could abbreviate takes one, since an ambiguous abbreviation is
// rejected by the client and consumes nothing. Consuming values by arity
// keeps a value that merely looks like an option (curl -o -K writes a file
// named -K, curl -o -- -K cfg still reads the config) from being read as
// one. curl --expand- forms take the same value as the plain option, and
// --variable and wget --config are value options the tables do not list.
func longOptionTakesValue(opts commandOptionSet, name string) bool {
	if opts.longArgs[name] || opts.longData[name] || name == "variable" || name == "config" {
		return true
	}
	if opts.longFlags[name] {
		return false
	}
	if base, ok := strings.CutPrefix(name, "expand-"); ok {
		return longOptionTakesValue(opts, base) || base == "request"
	}
	matched, takesValue := false, true
	for _, table := range []map[string]bool{opts.longFlags, opts.longArgs, opts.longData} {
		for full := range table {
			if strings.HasPrefix(full, name) {
				matched = true
				if table[full] && !opts.longArgs[full] && !opts.longData[full] {
					takesValue = false
				}
			}
		}
	}
	return matched && takesValue
}

// curlNoArgShorts are curl's short options that take no value, the same
// class the clustered -X and body-flag patterns use. A K behind one of
// these is the config option (-sK, -aK); a K behind a value-taking option
// is that option's value (-oK writes the response to a file named K).
const curlNoArgShorts = "012346BGIJLMNORSVZafgijklnpqsv#"

func curlConfigOrAbbreviatedOptionMutating(rest []callWord) bool {
	for i := 0; i < len(rest); i++ {
		w := rest[i]
		tok := w.Value
		if !w.Literal {
			// The literal prefix still shows the option that was given:
			// -K"$CFG", --config="$CFG" and --jso "$JSON" all reach here
			// with the option in the prefix or as a literal word.
			tok = literalWordPrefix(w)
		}
		if w.Literal && tok == "--" {
			break
		}
		if strings.HasPrefix(tok, "--") {
			name, val, hasVal := strings.Cut(tok[2:], "=")
			consumed := false
			switch {
			case abbreviatedOption(name, "config", 4),
				abbreviatedOption(name, "json", 2),
				abbreviatedOption(name, "upload-file", 2):
				return true
			case strings.HasPrefix(name, "expand-"):
				switch strings.TrimPrefix(name, "expand-") {
				case "config", "json", "upload-file",
					"data", "data-ascii", "data-binary", "data-raw", "data-urlencode",
					"form", "form-string":
					return true
				case "request":
					value, known, took := optionValue(rest, i, val, hasVal)
					if methodValueMutating(value, known) {
						return true
					}
					consumed = took
				}
			}
			// A non-literal word (--output"$OUT") carries its value
			// in the expansion, so it never consumes the next word.
			if consumed || (!hasVal && w.Literal && longOptionTakesValue(curlOptions, name)) {
				i++
			}
			continue
		}
		if !strings.HasPrefix(tok, "-") || len(tok) < 2 {
			continue
		}
		for j := 1; j < len(tok); j++ {
			if tok[j] == 'K' {
				return true
			}
			if curlOptions.shortArgs[tok[j]] || curlOptions.shortData[tok[j]] {
				// A value-taking option ends the bundle; with no
				// attached value it consumes the next word, even
				// when that word looks like an option or is --.
				// In a non-literal word (-o"$OUT") the expansion
				// is the attached value, so the next word stays
				// an option of its own.
				if j == len(tok)-1 && w.Literal {
					i++
				}
				break
			}
			if strings.IndexByte(curlNoArgShorts, tok[j]) < 0 {
				break
			}
		}
	}
	return false
}

// The wget short options that take no value and can precede -e in a bundle
// (-qe, -de, -xe) are wgetOptions.shortFlags in target_command.go. A
// value-taking option ends the bundle: in -Oe the e is the output file
// name.

func wgetConfigOrAbbreviatedOptionMutating(rest []callWord) bool {
	for i := 0; i < len(rest); i++ {
		w := rest[i]
		tok := w.Value
		if !w.Literal {
			tok = literalWordPrefix(w)
		}
		if w.Literal && tok == "--" {
			break
		}
		if strings.HasPrefix(tok, "--") {
			name, val, hasVal := strings.Cut(tok[2:], "=")
			consumed := false
			switch {
			case abbreviatedOption(name, "config", 4),
				abbreviatedOption(name, "post-data", 6),
				abbreviatedOption(name, "post-file", 6),
				abbreviatedOption(name, "body-data", 6),
				abbreviatedOption(name, "body-file", 6):
				return true
			case abbreviatedOption(name, "method", 2):
				value, known, took := optionValue(rest, i, val, hasVal)
				if methodValueMutating(value, known) {
					return true
				}
				consumed = took
			case abbreviatedOption(name, "execute", 3):
				value, known, took := optionValue(rest, i, val, hasVal)
				if wgetrcCommandMutating(value, known) {
					return true
				}
				consumed = took
			}
			// A non-literal word (--output-document"$OUT") carries
			// its value in the expansion, so it never consumes the
			// next word.
			if consumed || (!hasVal && w.Literal && longOptionTakesValue(wgetOptions, name)) {
				i++
			}
			continue
		}
		if !strings.HasPrefix(tok, "-") || len(tok) < 2 {
			continue
		}
		for j := 1; j < len(tok); j++ {
			if tok[j] == 'e' {
				if j+1 < len(tok) {
					// An attached value in a non-literal word
					// (-e"method = P$M") is only the prefix.
					if wgetrcCommandMutating(tok[j+1:], w.Literal) {
						return true
					}
				} else {
					// -e"$COMMAND" attaches an expansion, so the
					// command is unknown and the next word is
					// not its value.
					if !w.Literal {
						return true
					}
					value, known, consumed := optionValue(rest, i, "", false)
					if wgetrcCommandMutating(value, known) {
						return true
					}
					if consumed {
						i++
					}
				}
				break
			}
			if wgetOptions.shortArgs[tok[j]] {
				// As with curl, an attached expansion
				// (-O"$OUT") is the value, so the next word
				// is not consumed.
				if j == len(tok)-1 && w.Literal {
					i++
				}
				break
			}
			if !wgetOptions.shortFlags[tok[j]] {
				break
			}
		}
	}
	return false
}

// wgetrcCommandMutating decides one wget -e/--execute command. The commands
// that send a body or set the method mutate; anything else (robots=off,
// method = GET) does not. An unknown command fails closed.
func wgetrcCommandMutating(command string, known bool) bool {
	if !known {
		return true
	}
	key, value, _ := strings.Cut(strings.TrimSpace(command), "=")
	// wgetrc parsing removes hyphens and underscores from command names
	// before lookup, so postdata, post-data and post_data are one command.
	key = strings.NewReplacer("-", "", "_", "").Replace(strings.ToLower(strings.TrimSpace(key)))
	value = strings.Trim(strings.TrimSpace(value), `"'`)
	switch key {
	case "postdata", "postfile", "bodydata", "bodyfile":
		return true
	case "method":
		return methodValueMutating(value, value != "")
	}
	return false
}

// The text forms are for the unparseable-command and script-payload
// fallbacks, where no parsed argv exists and the guard fails closed on the
// command text. They stay anchored to a curl or wget word so --config in
// another program's text does not count. The wget form accepts a bundled
// -e behind the no-value short flags (wgetOptions.shortFlags, so -qe
// counts and -Oe, where e is the output filename, does not), and its
// wgetrc keys ignore case and leading, internal and trailing hyphens or
// underscores, matching wgetrcCommandMutating; case-insensitivity is
// scoped to the keys, not the option spellings.
var (
	curlConfigTextRe = regexp.MustCompile(`\bcurl(?:ie)?\b[^;&|]*\s(?:-[0-46BGIJLMNORSVZafgijklnpqsv#]*K|--(?:conf|confi|config|js|jso|up|upl|uplo|uploa|upload(?:-[\w-]*)?|expand-(?:data[\w-]*|form[\w-]*|json|upload-file|config))(?:[\s=@'"{\\]|$)|--expand-request\s*=?\s*\\?["']?(?i:POST|PUT|PATCH|DELETE)\b)`)
	wgetConfigTextRe = regexp.MustCompile(`\bwget2?\b[^;&|]*\s(?:--(?:conf|confi|config|post-[df][\w-]*|body-[df][\w-]*)(?:[\s=@'"{\\]|$)|--(?:me|met|meth|metho|method)\s*=?\s*\\?["']?(?i:POST|PUT|PATCH|DELETE)\b|(?:-[46bcdFhHkKmnNpqrSvVx]*e|--exe[\w-]*)\s*=?\s*\\?["']?\s*(?:(?i:[-_]*p[-_]*o[-_]*s[-_]*t[-_]*(?:d[-_]*a[-_]*t[-_]*a|f[-_]*i[-_]*l[-_]*e)[-_]*)|(?i:[-_]*b[-_]*o[-_]*d[-_]*y[-_]*(?:d[-_]*a[-_]*t[-_]*a|f[-_]*i[-_]*l[-_]*e)[-_]*))\b|(?:-[46bcdFhHkKmnNpqrSvVx]*e|--exe[\w-]*)\s*=?\s*\\?["']?\s*(?i:[-_]*m[-_]*e[-_]*t[-_]*h[-_]*o[-_]*d[-_]*)\s*=\s*["']?(?i:POST|PUT|PATCH|DELETE)\b)`)
)

func configFileTextMutating(text string) bool {
	return curlConfigTextRe.MatchString(text) || wgetConfigTextRe.MatchString(text)
}
