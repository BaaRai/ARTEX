package intercept

import "strings"

// scanCommand reads the targets a command line declares. A simple curl or wget
// command skips the values of options that carry request body data: those words
// are sent to the target and do not name a connection. Any other command line,
// and every word not proven to be such a value, keeps the conservative
// command-string scan.
func (l *targetList) scanCommand(command string) {
	if l.scanCurlOrWget(command) {
		return
	}
	l.scan(command)
}

// scanCurlOrWget reads one simple curl or wget command and reports whether the
// command was read that way. Only a single simple command whose words are
// literal enough for ParseSimpleCommand is read here; a pipeline, list,
// expansion or substitution falls back to scan.
func (l *targetList) scanCurlOrWget(command string) bool {
	words, err := ParseSimpleCommand(command)
	if err != nil || len(words) == 0 || !words[0].Literal {
		return false
	}
	var option func(string) (skip, next bool)
	switch argvProgramName(words[0].Value) {
	case "curl":
		option = curlDataOption
	case "wget":
		option = wgetDataOption
	default:
		return false
	}
	// Blank the skipped words in a copy of the command line and run the normal
	// command-string scan over what is left. Blanks keep every offset, quote and
	// separator of the other words, so the targets and their order stay the
	// same as a scan of the command without the data values.
	filtered := []byte(command)
	blank := func(w argvWord) {
		for i := w.Start; i < w.End && i < len(filtered); i++ {
			filtered[i] = ' '
		}
	}
	skipNext := false
	for _, w := range words[1:] {
		if skipNext {
			blank(w)
			skipNext = false
			continue
		}
		if w.Literal {
			if skip, next := option(w.Value); skip {
				blank(w)
				skipNext = next
			}
		}
	}
	l.scan(string(filtered))
	return true
}

// curlDataLongOptions are curl's long options whose value is request body
// data. Their value is sent to the destination, not connected to. Header
// options stay out: a Host or User-Agent value can name an address the call
// reaches, so it stays a target.
var curlDataLongOptions = map[string]bool{
	"data": true, "data-ascii": true, "data-binary": true, "data-raw": true,
	"data-urlencode": true, "json": true, "url-query": true,
	"form": true, "form-string": true,
}

// curlShortArgOptions are the curl short options that take a value. A short
// option cluster is read left to right and stops at the first one: the rest of
// the word is that option's value, not more options.
var curlShortArgOptions = map[byte]bool{
	'A': true, 'b': true, 'c': true, 'C': true, 'd': true, 'D': true,
	'e': true, 'E': true, 'F': true, 'H': true, 'K': true, 'm': true,
	'o': true, 'P': true, 'Q': true, 'r': true, 't': true, 'T': true,
	'u': true, 'U': true, 'w': true, 'x': true, 'X': true, 'y': true,
	'Y': true, 'z': true,
}

// curlShortDataOptions are the curl short options whose value is request body
// data: -d (data) and -F (form). -x (proxy) and -X (method) stay targets: a
// proxy value names a connection.
var curlShortDataOptions = map[byte]bool{'d': true, 'F': true}

// wgetDataLongOptions are wget's long options whose value is request body
// data. The input-file and base options are not here: the URLs in them are
// fetched, so they stay targets.
var wgetDataLongOptions = map[string]bool{
	"post-data": true, "post-file": true, "body-data": true, "body-file": true,
}

func curlDataOption(word string) (skip, next bool) {
	if strings.HasPrefix(word, "--") {
		return longDataOption(word, curlDataLongOptions)
	}
	return shortDataOption(word, curlShortDataOptions, curlShortArgOptions)
}

func wgetDataOption(word string) (skip, next bool) {
	if !strings.HasPrefix(word, "--") {
		return false, false
	}
	return longDataOption(word, wgetDataLongOptions)
}

// longDataOption reports whether a long option word is one of names. A value
// attached with "=" is skipped with the option; a bare option consumes the
// next word.
func longDataOption(word string, names map[string]bool) (skip, next bool) {
	name, _, hasValue := strings.Cut(word[2:], "=")
	if !names[name] {
		return false, false
	}
	return true, !hasValue
}

// shortDataOption reports whether a short option word is one of data. The
// cluster is read left to right: a data option skips the rest of the word as
// its attached value, or the next word when it is last in the cluster. Any
// other option that takes a value stops the scan so the value is not read as
// options.
func shortDataOption(word string, data, args map[byte]bool) (skip, next bool) {
	if len(word) < 2 || word[0] != '-' || word[1] == '-' {
		return false, false
	}
	for i := 1; i < len(word); i++ {
		c := word[i]
		if data[c] {
			return true, i == len(word)-1
		}
		if args[c] {
			return false, false
		}
	}
	return false, false
}
