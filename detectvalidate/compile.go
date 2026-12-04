package detectvalidate

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

// SigmaCompiler turns a Sigma rule into KQL. The engine and the validator only know this interface: ARTEX ships no
// Python and no pySigma, so the compiler is optional tooling the operator provides (see docs/detection-validation.md
// for the pinned versions, the pipeline and the field and table mapping). Without one, KQL rules still validate.
type SigmaCompiler interface {
	Compile(ctx context.Context, sigmaYAML string) (kql string, err error)
}

// ErrCompilerUnavailable is returned when no compiler is configured. The rule stays unvalidated.
var ErrCompilerUnavailable = errors.New("Sigma compilation is not available on this server")

// CompileError means the rule itself is wrong (the compiler rejected it). Message is safe to show: no paths, no
// environment.
type CompileError struct{ Message string }

func (e *CompileError) Error() string { return "Sigma rule does not compile: " + e.Message }

// UnavailableCompiler is the compiler of a server with none configured.
type UnavailableCompiler struct{}

func (UnavailableCompiler) Compile(context.Context, string) (string, error) {
	return "", ErrCompilerUnavailable
}

// Limits of the compiler subprocess.
const (
	MaxSigmaBytes   = 64 << 10
	maxCompilerOut  = 64 << 10
	compilerTimeout = 20 * time.Second
)

// ExecCompiler runs an operator-provided executable that reads one Sigma rule on stdin and writes KQL on stdout.
// Contract: exit 0 is success; exit 2 means the rule is invalid (reason on stderr); any other exit is a failure
// of the tool, not of the rule. The executable and its fixed arguments (for example the pipeline file) come from
// configuration, never from the rule: the rule body goes only to stdin, never to a shell or an argument. The
// process gets an empty environment apart from a fixed PATH and locale, a bounded runtime, and bounded input and
// output. It cannot be stopped from using the network by this code: run it where the image or host forbids that.
type ExecCompiler struct {
	Path    string
	Args    []string
	Timeout time.Duration // default 20 s
}

var (
	pathLike = regexp.MustCompile(`(?:[A-Za-z]:\\|/)[^\s"']+`)
	envLike  = regexp.MustCompile(`\b[A-Z][A-Z0-9_]{2,}=\S+`)
)

// scrubCompilerMessage keeps the first lines of a compiler message without paths or environment assignments.
func scrubCompilerMessage(s string) string {
	s = strings.ToValidUTF8(s, "?")
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) > 3 {
		lines = lines[:3]
	}
	s = strings.Join(lines, " ")
	s = pathLike.ReplaceAllString(s, "<path>")
	s = envLike.ReplaceAllString(s, "<env>")
	s = RedactCell(s)
	if utf8.RuneCountInString(s) > 300 {
		s = string([]rune(s)[:300])
	}
	if strings.TrimSpace(s) == "" {
		return "the compiler gave no reason"
	}
	return s
}

func (c ExecCompiler) Compile(ctx context.Context, sigma string) (string, error) {
	if c.Path == "" {
		return "", ErrCompilerUnavailable
	}
	if len(sigma) > MaxSigmaBytes {
		return "", &CompileError{Message: fmt.Sprintf("the rule is larger than %d bytes", MaxSigmaBytes)}
	}
	if strings.ContainsRune(sigma, 0) {
		return "", &CompileError{Message: "the rule contains a NUL byte"}
	}
	to := c.Timeout
	if to <= 0 {
		to = compilerTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, to)
	defer cancel()
	cmd := exec.CommandContext(ctx, c.Path, c.Args...)
	cmd.Env = []string{"PATH=/usr/local/bin:/usr/bin:/bin", "LC_ALL=C.UTF-8", "PYTHONIOENCODING=utf-8", "PYTHONDONTWRITEBYTECODE=1"}
	cmd.Dir = "/"
	cmd.WaitDelay = 500 * time.Millisecond // a grandchild holding the pipes open must not outlive the timeout
	cmd.Stdin = strings.NewReader(sigma)
	var out, errb limitedBuffer
	out.max, errb.max = maxCompilerOut, 4096
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	if ctx.Err() != nil {
		return "", errors.New("the Sigma compiler timed out")
	}
	if out.over {
		return "", errors.New("the Sigma compiler produced too much output")
	}
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) && ee.ExitCode() == 2 {
			return "", &CompileError{Message: scrubCompilerMessage(errb.String())}
		}
		return "", errors.New("the Sigma compiler failed")
	}
	kql := strings.TrimSpace(out.String())
	if kql == "" {
		return "", errors.New("the Sigma compiler produced no query")
	}
	return kql, nil
}

// limitedBuffer keeps at most max bytes and notes when more arrived. It does not embed bytes.Buffer: that would
// promote ReadFrom, which io.Copy prefers, and bypass the limit.
type limitedBuffer struct {
	buf  bytes.Buffer
	max  int
	over bool
}

func (b *limitedBuffer) String() string { return b.buf.String() }

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if room := b.max - b.buf.Len(); len(p) > room {
		if room > 0 {
			b.buf.Write(p[:room])
		}
		b.over = true
		return len(p), nil
	}
	return b.buf.Write(p)
}
