package sourceintel

import (
	"encoding/json"
	"os/exec"
	"path/filepath"
	"testing"
)

// springAuthCases are Spring controllers with the auth hint each route must get.
// Both extractors, the Go one and the script of the greybox-source skill, run
// over them.
var springAuthCases = []struct {
	name, source string
	want         map[string]string // "METHOD /path" -> auth hint
}{
	{
		name: "method annotations",
		source: `@RestController
@RequestMapping("/billing")
public class BillingController {
    @Secured("ROLE_FINANCE")
    @PostMapping("/refund")
    public void refund() {}

    @GetMapping("/invoices")
    @RolesAllowed("FINANCE")
    public String invoices() { return ""; }

    @PreAuthorize(
        "hasRole('FINANCE')"
    )
    @GetMapping("/ledger")
    public String ledger() { return ""; }

    @GetMapping("/open")
    public String open() { return ""; }

    // @Secured("ROLE_FINANCE")
    @GetMapping("/commented")
    // @RolesAllowed("FINANCE")
    public String commented() { return ""; }
}
`,
		want: map[string]string{
			"POST /billing/refund":   AuthHintProtected,
			"GET /billing/invoices":  AuthHintProtected,
			"GET /billing/ledger":    AuthHintProtected,
			"GET /billing/open":      AuthHintUnknown,
			"GET /billing/commented": AuthHintUnknown,
		},
	},
	{
		name: "class annotation after the mapping",
		source: `@RestController
@RequestMapping("/admin")
@PreAuthorize("hasRole('ADMIN')")
public class AdminController {
    @DeleteMapping("/users/{id}")
    public void delete(String id) {}
}
`,
		want: map[string]string{"DELETE /admin/users/{id}": AuthHintProtected},
	},
	{
		name: "class annotation wins over a public-looking path",
		source: `@Secured("ROLE_ADMIN")
@RestController
public class StatusController {
    @GetMapping("/status")
    public String status() { return "ok"; }
}
`,
		want: map[string]string{"GET /status": AuthHintProtected},
	},
	{
		name: "multi-line class annotations and brace on the next line",
		source: `@PreAuthorize(
    "hasRole('ADMIN')"
)
/** Reports. */

@SuppressWarnings({
    "unused"
})
public class ReportController
    extends BaseController
{
    @GetMapping("/daily")
    public String daily() { return ""; }
}
`,
		want: map[string]string{"GET /daily": AuthHintProtected},
	},
	{
		name: "class annotation on the declaration line",
		source: `@RolesAllowed("ADMIN") public class InlineController {
    @GetMapping("/inline")
    public String inline() { return ""; }
}
`,
		want: map[string]string{"GET /inline": AuthHintProtected},
	},
	{
		name: "method opens a route of a protected class",
		source: `@PreAuthorize("isAuthenticated()")
public class MixedController {
    @PermitAll
    @GetMapping("/a")
    public String a() { return ""; }

    @PreAuthorize("permitAll()")
    @GetMapping("/b")
    public String b() { return ""; }

    @Secured("IS_AUTHENTICATED_ANONYMOUSLY")
    @GetMapping("/c")
    public String c() { return ""; }

    @GetMapping("/d")
    public String d() { return ""; }
}
`,
		want: map[string]string{
			"GET /a": AuthHintPublic,
			"GET /b": AuthHintPublic,
			"GET /c": AuthHintPublic,
			"GET /d": AuthHintProtected,
		},
	},
	{
		name: "method guards a route of an open class",
		source: `@PermitAll
public class OpenController {
    @GetMapping("/news")
    public String news() { return ""; }

    @Secured("ROLE_EDITOR")
    @PostMapping("/news")
    public void publish() {}
}
`,
		want: map[string]string{
			"GET /news":  AuthHintPublic,
			"POST /news": AuthHintProtected,
		},
	},
	{
		name: "protection stays on its own class",
		source: `@Secured("ROLE_ADMIN")
public class OuterController {
    @GetMapping("/outer")
    public String outer() { return ""; }

    public static class InnerController {
        @GetMapping("/inner")
        public String inner() { return ""; }
    }

    @GetMapping("/outer-again")
    public String again() { return ""; }
}

public class NextController {
    @GetMapping("/next")
    public String next() { return ""; }
}
`,
		want: map[string]string{
			"GET /outer":       AuthHintProtected,
			"GET /inner":       AuthHintUnknown,
			"GET /outer-again": AuthHintProtected,
			"GET /next":        AuthHintUnknown,
		},
	},
	{
		name: "names and descriptions do not protect a class",
		source: `import com.example.Authenticate;

@Tag(description = "Authenticate users")
public class AuthenticateController {
    @Autowired private Guard authorize;
    @PostMapping("/sessions")
    public void create() {}
}
`,
		want: map[string]string{"POST /sessions": AuthHintUnknown},
	},
}

func checkSpringAuth(t *testing.T, routes []SourceRoute, want map[string]string) {
	t.Helper()
	got := map[string]string{}
	for _, r := range routes {
		got[r.Method+" "+r.Path] = r.AuthHint
	}
	if len(got) != len(want) {
		t.Errorf("routes = %v, want %v", got, want)
	}
	for route, hint := range want {
		if got[route] != hint {
			t.Errorf("%s auth_hint = %q, want %q", route, got[route], hint)
		}
	}
}

func TestSpringAuthHints(t *testing.T) {
	for _, tc := range springAuthCases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeFixture(t, root, "Controller.java", tc.source)
			surf, err := ExtractDir(root, ExtractOptions{})
			if err != nil {
				t.Fatalf("ExtractDir: %v", err)
			}
			checkSpringAuth(t, surf.Routes, tc.want)
		})
	}
}

// The script of the greybox-source skill repeats the rules of this package, so
// it has to give the same hints.
func TestSpringAuthHintsSkillScript(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 is not installed")
	}
	script := filepath.Join("..", "skills", "greybox-source", "scripts", "extract_source_surface.py")
	for _, tc := range springAuthCases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeFixture(t, root, "Controller.java", tc.source)
			out, err := exec.Command(python, script, root).Output()
			if err != nil {
				t.Fatalf("run %s: %v", script, err)
			}
			var surf Surface
			if err := json.Unmarshal(out, &surf); err != nil {
				t.Fatalf("decode surface: %v", err)
			}
			checkSpringAuth(t, surf.Routes, tc.want)
		})
	}
}
