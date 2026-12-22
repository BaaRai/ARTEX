package sourceintel

import (
	"cmp"
	"encoding/json"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// springAuthCases are Spring controllers with the auth hint each route must get.
// Both extractors, the Go one and the script of the greybox-source skill, run
// over them.
var springAuthCases = []struct {
	name, source string
	file         string            // Controller.java when empty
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
public class ExpressionController {
    @PreAuthorize("permitAll()")
    @GetMapping("/a")
    public String a() { return ""; }

    @GetMapping("/b")
    public String b() { return ""; }
}

@RolesAllowed("ADMIN")
public class JsrController {
    @PermitAll
    @GetMapping("/c")
    public String c() { return ""; }
}

@Secured("ROLE_ADMIN")
public class SecuredController {
    @Secured("IS_AUTHENTICATED_ANONYMOUSLY")
    @GetMapping("/d")
    public String d() { return ""; }
}
`,
		want: map[string]string{
			"GET /a": AuthHintPublic,
			"GET /b": AuthHintProtected,
			"GET /c": AuthHintPublic,
			"GET /d": AuthHintPublic,
		},
	},
	{
		// Spring checks each annotation family on its own.
		name: "opening one annotation family keeps the others",
		source: `@Secured("ROLE_ADMIN")
public class FamilyController {
    @PreAuthorize("permitAll()")
    @GetMapping("/a")
    public String a() { return ""; }

    @PermitAll
    @GetMapping("/b")
    public String b() { return ""; }
}
`,
		want: map[string]string{
			"GET /a": AuthHintProtected,
			"GET /b": AuthHintProtected,
		},
	},
	{
		name: "role names that look like open access",
		source: `public class RoleController {
    @RolesAllowed("permitAll")
    @GetMapping("/a")
    public String a() { return ""; }

    @RolesAllowed("IS_AUTHENTICATED_ANONYMOUSLY")
    @GetMapping("/b")
    public String b() { return ""; }
}
`,
		want: map[string]string{
			"GET /a": AuthHintProtected,
			"GET /b": AuthHintProtected,
		},
	},
	{
		name: "method names do not open a route",
		source: `@Secured("ROLE_ADMIN")
public class GuardedNames {
    @GetMapping("/a")
    public String skipAuth() { return ""; }
}

public class PlainNames {
    @GetMapping("/b")
    public String skipAuth() { return ""; }

    @AllowAnonymous
    @GetMapping("/c")
    public String c() { return ""; }
}
`,
		want: map[string]string{
			"GET /a": AuthHintProtected,
			"GET /b": AuthHintUnknown,
			"GET /c": AuthHintPublic,
		},
	},
	{
		name: "guard call on the line of the method body",
		source: `public class InlineGuardController {
    @GetMapping("/a")
    public String a() { authenticate(); return ""; }

    @GetMapping("/b")
    public String b() { return ""; }
}
`,
		want: map[string]string{
			"GET /a": AuthHintProtected,
			"GET /b": AuthHintUnknown,
		},
	},
	{
		name: "brace in a block comment",
		source: `@Secured("ROLE_ADMIN")
public class OuterController {
    public static class InnerController {
        /* } */
        @GetMapping("/inner")
        public String inner() { return ""; }
    }
}
`,
		want: map[string]string{"GET /inner": AuthHintUnknown},
	},
	{
		name: "access annotation far below the mapping",
		source: "@PermitAll\npublic class LongController {\n    @GetMapping(\"/long\")\n    @Operation(\n" +
			strings.Repeat("        // detail\n", 40) +
			"    )\n    @RolesAllowed(\"ADMIN\")\n    public String get() { return \"\"; }\n}\n",
		want: map[string]string{"GET /long": AuthHintProtected},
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
	{
		name: "delimiters inside annotation arguments",
		source: `public class ReportController {
    @PreAuthorize("hasRole('ADMIN')")
    @Operation(summary = "Read; inspect {all}")
    @GetMapping("/strings")
    public String strings() { return ""; }

    @RolesAllowed({
        "ADMIN"
    }
    )
    @GetMapping("/array")
    public String array() { return ""; }

    private Guard authorize; // authorize
    @GetMapping("/after-field")
    public String afterField() { return ""; }
}
`,
		want: map[string]string{
			"GET /strings":     AuthHintProtected,
			"GET /array":       AuthHintProtected,
			"GET /after-field": AuthHintUnknown,
		},
	},
	{
		name: "block comments",
		source: `/*
@Secured("ROLE_ADMIN")
*/
public class CommentedController {
    /*
    @PreAuthorize("isAuthenticated()")
    */
    @GetMapping("/commented")
    public String commented() { return ""; }

    @Secured("ROLE_ADMIN")
    /*
    @PermitAll
    */
    @GetMapping("/live")
    public String live() { return ""; }
}
`,
		want: map[string]string{
			"GET /commented": AuthHintUnknown,
			"GET /live":      AuthHintProtected,
		},
	},
	{
		name: "access words in documentation",
		source: `@Tag(description = "Callers need @Secured")
public class DocsController {
    @PreAuthorize("hasRole('ADMIN')")
    @Operation(description = "permitAll")
    @GetMapping("/guarded")
    public String guarded() { return ""; }

    @GetMapping("/plain")
    public String plain() { return ""; }
}
`,
		want: map[string]string{
			"GET /guarded": AuthHintProtected,
			"GET /plain":   AuthHintUnknown,
		},
	},
	{
		name: "documentation does not open a protected class",
		source: `@Secured("ROLE_ADMIN")
@Tag(description = "permitAll")
public class GuardedController {
    @Operation(description = "permitAll")
    @GetMapping("/guarded")
    public String guarded() { return ""; }
}
`,
		want: map[string]string{"GET /guarded": AuthHintProtected},
	},
	{
		name: "permitAll as part of an expression",
		source: `public class ExpressionController {
    @PreAuthorize("permitAll() and hasRole('ADMIN')")
    @GetMapping("/both")
    public String both() { return ""; }

    @PreAuthorize(value = "permitAll")
    @GetMapping("/open")
    public String open() { return ""; }
}
`,
		want: map[string]string{
			"GET /both": AuthHintProtected,
			"GET /open": AuthHintPublic,
		},
	},
	{
		name: "CRLF line endings and non-ASCII text",
		source: "// Café menu – naïve résumé export\r\n@Secured(\"ROLE_CAFÉ\")\r\npublic class CafeController {\r\n" +
			"    @Operation(summary = \"Café menu – read; inspect\")\r\n    @GetMapping(\"/crlf\")\r\n    public String crlf() { return \"\"; }\r\n\r\n" +
			"    @Secured(\"IS_AUTHENTICATED_ANONYMOUSLY\")\r\n    @GetMapping(\"/open\")\r\n    public String open() { return \"café\"; }\r\n}\r\n",
		want: map[string]string{
			"GET /crlf": AuthHintProtected,
			"GET /open": AuthHintPublic,
		},
	},
	{
		name:   "guard call on a last line without a newline",
		source: "public class LastLineController {\n    @GetMapping(\"/a\")\n    public void a() { authenticate(); }}",
		want:   map[string]string{"GET /a": AuthHintProtected},
	},
	{
		name: "class keyword in a string",
		source: `@Secured("ROLE_ADMIN")
public class LabelController {
    private static final String LABEL = "class labels";
    @PostMapping(path = "/a", consumes = {"application/json"})
    public void a() {}
}
`,
		want: map[string]string{"POST /a": AuthHintProtected},
	},
	{
		name: "nested types do not inherit access",
		source: `@RestController
@RequestMapping("/outer")
@PreAuthorize("hasRole('ADMIN')")
public class OuterController {
    interface Api {
        @GetMapping("/api")
        String api();
    }

    enum Kind { A, B }

    record Item(String name) {}

    @Secured("ROLE_ADMIN")
    interface GuardedApi
    {
        @GetMapping("/guarded")
        String guarded();
    }

    @GetMapping("/own")
    public String own() { return ""; }
}
`,
		want: map[string]string{
			"GET /outer/api":     AuthHintUnknown,
			"GET /outer/guarded": AuthHintProtected,
			"GET /outer/own":     AuthHintProtected,
		},
	},
	{
		name: "nested types on one line",
		source: `@Secured("ROLE_ADMIN")
public class OneLineController {
    interface Marker {} @GetMapping("/after")
    public void after() {}

    interface Api { @GetMapping("/inside") String inside(); }

    @GetMapping("/own")
    public void own() {}
}
`,
		want: map[string]string{
			"GET /after":  AuthHintProtected,
			"GET /inside": AuthHintUnknown,
			"GET /own":    AuthHintProtected,
		},
	},
	{
		name: "escaped quotes in a text block",
		source: `public class TextBlockController {
    @Operation(description = """
        Quote \"""
        @Secured("ROLE_ADMIN")
        """)
    @GetMapping("/a")
    public String a() { return ""; }

    @Secured("ROLE_ADMIN")
    @GetMapping("/b")
    public String b() { return ""; }
}
`,
		want: map[string]string{
			"GET /a": AuthHintUnknown,
			"GET /b": AuthHintProtected,
		},
	},
	{
		name: "DenyAll",
		source: `@PermitAll
public class ClosedRouteController {
    @DenyAll
    @GetMapping("/a")
    public String a() { return ""; }

    @GetMapping("/b")
    public String b() { return ""; }
}

@DenyAll
public class ClosedController {
    @GetMapping("/c")
    public String c() { return ""; }

    @PermitAll
    @GetMapping("/d")
    public String d() { return ""; }
}
`,
		want: map[string]string{
			"GET /a": AuthHintProtected,
			"GET /b": AuthHintPublic,
			"GET /c": AuthHintProtected,
			"GET /d": AuthHintPublic,
		},
	},
	{
		name: "several type declarations on one line",
		source: `public class SeveralTypesController {
    interface Empty {} @PreAuthorize("hasRole('ADMIN')") interface Api { @GetMapping("/a") String a(); }

    interface Closed { } enum Kind { A } @GetMapping("/b")
    public String b() { return ""; }
}
`,
		want: map[string]string{
			"GET /a": AuthHintProtected,
			"GET /b": AuthHintUnknown,
		},
	},
	{
		name: "variable named record",
		source: `@Secured("ROLE_ADMIN")
public class RecordController {
    boolean isItem(Object record) {
        boolean match = record instanceof Item;
        return match;
    }

    @GetMapping("/a") public String a() { return ""; }
}
`,
		want: map[string]string{"GET /a": AuthHintProtected},
	},
	{
		name: "braces in a record header",
		source: `@Secured("ROLE_ADMIN")
public class HeaderController {
    record Item(@JsonAlias({"n"}) String name) { }

    @PermitAll
    interface Api
    {
        @PostMapping(path = "/a", consumes = {"application/json"})
        String a();
    }

    @GetMapping("/b")
    public String b() { return ""; }
}
`,
		want: map[string]string{
			"POST /a": AuthHintPublic,
			"GET /b":  AuthHintProtected,
		},
	},
	{
		name:   "annotation names in JavaScript",
		file:   "routes.js",
		source: "app.get(\"/a\", describe(\"uses @Secured\"), handler);\n",
		want:   map[string]string{"GET /a": AuthHintUnknown},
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
			writeFixture(t, root, cmp.Or(tc.file, "Controller.java"), tc.source)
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
			writeFixture(t, root, cmp.Or(tc.file, "Controller.java"), tc.source)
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
