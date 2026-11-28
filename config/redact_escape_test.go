package config

import "testing"

func TestRedactEscapedAndMalformedPasswords(t *testing.T) {
	cases := []struct{ name, in, want string }{
		{"quoted apostrophe", `host=localhost password='pa\'ss' dbname=d`, `host=localhost password=**** dbname=d`},
		{"unquoted space", `host=localhost password=pa\ ss dbname=d`, `host=localhost password=**** dbname=d`},
		{"escaped backslash", `password='pa\\ss' host=localhost`, `password=**** host=localhost`},
		{"escaped quote", `password="pa\"ss" host=localhost`, `password=**** host=localhost`},
		{"unterminated quoted password", `password='pa ss dbname=d`, `password=****`},
		{"trailing escape", `password=pa\`, `password=****`},
		{"multiple passwords", `password='one\'suffix' password=two\ suffix host=h`, `password=**** password=**** host=h`},
		{"opaque URL", `postgres:user:secret@host`, `postgres:[redacted]`},
		{"opaque URL query", `postgresql:user:secret@host?password=more`, `postgresql:[redacted]`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := Redact(tc.in); got != tc.want {
				t.Fatalf("Redact(%q) = %q; want %q", tc.in, got, tc.want)
			}
		})
	}
}
