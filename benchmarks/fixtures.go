package benchmarks

// Fixture is a deliberately-vulnerable application used to benchmark ARTEX's
// detection quality (spec P3). Every fixture is LocalOnly: benchmarks run only
// against an instance the operator has stood up in an isolated local
// environment, never a hosted or third-party target. This catalog is metadata
// only — it does not fetch, deploy or run anything. Which fixtures to stand up
// is the operator's choice (the spec requires asking before running).
type Fixture struct {
	Key         string `json:"key"`
	Name        string `json:"name"`
	Description string `json:"description"`
	RepoURL     string `json:"repo_url"`
	LocalOnly   bool   `json:"local_only"`
}

var fixtures = []Fixture{
	{"juice-shop", "OWASP Juice Shop", "Modern vulnerable web app (broad OWASP coverage).",
		"https://github.com/juice-shop/juice-shop", true},
	{"webgoat", "OWASP WebGoat", "Deliberately insecure teaching application.",
		"https://github.com/WebGoat/WebGoat", true},
	{"crapi", "OWASP crAPI", "Completely Ridiculous API — API-security benchmark.",
		"https://github.com/OWASP/crAPI", true},
	{"owasp-benchmark", "OWASP Benchmark", "Scored test suite for scanner accuracy.",
		"https://github.com/OWASP-Benchmark/BenchmarkJava", true},
}

// Fixtures returns the benchmark fixture catalog.
func Fixtures() []Fixture {
	out := make([]Fixture, len(fixtures))
	copy(out, fixtures)
	return out
}

// FixtureByKey returns one fixture, or (zero,false) if unknown.
func FixtureByKey(key string) (Fixture, bool) {
	for _, f := range fixtures {
		if f.Key == key {
			return f, true
		}
	}
	return Fixture{}, false
}
