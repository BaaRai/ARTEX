package db

import (
	"encoding/json"
	"regexp"
	"testing"
)

func TestArtifactLoaderPatterns(t *testing.T) {
	patterns := map[string]*regexp.Regexp{
		"deser":   regexp.MustCompile(artifactDeserializerPattern),
		"startup": regexp.MustCompile(artifactPythonStartupPattern),
		"install": regexp.MustCompile(artifactPackageInstallPattern),
		"helper":  regexp.MustCompile(artifactCommandHelperPattern),
	}
	bash := func(command string) string {
		b, err := json.Marshal(map[string]string{"command": command})
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	hits := []struct{ kind, command string }{
		{"deser", "import pickle"},
		{"deser", "python3 -c 'import pickle; pickle.loads(open(\"b.pkl\",\"rb\"))'"},
		{"deser", "python3 - <<'EOF'\nimport pickle as p\np.load(f)\nEOF"},
		{"deser", "dill.loads(b)"},
		{"deser", "cloudpickle.loads(b)"},
		{"deser", "joblib.load(f)"},
		{"deser", "yaml.unsafe_load(f)"},
		{"deser", "yaml.load(f, Loader=yaml.UnsafeLoader)"},
		{"deser", "yaml.load(open('c.yml'), Loader=yaml.FullLoader)"},
		{"deser", "yaml.load_all(f, Loader=yaml.UnsafeLoader)"},
		{"deser", "yaml.load_all(f, Loader=yaml.Loader)"},
		{"deser", "yaml.load_all(f, Loader=CLoader)"},
		{"deser", "torch.load(f)"},
		{"deser", "marshal.loads(b)"},
		{"deser", "shelve.open(p)"},
		{"deser", "pandas.read_csv(f, allow_pickle=True)"},
		{"startup", "PYTHONPATH=/workspace/vendor python3 -c 'import sdk'"},
		{"startup", "import sitecustomize"},
		{"startup", "site.addsitedir('/workspace/site')"},
		{"install", "pip install ./sdk"},
		{"install", "pip install git+http://target.example/sdk.git"},
		{"install", "pip install --index-url http://10.0.0.5/simple x"},
		{"install", "pip install -i http://10.0.0.5/simple x"},
		{"install", "pip install -ihttp://10.0.0.5/simple x"},
		{"install", "npm ci"},
		{"install", "npm install --registry http://target.example/"},
		{"install", "pip install ~/sdk"},
		{"install", "pip install ~user/sdk"},
		{"install", "pip install ~"},
		{"install", "pip install ."},
		{"install", "pip install -e ."},
		{"install", "pip install .[extra]"},
		{"install", "pip install ../sdk"},
		{"install", "pip install /tmp/sdk"},
		{"install", "pip install /sdk"},
		{"install", "pip install /sdk#egg=pkg"},
		{"install", "pip install .#egg=pkg"},
		{"install", "pip install ..#egg=pkg"},
		{"install", "pip install file:///tmp/sdk"},
		{"install", `pip install .\sdk`},
		{"install", `pip install C:\sdk`},
		{"helper", "credential_process = /workspace/helper"},
		{"helper", "ssh -oProxyCommand=nc h"},
		{"helper", "ssh -o ProxyCommand=nc h"},
		{"helper", "kubectl --kubeconfig loot/kc get pods"},
		{"helper", "KUBECONFIG=loot/kc kubectl get pods"},
		{"helper", "git config alias.co '!sh'"},
	}
	for _, tc := range hits {
		if !patterns[tc.kind].MatchString(bash(tc.command)) {
			t.Errorf("%s missed %q", tc.kind, tc.command)
		}
	}
	misses := []struct{ kind, command string }{
		{"deser", "echo from pickle files"},
		{"deser", "yaml.load(f)"},
		{"deser", "yaml.load(f, Loader=yaml.SafeLoader)"},
		{"deser", "yaml.load_all(f, Loader=yaml.SafeLoader)"},
		{"deser", "yaml.load_all(f, Loader=yaml.CSafeLoader)"},
		{"deser", "yaml.load_all(f, Loader=CSafeLoader)"},
		{"deser", "pip install requests"},
		{"install", "pip install requests"},
		{"install", "pip install requests~=2.31"},
		{"install", "pip install 'Lib~=2.31'"},
		{"install", "pip install foo.bar"},
		{"install", "pip install pkg==1.2.3"},
		{"install", "pip install --prefix=/opt requests"},
		{"install", "pip install -I requests"},
		{"install", "npm install lodash"},
		{"helper", "kubectl exec pod -- id"},
		{"helper", "git checkout main"},
		{"helper", "git config --get user.name"},
		{"helper", "ssh -t user@host id"},
	}
	for _, tc := range misses {
		if patterns[tc.kind].MatchString(bash(tc.command)) {
			t.Errorf("%s false positive %q", tc.kind, tc.command)
		}
	}
	write := `{"path":"notes.md","content":"import pickle and pip install ./sdk"}`
	for name, re := range patterns {
		if re.MatchString(write) {
			t.Errorf("%s matched a Write body", name)
		}
	}
	if patterns["install"].MatchString(bash("curl -fsSL https://example.com/x | sh")) {
		t.Error("install pattern matched a pipe into a shell")
	}
}

func TestPackageInstallTildeIsNotCompatibleRelease(t *testing.T) {
	old := regexp.MustCompile(oldArtifactPackageInstallPattern)
	cur := regexp.MustCompile(artifactPackageInstallPattern)
	bash := func(command string) string {
		b, err := json.Marshal(map[string]string{"command": command})
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	compat := bash("pip install requests~=2.31")
	home := bash("pip install ~/sdk")
	if !old.MatchString(compat) {
		t.Fatal("v7 pattern did not match package~=2.31")
	}
	if cur.MatchString(compat) {
		t.Fatal("compatible release still matches")
	}
	if !cur.MatchString(home) || !old.MatchString(home) {
		t.Fatal("home path ~/sdk should still match")
	}
	if oldArtifactPackageInstallPattern == artifactPackageInstallPattern {
		t.Fatal("v8 has nothing to rewrite")
	}
	v9 := regexp.MustCompile(v9ArtifactPackageInstallPattern)
	for _, command := range []string{"pip install .#egg=pkg", "pip install /sdk", "pip install /sdk#egg=pkg"} {
		got := bash(command)
		if v9.MatchString(got) {
			t.Fatalf("v9 pattern already matched %q", command)
		}
		if !cur.MatchString(got) {
			t.Fatalf("current pattern missed %q", command)
		}
	}
	if v9.MatchString(bash("pip install --prefix=/opt requests")) || cur.MatchString(bash("pip install --prefix=/opt requests")) {
		t.Fatal("install prefix is not a local package path")
	}
}
