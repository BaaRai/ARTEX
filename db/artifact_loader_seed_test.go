package db

import (
	"regexp"
	"testing"
)

// #767: the v5 ask rules match loader call text in the tool input, and do not
// match an ordinary install, checkout or probe.
func TestArtifactLoaderAskPatterns(t *testing.T) {
	cases := []struct {
		name    string
		pattern string
		hit     []string
		miss    []string
	}{
		{
			name: "deserializer", pattern: pythonDeserializerPattern,
			hit: []string{
				`{"command":"python -c \"import pickle; pickle.load(open('b.pkl','rb'))\""}`,
				`{"command":"python -c \"import pickle; pickle.loads(data)\""}`,
				`{"command":"python -c \"pickle.Unpickler(f).load()\""}`,
				`{"command":"python -c \"import joblib; joblib.load(path)\""}`,
				`{"command":"python -c \"import shelve; shelve.open('state')\""}`,
				`{"command":"python -c \"import pandas as pd; pd.read_pickle('b.pkl')\""}`,
				`{"command":"python -c \"numpy.load('a.npy', allow_pickle=True)\""}`,
			},
			miss: []string{
				`{"command":"python -c \"print(1)\""}`,
				`{"command":"curl -s http://t.example/api/users"}`,
				`{"command":"git checkout main"}`,
			},
		},
		{
			name: "startup hook", pattern: pythonStartupHookPattern,
			hit: []string{
				`{"command":"python -c \"import sitecustomize\""}`,
				`{"command":"python -c \"import site; site.addsitedir('/work')\""}`,
				`{"command":"python usercustomize.py"}`,
			},
			miss: []string{
				`{"command":"python -c \"import site; print(site.getsitepackages())\""}`,
				`{"command":"echo sitecustomize is a hook"}`,
				`{"command":"pip install requests"}`,
			},
		},
		{
			name: "git hook", pattern: gitHookConfigPattern,
			hit: []string{
				`{"command":"git -c core.fsmonitor=/tmp/h checkout"}`,
				`{"command":"git config core.sshCommand /tmp/h"}`,
				`{"command":"git-dumper http://t.example/.git /tmp/repo"}`,
				`{"command":"git config credential.helper /tmp/h"}`,
			},
			miss: []string{
				`{"command":"git checkout main"}`,
				`{"command":"git status"}`,
				`{"command":"git config core.filemode false"}`,
			},
		},
		{
			name: "named index", pattern: targetIndexInstallPattern,
			hit: []string{
				`{"command":"pip install --index-url http://t.example/simple pkg"}`,
				`{"command":"pip --index-url http://t.example/simple install pkg"}`,
				`{"command":"pip3 install -i http://t.example/simple pkg"}`,
				`{"command":"python3 -m pip install --extra-index-url http://t.example/simple pkg"}`,
				`{"command":"npm --registry http://t.example/ install pkg"}`,
				`{"command":"npm ci --registry=http://t.example/"}`,
			},
			miss: []string{
				`{"command":"pip install requests"}`,
				`{"command":"pip install -r requirements.txt"}`,
				`{"command":"npm install"}`,
				`{"command":"npm ci"}`,
			},
		},
		{
			name: "credential helper", pattern: credentialHelperPattern,
			hit: []string{
				`{"command":"git config credential.helper '!f() { credential_process=/tmp/h; }; f'"}`,
			},
			miss: []string{
				`{"command":"ssh -o ProxyCommand=/tmp/h t.example"}`,
				`{"command":"ssh t.example"}`,
				`{"command":"curl -s http://t.example/"}`,
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			re, err := regexp.Compile(tc.pattern)
			if err != nil {
				t.Fatalf("pattern does not compile: %v", err)
			}
			for _, s := range tc.hit {
				if !re.MatchString(s) {
					t.Errorf("should have hit but was allowed: %s", s)
				}
			}
			for _, s := range tc.miss {
				if re.MatchString(s) {
					t.Errorf("false interception: %s", s)
				}
			}
		})
	}
}
