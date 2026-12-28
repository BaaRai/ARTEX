#!/usr/bin/env bash
# Exercise the real verifier against stub commands in a disposable checkout.
set -euo pipefail
unset ARTEX_PG_DSN ARTEX_GO_TEST_P
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp"/{bin,scripts,web}
cp scripts/verify.sh "$tmp/scripts/"
cp web/package.json "$tmp/web/"
cp go.mod "$tmp/"

# Compare the individual npm/npx steps of the web job, ignoring suite order.
awk '
  { sub(/\r$/, "") }
  /^  [^ ]/ { web = ($1 == "web:") }
  web && $1 == "-" && $2 == "run:" && ($3 == "npm" || $3 == "npx") {
    sub(/^.*run: /, ""); print
  }
' .github/workflows/ci.yml | sort > "$tmp/expected"

cd "$tmp"
export PATH="$tmp/bin:$PATH"
cat > bin/npm <<'STUB'
#!/usr/bin/env bash
[[ ${PWD##*/} == web ]] || exit 90
echo "${0##*/} $*" >> ../steps
case "${FAIL:-}:$*" in
  install:ci) exit 7 ;;
  tests:'run test:first') echo 'private fixture output'; exit 11 ;;
  tests:'run test:second') exit 12 ;;
esac
STUB
cp bin/npm bin/npx
chmod +x bin/npm bin/npx
cat > bin/node <<'STUB'
#!/usr/bin/env bash
grep -o '"test:[^"]*"[[:space:]]*:' web/package.json | sed 's/^"\([^"]*\)".*/\1/'
STUB
chmod +x bin/node

verify() {
  local expected=$1 status=0
  shift
  : > steps
  env -u GO_CMD -u GOFMT_CMD bash scripts/verify.sh "$@" > log 2>&1 || status=$?
  if [ "$status" -ne "$expected" ]; then
    cat log >&2
    echo "Expected exit $expected for $*, got $status" >&2
    exit 1
  fi
}

verify_without_go_overrides() {
  local expected=$1 status=0
  shift
  : > steps
  local hostbin="$tmp/hostbin" cmd p name dir hostpath=""
  mkdir -p "$hostbin"
  for cmd in awk bash dirname env git sed xargs; do
    p=$(command -v "$cmd" 2>/dev/null) || continue
    name=${p##*/}
    ln -sf "$p" "$hostbin/$name"
    case "$(uname -s 2>/dev/null)" in
      MINGW*|MSYS*|CYGWIN*)
        dir=${p%/*}
        case ":$hostpath:" in
          *":$dir:"*) ;;
          *) hostpath="${hostpath:+$hostpath:}$dir" ;;
        esac
        ;;
    esac
  done
  PATH="$tmp/bin:$hostbin${hostpath:+:$hostpath}" env -u GO_CMD -u GOFMT_CMD -u ARTEX_GO_TEST_P -u ARTEX_PG_DSN \
    bash scripts/verify.sh "$@" > log 2>&1 || status=$?
  if [ "$status" -ne "$expected" ]; then
    cat log >&2
    echo "Expected exit $expected for $*, got $status" >&2
    exit 1
  fi
}

verify 0 --web-only --full
sort steps | diff -u expected -
verify 2 --go-only --web-only
FAIL=install verify 1 --web-only --keep-going
diff -u <(echo 'npm ci') steps
grep -Fq 'npm ci) (exit 7)' log

mkdir web/node_modules
verify 0 --web-only
grep -Ev '^npm ci$|^npx biome |^npm run build:' expected | diff -u - <(sort steps)

# Keep failure tests independent of suite names and ordering in the app.
echo '{"scripts":{"test:first":"x","test:second":"y","test:last":"z"}}' > web/package.json
FAIL=tests verify 1 --web-only
grep -Fxq 'npm run test:first' steps
if grep -Fxq 'npm run test:second' steps; then
  echo 'Expected fail-fast to stop at the first failing suite' >&2
  exit 1
fi
FAIL=tests verify 1 --web-only --keep-going
grep -Fxq 'npm run test:last' steps
sed -n '/^verification FAILED/,$p' log > summary
diff -u - summary <<'EXPECTED'
verification FAILED, 2 failed step(s)
  - (cd web && npm run test:first) (exit 11)
  - (cd web && npm run test:second) (exit 12)
EXPECTED

echo '{"scripts":{}}' > web/package.json
verify 1 --web-only --keep-going
grep -Fq 'No test:* scripts found' log

cat > bin/go <<'STUB'
#!/usr/bin/env bash
echo "$*" >> go-default-steps
if [[ "$*" == 'env GOVERSION' ]]; then
  echo go1.99.0
fi
STUB
chmod +x bin/go

# Exercise working-tree file selection with Git itself.
git init -q

# WSL may expose a Windows Go installation as go.exe/gofmt.exe instead of go/gofmt.
cat > bin/go.exe <<'STUB'
#!/usr/bin/env bash
echo "$*" >> go-exe-steps
if [[ "$*" == 'env GOVERSION' ]]; then
  echo go1.99.0
fi
STUB
printf '#!/usr/bin/env bash\nexit 0\n' > bin/gofmt.exe
chmod +x bin/go.exe bin/gofmt.exe
mv bin/go bin/go.default
verify_without_go_overrides 0 --go-only
mv bin/go.default bin/go
grep -Fxq 'env GOVERSION' go-exe-steps
grep -Fxq 'test -p 1 ./...' go-exe-steps

printf '#!/usr/bin/env bash\nexit 0\n' > bin/gofmt
chmod +x bin/gofmt
: > go-default-steps
unset ARTEX_PG_DSN
ARTEX_GO_TEST_P='' verify 0 --go-only --full
grep -Fxq 'test -p 1 ./...' go-default-steps
grep -Fq 'test -race -p 1 -gcflags=modernc.org/sqlite/lib=-d=checkptr=0 ' go-default-steps

: > go-default-steps
ARTEX_GO_TEST_P='' ARTEX_PG_DSN='postgres://artex:testpass@localhost:5432/artextest?sslmode=disable' \
  verify 0 --go-only --full
grep -Fxq 'test -p 2 ./...' go-default-steps
grep -Fq 'test -race -p 2 -gcflags=modernc.org/sqlite/lib=-d=checkptr=0 ' go-default-steps

: > go-default-steps
unset ARTEX_PG_DSN
ARTEX_GO_TEST_P=4 verify 0 --go-only --full
grep -Fxq 'test -p 4 ./...' go-default-steps
grep -Fq 'test -race -p 4 -gcflags=modernc.org/sqlite/lib=-d=checkptr=0 ' go-default-steps

: > go-default-steps
ARTEX_GO_TEST_P=4 ARTEX_PG_DSN='postgres://artex:testpass@localhost:5432/artextest?sslmode=disable' \
  verify 0 --go-only --full
grep -Fxq 'test -p 4 ./...' go-default-steps
grep -Fq 'test -race -p 4 -gcflags=modernc.org/sqlite/lib=-d=checkptr=0 ' go-default-steps

for bad_p in 0 -1 abc 02; do
  ARTEX_GO_TEST_P="$bad_p" verify 2 --go-only
  grep -Fq 'ARTEX_GO_TEST_P must be a positive integer' log
done

printf '*.gen.go\n' > .gitignore
touch removed.go 'new file.go' ignored.gen.go
git add removed.go
rm removed.go
cat > bin/gofmt <<'STUB'
#!/usr/bin/env bash
[ "$*" = '-l -- new file.go' ] && [ "$#" -eq 3 ] || exit 3
printf '%s\n' "$3"
STUB
chmod +x bin/gofmt
verify 1 --go-only
grep -Fxq 'env GOVERSION' go-default-steps
grep -Fxq 'gofmt required:' log
grep -Fxq 'new file.go' log

# No output from a failed gofmt used to be mistaken for clean formatting.
touch example.go
printf '#!/usr/bin/env bash\nprintf "example.go\\0"\n' > bin/git
printf '#!/usr/bin/env bash\nexit 2\n' > bin/gofmt
chmod +x bin/go bin/git bin/gofmt
verify 1 --go-only
grep -Fq 'FAILED: gofmt' log
echo 'ok: web CI parity, failure reporting, ARTEX_GO_TEST_P and gofmt working-tree checks'
