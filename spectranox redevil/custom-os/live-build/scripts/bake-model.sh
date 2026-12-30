#!/usr/bin/env bash
# bake-model.sh ROOT GGUF MODEL_ID VERSION TIER OLLAMA_NAME [SYSTEM_PROMPT_FILE]
#
# Builder side. Puts a model into an unpacked Spectranox OS root so the offline AI works
# at first boot:
#   1. binds the GGUF read-only into ROOT for the duration (copies it when a bind is not possible),
#   2. starts ROOT's own /usr/local/bin/ollama inside a chroot on a free 127.0.0.1 port with
#      OLLAMA_MODELS=/var/lib/ollama/.ollama/models,
#   3. registers the file through the HTTP API exactly as spectranox_models.install does
#      (HEAD/POST /api/blobs/sha256:<hex>, POST /api/create with "files", POST /api/copy to
#      spectranox-security-ai:latest, the old latest kept as :previous when there is none),
#   4. stops only the server it started (by pid) and waits for it,
#   5. gives the store to ROOT's ollama user (uid:gid from ROOT/etc/passwd),
#   6. writes ROOT/var/lib/spectranox/models/installed.json.
# A trap stops the server, removes the mounts and the work folder on any failure.
#
# Model parameters: by default the same values as the vendor catalog uses for the 1.5B model
# (temperature 0.35, top_p 0.9, repeat_penalty 1.12, ChatML stop tokens, num_ctx 6144).
# Set SPECTRANOX_BAKE_PARAMETERS to a JSON object to replace them.
#
# Must run as root (chroot and mount need it). Needs curl, python3, sha256sum, util-linux.
set -euo pipefail

log() { echo "bake-model: $*"; }
die() { echo "bake-model: ERROR: $*" >&2; exit 1; }
usage() {
    echo "usage: $0 ROOT GGUF MODEL_ID VERSION TIER OLLAMA_NAME [SYSTEM_PROMPT_FILE]" >&2
    exit 2
}

[ "$#" -ge 6 ] && [ "$#" -le 7 ] || usage

[ -d "$1" ] || die "the root folder $1 does not exist"
ROOT=$(cd "$1" && pwd -P)
GGUF=$2
MODEL_ID=$3
VERSION=$4
TIER=$5
OLLAMA_NAME=$6
SYSTEM_PROMPT_FILE=${7:-}

LATEST_TAG="spectranox-security-ai:latest"
PREVIOUS_TAG="spectranox-security-ai:previous"
STORE_REL="var/lib/ollama/.ollama/models"
STORE_IN_ROOT="/$STORE_REL"
INSTALLED_JSON="$ROOT/var/lib/spectranox/models/installed.json"

# ---------------------------------------------------------------- checks
[ "$(id -u)" -eq 0 ] || die "run this as root: chroot and mount need it"
[ "$ROOT" != "/" ] || die "ROOT must be an unpacked OS root, not /"
[ -x "$ROOT/usr/local/bin/ollama" ] || die "$ROOT/usr/local/bin/ollama is missing: install Ollama into the root first"
[ -f "$ROOT/etc/passwd" ] || die "$ROOT/etc/passwd is missing: ROOT does not look like an OS root"
[ -f "$GGUF" ] || die "the model file $GGUF does not exist"
GGUF=$(readlink -f "$GGUF")
FILE_NAME=$(basename "$GGUF")

[[ "$MODEL_ID" =~ ^[a-z0-9][a-z0-9_-]{1,62}$ ]] || die "MODEL_ID must match ^[a-z0-9][a-z0-9_-]{1,62}\$"
[[ "$VERSION" =~ ^[0-9A-Za-z][0-9A-Za-z.+-]{0,63}$ ]] || die "VERSION is not a plain version such as 1.2.0"
[[ "$TIER" =~ ^[0-9]+(\.[0-9]+)?b$ ]] || die "TIER must be a tier id such as 1.5b or 8b"
[[ "$OLLAMA_NAME" =~ ^[A-Za-z0-9][A-Za-z0-9._:/-]{0,199}$ && "$OLLAMA_NAME" != *..* ]] \
    || die "OLLAMA_NAME may only use A-Z a-z 0-9 . _ : / -"
[[ "$FILE_NAME" =~ ^[A-Za-z0-9][A-Za-z0-9._+-]{0,199}$ && "$FILE_NAME" != *..* ]] \
    || die "the GGUF file name must be a plain name (A-Z a-z 0-9 . _ + -)"
if [ -n "$SYSTEM_PROMPT_FILE" ]; then
    [ -f "$SYSTEM_PROMPT_FILE" ] || die "the system prompt file $SYSTEM_PROMPT_FILE does not exist"
fi
for tool in curl python3 sha256sum stat awk chroot mount umount mountpoint env; do
    command -v "$tool" >/dev/null 2>&1 || die "$tool is needed on the builder"
done
if [ -L "$ROOT/var/lib/ollama" ] || [ -L "$ROOT/var/lib/ollama/.ollama" ]; then
    die "$ROOT/var/lib/ollama or its .ollama folder is a symbolic link; refusing to change owners through it"
fi
OLLAMA_IDS=$(awk -F: '$1 == "ollama" { print $3 ":" $4; exit }' "$ROOT/etc/passwd")
[[ "$OLLAMA_IDS" =~ ^[0-9]+:[0-9]+$ ]] || die "ROOT/etc/passwd has no ollama user"

SIZE=$(stat -c %s "$GGUF")
[ "$SIZE" -gt 0 ] || die "the model file is empty"
log "hashing $FILE_NAME ($SIZE bytes)"
SHA=$(sha256sum "$GGUF" | awk '{ print $1 }')
[[ "$SHA" =~ ^[0-9a-f]{64}$ ]] || die "could not hash $GGUF"

# ---------------------------------------------------------------- cleanup
WORK_REL="tmp/spectranox-bake.$$"
WORK="$ROOT/$WORK_REL"
SERVER_PID=""
MOUNTS=()

stop_server() {
    [ -n "$SERVER_PID" ] || return 0
    if kill -0 "$SERVER_PID" 2>/dev/null; then
        kill -TERM "$SERVER_PID" 2>/dev/null || true
        for _ in $(seq 1 60); do
            kill -0 "$SERVER_PID" 2>/dev/null || break
            sleep 0.5
        done
        if kill -0 "$SERVER_PID" 2>/dev/null; then
            log "the server did not stop in 30 seconds; killing pid $SERVER_PID"
            kill -KILL "$SERVER_PID" 2>/dev/null || true
        fi
    fi
    wait "$SERVER_PID" 2>/dev/null || true
    SERVER_PID=""
}

release_mounts() {
    local i
    for ((i = ${#MOUNTS[@]} - 1; i >= 0; i--)); do
        umount "${MOUNTS[$i]}" 2>/dev/null || umount -l "${MOUNTS[$i]}" 2>/dev/null \
            || echo "bake-model: WARNING: could not unmount ${MOUNTS[$i]}" >&2
    done
    MOUNTS=()
}

cleanup() {
    local status=$?
    set +e
    stop_server
    release_mounts
    if [ -d "$WORK" ]; then
        rm -rf --one-file-system "$WORK"
    fi
    if [ "$status" -ne 0 ]; then
        echo "bake-model: FAILED (exit $status); the root was left without this model's installed.json entry" >&2
    fi
    exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# ---------------------------------------------------------------- the file inside ROOT
HOME_CREATED=0
[ -d "$ROOT/var/lib/ollama" ] || HOME_CREATED=1
mkdir -p "$ROOT/tmp" "$WORK" "$ROOT/$STORE_REL"
chmod 0755 "$WORK"
GGUF_IN="$WORK/$FILE_NAME"
: > "$GGUF_IN"
if mount --bind "$GGUF" "$GGUF_IN" 2>/dev/null; then
    MOUNTS+=("$GGUF_IN")
    if ! mount -o remount,bind,ro "$GGUF_IN" 2>/dev/null; then
        log "a read-only bind is not possible here; copying the file instead"
        release_mounts
        cp --reflink=auto "$GGUF" "$GGUF_IN"
    fi
else
    log "a bind mount is not possible here; copying the file instead"
    cp --reflink=auto "$GGUF" "$GGUF_IN"
fi

# The server only needs /proc and /dev to start; mount them when the root has none.
if ! mountpoint -q "$ROOT/proc"; then
    mkdir -p "$ROOT/proc"
    mount -t proc proc "$ROOT/proc"
    MOUNTS+=("$ROOT/proc")
fi
if ! mountpoint -q "$ROOT/dev"; then
    mkdir -p "$ROOT/dev"
    mount --bind /dev "$ROOT/dev"
    MOUNTS+=("$ROOT/dev")
fi

# ---------------------------------------------------------------- start ROOT's own server
PORT=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')
URL="http://127.0.0.1:$PORT"
LOG_FILE="$WORK/ollama-serve.log"
CHROOT_BIN=$(command -v chroot)
log "starting $ROOT/usr/local/bin/ollama on $URL"
env -i HOME=/var/lib/ollama PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    OLLAMA_HOST="127.0.0.1:$PORT" OLLAMA_MODELS="$STORE_IN_ROOT" OLLAMA_NOPRUNE=1 \
    "$CHROOT_BIN" "$ROOT" /usr/local/bin/ollama serve >"$LOG_FILE" 2>&1 &
SERVER_PID=$!

ready=0
for _ in $(seq 1 120); do
    if curl -fsS -o /dev/null --max-time 2 "$URL/api/version" 2>/dev/null; then
        ready=1
        break
    fi
    if ! kill -0 "$SERVER_PID" 2>/dev/null; then
        tail -n 20 "$LOG_FILE" >&2 || true
        die "ollama serve exited before it answered"
    fi
    sleep 0.5
done
[ "$ready" -eq 1 ] || { tail -n 20 "$LOG_FILE" >&2 || true; die "ollama serve did not answer within 60 seconds"; }

# ---------------------------------------------------------------- register the file
code=$(curl -sS -o /dev/null -w '%{http_code}' -I "$URL/api/blobs/sha256:$SHA")
if [ "$code" = "404" ]; then
    log "uploading the model file to the store"
    code=$(curl -sS -o "$WORK/blob.out" -w '%{http_code}' -X POST -H 'Content-Type: application/octet-stream' \
        -H 'Expect:' -T "$GGUF_IN" "$URL/api/blobs/sha256:$SHA")
    case "$code" in
        200 | 201) ;;
        *) cat "$WORK/blob.out" >&2 || true; die "the blob upload answered HTTP $code" ;;
    esac
elif [ "$code" != "200" ]; then
    die "checking the blob answered HTTP $code"
else
    log "the store already has this file"
fi

python3 - "$OLLAMA_NAME" "$FILE_NAME" "$SHA" "$SYSTEM_PROMPT_FILE" "${SPECTRANOX_BAKE_PARAMETERS:-}" \
    >"$WORK/create.json" <<'PY'
import json
import sys

name, fname, sha, prompt_file, params = sys.argv[1:6]
body = {"model": name, "files": {fname: "sha256:" + sha}}
if prompt_file:
    with open(prompt_file, encoding="utf-8") as fh:
        text = fh.read().strip()
    if text:
        body["system"] = text
parameters = {"temperature": 0.35, "top_p": 0.9, "repeat_penalty": 1.12,
              "stop": ["<|im_end|>", "<|im_start|>"], "num_ctx": 6144}
if params:
    parameters = json.loads(params)
    if not isinstance(parameters, dict):
        raise SystemExit("SPECTRANOX_BAKE_PARAMETERS must be a JSON object")
body["parameters"] = parameters
body["stream"] = False
print(json.dumps(body))
PY

log "creating $OLLAMA_NAME"
code=$(curl -sS -o "$WORK/create.out" -w '%{http_code}' -X POST -H 'Content-Type: application/json' \
    --data-binary @"$WORK/create.json" "$URL/api/create")
if [ "$code" != "200" ] || grep -q '"error"' "$WORK/create.out"; then
    cat "$WORK/create.out" >&2 || true
    die "creating $OLLAMA_NAME answered HTTP $code"
fi

tags_have() {
    # tags_have NAME... : exit 0 when every NAME is listed by GET /api/tags
    curl -fsS "$URL/api/tags" | python3 -c '
import json, sys
def norm(n):
    n = n.strip().lower()
    return n if ":" in n.rsplit("/", 1)[-1] else n + ":latest"
names = set()
for row in json.load(sys.stdin).get("models") or []:
    for key in ("name", "model"):
        if isinstance(row.get(key), str):
            names.add(norm(row[key]))
sys.exit(0 if all(norm(a) in names for a in sys.argv[1:]) else 1)
' "$@"
}

copy_model() {
    local out code
    out="$WORK/copy.out"
    code=$(curl -sS -o "$out" -w '%{http_code}' -X POST -H 'Content-Type: application/json' \
        --data-binary "{\"source\":\"$1\",\"destination\":\"$2\"}" "$URL/api/copy")
    [ "$code" = "200" ] || { cat "$out" >&2 || true; die "copying $1 to $2 answered HTTP $code"; }
}

tags_have "$OLLAMA_NAME" || die "$OLLAMA_NAME is not listed after it was created"
if [ "$OLLAMA_NAME" != "$LATEST_TAG" ]; then
    if tags_have "$LATEST_TAG" && ! tags_have "$PREVIOUS_TAG"; then
        log "keeping the old $LATEST_TAG as $PREVIOUS_TAG"
        copy_model "$LATEST_TAG" "$PREVIOUS_TAG"
    fi
    log "tagging $OLLAMA_NAME as $LATEST_TAG"
    copy_model "$OLLAMA_NAME" "$LATEST_TAG"
fi
tags_have "$OLLAMA_NAME" "$LATEST_TAG" || die "the store does not list $OLLAMA_NAME and $LATEST_TAG"

# ---------------------------------------------------------------- finish
stop_server
release_mounts

log "giving $ROOT/var/lib/ollama/.ollama to ollama ($OLLAMA_IDS)"
chown -R "$OLLAMA_IDS" "$ROOT/var/lib/ollama/.ollama"
if [ "$HOME_CREATED" -eq 1 ]; then
    chown "$OLLAMA_IDS" "$ROOT/var/lib/ollama"      # this script made the home folder, so it is ollama's
fi

python3 - "$INSTALLED_JSON" "$MODEL_ID" "$VERSION" "$OLLAMA_NAME" "$TIER" "$SHA" "$SIZE" <<'PY'
import json
import os
import sys
from datetime import datetime, timezone

path, mid, ver, name, tier, sha, size = sys.argv[1:8]
folder = os.path.dirname(path)
os.makedirs(folder, exist_ok=True)
os.chmod(folder, 0o755)
try:
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict):
        data = {}
except (OSError, ValueError):
    data = {}
for other in data.values():                 # this script always makes its model the default tag
    if isinstance(other, dict):
        other["default"] = False
data[mid] = {"version": ver, "ollama_name": name, "tier": tier,
             "installed": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
             "sha256": sha, "size": int(size), "default": True}
tmp = f"{path}.tmp-{os.getpid()}"
with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
    json.dump(data, fh, indent=2, ensure_ascii=False)
    fh.write("\n")
os.chmod(tmp, 0o644)
os.replace(tmp, path)
PY

log "done: $OLLAMA_NAME ($MODEL_ID $VERSION, tier $TIER) is in $ROOT/$STORE_REL"
