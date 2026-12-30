#!/usr/bin/env python3
"""Tests for three model tools that ship in Spectranox OS.

T1  artex-bootstrap.sh picks the AI engine address ARTEX talks to, and
    artex.service is ordered after ollama.service.
T2  spectranox-rag never downloads the embedding model unless asked to.
T3  build-spectranox-model.py can import trained weights without docker, through
    the engine's HTTP API; the training tools fail cleanly without torch.

Everything runs in temporary folders against loopback stand-ins. Modules are
loaded by path because their file names contain dashes.
"""
from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
BOOTSTRAP = HERE / "artex-bootstrap.sh"
INSTALL_ARTEX = HERE.parent / "live-build" / "scripts" / "install-artex.sh"
RAG = HERE / "spectranox-rag.py"
BUILD_MODEL = HERE / "build-spectranox-model.py"
TRAIN = HERE / "train-spectranox-security-ai.py"
GENERATE = HERE / "generate-spectranox-dataset.py"
BASH = shutil.which("bash") or "/bin/bash"


def load_module(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, str(path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class StandInEngine:
    """Loopback stand-in for the parts of the Ollama HTTP API the tools use."""

    def __init__(self, models: list[str] | None = None):
        self.models = list(models or [])
        self.requests: list[tuple[str, str, bytes]] = []
        self.blobs: dict[str, bytes] = {}
        self.lock = threading.Lock()
        engine = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _body(self) -> bytes:
                n = int(self.headers.get("Content-Length") or 0)
                return self.rfile.read(n) if n else b""

            def _send(self, code: int, obj: dict | None = None):
                data = json.dumps(obj if obj is not None else {}).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(data)

            def _record(self, body: bytes = b""):
                with engine.lock:
                    engine.requests.append((self.command, self.path, body))

            def do_GET(self):
                self._record()
                if self.path == "/api/tags":
                    self._send(200, {"models": [{"name": m} for m in engine.models]})
                else:
                    self._send(404, {"error": "not found"})

            def do_HEAD(self):
                self._record()
                m = re.fullmatch(r"/api/blobs/sha256:([0-9a-f]{64})", self.path)
                self._send(200 if (m and m.group(1) in engine.blobs) else 404)

            def do_POST(self):
                body = self._body()
                self._record(body)
                m = re.fullmatch(r"/api/blobs/sha256:([0-9a-f]{64})", self.path)
                if m:
                    if hashlib.sha256(body).hexdigest() != m.group(1):
                        self._send(400, {"error": "digest mismatch"})
                        return
                    engine.blobs[m.group(1)] = body
                    self._send(201)
                elif self.path == "/api/pull":
                    name = json.loads(body).get("name") or json.loads(body).get("model")
                    engine.models.append(name + ":latest")
                    self._send(200, {"status": "success"})
                elif self.path == "/api/create":
                    self._send(200, {"status": "success"})
                elif self.path in ("/api/embed",):
                    self._send(200, {"embeddings": [[0.1, 0.2, 0.3]]})
                else:
                    self._send(404, {"error": "not found"})

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()

    def calls(self, method: str, path_prefix: str) -> list[tuple[str, str, bytes]]:
        return [r for r in self.requests if r[0] == method and r[1].startswith(path_prefix)]


# ---------------------------------------------------------------------------
# T1: artex-bootstrap.sh engine address and unit ordering
# ---------------------------------------------------------------------------

def extract_shell_function(script: str, name: str) -> str:
    m = re.search(rf"^{re.escape(name)}\(\) \{{\n.*?^\}}\n", script, re.S | re.M)
    if not m:
        raise AssertionError(f"function {name}() not found in artex-bootstrap.sh")
    return m.group(0)


STUB_CURL = """#!{bash}
# Stand-in curl: answers only for the addresses marked up in $STUB_STATE.
echo "curl $*" >> "$STUB_STATE/calls"
url=""
for a in "$@"; do case "$a" in http://*) url="$a" ;; esac; done
case "$url" in
  http://127.0.0.1:11434/*) tag=local ;;
  http://10.0.2.2:11434/*) tag=host ;;
  *) exit 7 ;;
esac
[ -f "$STUB_STATE/${{tag}}_up" ] || exit 7
if [ -f "$STUB_STATE/${{tag}}_models" ]; then printf '%s\\n' "$(< "$STUB_STATE/${{tag}}_models")"; else echo '{{"models":[]}}'; fi
"""

STUB_SYSTEMCTL = """#!{bash}
echo "systemctl $*" >> "$STUB_STATE/calls"
if [ "$1" = "cat" ] && [ "$2" = "ollama.service" ] && [ -f "$STUB_STATE/has_unit" ]; then
  echo "[Unit]"; exit 0
fi
exit 1
"""

STUB_SLEEP = """#!{bash}
echo "sleep $*" >> "$STUB_STATE/calls"
"""

STUB_OLLAMA = """#!{bash}
echo "ollama $*" >> "$STUB_STATE/calls"
"""


class ArtexBootstrapEngineAddressTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="fix-tooling-t1-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.bin = self.tmp / "bin"
        self.state = self.tmp / "state"
        self.bin.mkdir()
        self.state.mkdir()
        self.script = BOOTSTRAP.read_text(encoding="utf-8")
        for name, body in (("curl", STUB_CURL), ("systemctl", STUB_SYSTEMCTL), ("sleep", STUB_SLEEP)):
            self._stub(name, body)
        py = shutil.which("python3") or sys.executable
        os.symlink(py, self.bin / "python3")

    def _stub(self, name: str, body: str):
        p = self.bin / name
        p.write_text(body.format(bash=BASH), encoding="utf-8", newline="\n")
        p.chmod(0o755)

    def _mark(self, *names: str, models: dict[str, list[str]] | None = None):
        for n in names:
            (self.state / n).write_text("", encoding="utf-8")
        for tag, ms in (models or {}).items():
            (self.state / f"{tag}_models").write_text(json.dumps({"models": [{"name": m} for m in ms]}), encoding="utf-8")

    def _run(self, body: str, extra_env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
        wrapper = self.tmp / "run.sh"
        wrapper.write_text("set -euo pipefail\nlog() { echo \"[log] $*\" >&2; }\n" + body, encoding="utf-8", newline="\n")
        env = {"PATH": str(self.bin), "HOME": str(self.tmp), "STUB_STATE": str(self.state), "ARTEX_OLLAMA_WAIT_SECS": "3"}
        env.update(extra_env or {})
        return subprocess.run([BASH, str(wrapper)], capture_output=True, text=True, env=env, timeout=60)

    def _bridge(self, extra_env: dict[str, str] | None = None) -> str:
        funcs = ""
        if "choose_ollama_origin() {" in self.script:
            funcs += extract_shell_function(self.script, "choose_ollama_origin")
        funcs += extract_shell_function(self.script, "detect_ollama_bridge")
        proc = self._run(funcs + "detect_ollama_bridge\necho \"BASE=${ARTEX_LLM_BASE_URL}\"\n", extra_env)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        m = re.search(r"^BASE=(.*)$", proc.stdout, re.M)
        self.assertIsNotNone(m, proc.stdout + proc.stderr)
        return m.group(1)

    def _choose(self) -> tuple[str, str]:
        func = extract_shell_function(self.script, "choose_ollama_origin")
        proc = self._run(func + "choose_ollama_origin\n")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return proc.stdout.strip(), proc.stderr

    def _calls(self) -> str:
        p = self.state / "calls"
        return p.read_text(encoding="utf-8") if p.exists() else ""

    def test_an_installed_local_engine_with_no_models_is_used_instead_of_the_virtualbox_host_address(self):
        self._stub("ollama", STUB_OLLAMA)
        self._mark("local_up", "host_up", models={"host": ["deepseek-r1:7b"]})
        self.assertEqual(self._bridge(), "http://127.0.0.1:11434/v1")

    def test_an_installed_local_engine_that_is_not_answering_yet_is_still_used_after_a_bounded_wait(self):
        self._stub("ollama", STUB_OLLAMA)
        self._mark("host_up", models={"host": ["deepseek-r1:7b"]})
        origin, err = self._choose()
        self.assertEqual(origin, "http://127.0.0.1:11434")
        self.assertEqual(self._calls().count("sleep "), 3)
        self.assertNotIn("10.0.2.2", self._calls())
        self.assertIn("did not answer", err)

    def test_the_wait_ends_as_soon_as_the_local_engine_answers(self):
        self._stub("ollama", STUB_OLLAMA)
        self._mark("local_up")
        origin, _ = self._choose()
        self.assertEqual(origin, "http://127.0.0.1:11434")
        self.assertEqual(self._calls().count("sleep "), 0)

    def test_an_ollama_service_unit_without_the_binary_on_path_counts_as_a_local_engine(self):
        self._mark("has_unit", "host_up", models={"host": ["deepseek-r1:7b"]})
        origin, _ = self._choose()
        self.assertEqual(origin, "http://127.0.0.1:11434")

    def test_the_host_address_is_used_only_when_there_is_no_local_engine_and_the_host_answers(self):
        self._mark("host_up", models={"host": ["deepseek-r1:7b"]})
        self.assertEqual(self._bridge(), "http://10.0.2.2:11434/v1")

    def test_with_no_local_engine_and_no_host_engine_the_local_address_is_kept(self):
        origin, _ = self._choose()
        self.assertEqual(origin, "http://127.0.0.1:11434")

    def test_an_explicit_base_url_from_artex_env_is_left_alone(self):
        self._mark("host_up", models={"host": ["deepseek-r1:7b"]})
        self.assertEqual(self._bridge({"ARTEX_LLM_BASE_URL": "http://192.0.2.5:11434/v1"}), "http://192.0.2.5:11434/v1")

    def test_artex_service_is_ordered_after_and_wants_ollama_service_without_requiring_it(self):
        text = INSTALL_ARTEX.read_text(encoding="utf-8")
        m = re.search(r"artex\.service\" <<'EOF'\n(.*?)\nEOF\n", text, re.S)
        self.assertIsNotNone(m)
        unit = m.group(1)
        after = " ".join(re.findall(r"^After=(.*)$", unit, re.M)).split()
        wants = " ".join(re.findall(r"^Wants=(.*)$", unit, re.M)).split()
        self.assertIn("ollama.service", after)
        self.assertIn("ollama.service", wants)
        self.assertIn("postgresql.service", after)
        self.assertNotRegex(unit, r"(?m)^Requires=.*ollama")

    def test_both_shell_scripts_parse_with_bash_n(self):
        for path in (BOOTSTRAP, INSTALL_ARTEX):
            proc = subprocess.run([BASH, "-n", str(path)], capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, f"{path.name}: {proc.stderr}")


# ---------------------------------------------------------------------------
# T2: spectranox-rag never pulls the embedding model silently
# ---------------------------------------------------------------------------

class RagEmbeddingModelTests(unittest.TestCase):
    def setUp(self):
        self.rag = load_module(RAG, "spectranox_rag_under_test")
        self.tmp = Path(tempfile.mkdtemp(prefix="fix-tooling-t2-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.kdir = self.tmp / "knowledge"

    def _main(self, engine: StandInEngine, *argv: str) -> tuple[int | str | None, str, str]:
        out, err = io.StringIO(), io.StringIO()
        code = 0
        argv_full = ["spectranox-rag", "--host", engine.url, "--dir", str(self.kdir), *argv]
        with mock.patch.object(sys, "argv", argv_full), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                self.rag.main()
            except SystemExit as exc:
                code = exc.code
        return code, out.getvalue(), err.getvalue()

    def test_index_without_the_embedding_model_stops_with_the_fetch_command_and_sends_no_pull(self):
        with StandInEngine(["spectranox-security-ai:latest"]) as engine:
            code, out, err = self._main(engine, "index")
        self.assertEqual(engine.calls("POST", "/api/pull"), [])
        self.assertEqual(engine.calls("POST", "/api/embed"), [])
        self.assertIsInstance(code, str, "expected sys.exit with a message")
        self.assertIn(self.rag.EMBED_MODEL, code)
        self.assertIn("spectranox-rag", code)
        self.assertIn("pull-embeddings", code)
        self.assertIn(engine.url, code)

    def test_ask_without_the_embedding_model_also_stops_before_any_pull(self):
        self.kdir.mkdir(parents=True)
        self.rag.open_db(self.kdir / "knowledge.db").close()
        with StandInEngine(["spectranox-security-ai:latest"]) as engine:
            code, _, _ = self._main(engine, "ask", "what", "is", "nmap")
        self.assertEqual(engine.calls("POST", "/api/pull"), [])
        self.assertIsInstance(code, str)
        self.assertIn("pull-embeddings", code)

    def test_the_pull_embeddings_command_pulls_the_embedding_model_once_on_request(self):
        with StandInEngine(["spectranox-security-ai:latest"]) as engine:
            code, out, _ = self._main(engine, "pull-embeddings")
        self.assertIn(code, (0, None))
        pulls = engine.calls("POST", "/api/pull")
        self.assertEqual(len(pulls), 1)
        self.assertEqual(json.loads(pulls[0][2]).get("name"), self.rag.EMBED_MODEL)
        self.assertIn(self.rag.EMBED_MODEL, out)

    def test_the_pull_embeddings_command_does_nothing_when_the_model_is_already_installed(self):
        with StandInEngine([f"{self.rag.EMBED_MODEL}:latest"]) as engine:
            code, out, _ = self._main(engine, "pull-embeddings")
        self.assertIn(code, (0, None))
        self.assertEqual(engine.calls("POST", "/api/pull"), [])
        self.assertIn("already installed", out)

    def test_index_with_the_embedding_model_installed_indexes_without_pulling(self):
        with StandInEngine([f"{self.rag.EMBED_MODEL}:latest"]) as engine:
            code, out, _ = self._main(engine, "index")
        self.assertIn(code, (0, None))
        self.assertEqual(engine.calls("POST", "/api/pull"), [])
        self.assertTrue(engine.calls("POST", "/api/embed"))
        self.assertIn("[DONE]", out)


# ---------------------------------------------------------------------------
# T3: build-spectranox-model.py native import path; training tools without torch
# ---------------------------------------------------------------------------

class BuildModelNativeImportTests(unittest.TestCase):
    def setUp(self):
        self.build = load_module(BUILD_MODEL, "build_spectranox_model_under_test")
        self.build.os_admin = lambda: True      # the refusal of others: test_os_admin_role.py
        self.train = load_module(TRAIN, "train_spectranox_under_test")
        self.tmp = Path(tempfile.mkdtemp(prefix="fix-tooling-t3-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.kdir = self.tmp / "knowledge"
        self.trained = self.kdir / "trained-model"
        self.trained.mkdir(parents=True)
        self.params = {"temperature": 0.4, "top_p": 0.8, "num_ctx": 4096, "repeat_penalty": 1.1}
        self.system = "You are Spectranox Security AI.\nSecond line of the prompt."
        env = {k: v for k, v in os.environ.items() if k not in ("SPECTRANOX_OLLAMA_URL", "OLLAMA_HOST")}
        env["HOME"] = str(self.tmp)
        patcher = mock.patch.dict(os.environ, env, clear=True)
        patcher.start()
        self.addCleanup(patcher.stop)

    def _write_gguf(self) -> tuple[Path, str]:
        gguf = self.trained / "spectranox-security-ai.gguf"
        data = b"GGUF" + os.urandom(300 * 1024)
        gguf.write_bytes(data)
        self.train.write_ollama_modelfile(
            self.trained, "/root/.ollama/knowledge/trained-model/spectranox-security-ai.gguf", self.system, self.params
        )
        return gguf, hashlib.sha256(data).hexdigest()

    def _main(self, *argv: str, docker: str | None = None) -> tuple[int, str, list]:
        docker_calls: list = []

        def fake_run(cmd, *a, **kw):
            docker_calls.append(cmd)
            return subprocess.CompletedProcess(cmd, 0)

        real_which = shutil.which

        def fake_which(name, *a, **kw):
            if name == "docker":
                return docker
            return real_which(name, *a, **kw)

        out = io.StringIO()
        argv_full = ["build-spectranox-model.py", "--knowledge-dir", str(self.kdir), *argv]
        with mock.patch.object(sys, "argv", argv_full), \
                mock.patch.object(self.build.subprocess, "run", side_effect=fake_run), \
                mock.patch.object(self.build.shutil, "which", side_effect=fake_which), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = self.build.main()
        return code, out.getvalue(), docker_calls

    def _creates(self, engine: StandInEngine) -> list[dict]:
        return [json.loads(b) for _, _, b in engine.calls("POST", "/api/create")]

    def test_without_docker_the_trained_gguf_is_uploaded_and_created_through_the_http_api(self):
        _, digest = self._write_gguf()
        with StandInEngine() as engine:
            code, out, docker_calls = self._main("--host", engine.url, docker=None)
        self.assertEqual(code, 0, out)
        self.assertEqual(docker_calls, [])
        self.assertEqual(len(engine.calls("HEAD", f"/api/blobs/sha256:{digest}")), 1)
        self.assertEqual(len(engine.calls("POST", f"/api/blobs/sha256:{digest}")), 1)
        self.assertIn(digest, engine.blobs)
        primary = self._creates(engine)[0]
        self.assertEqual(primary, {
            "model": "spectranox-security-ai",
            "files": {"spectranox-security-ai.gguf": f"sha256:{digest}"},
            "system": self.system,
            "parameters": self.params,
            "stream": False,
        })
        self.assertEqual(self._creates(engine)[1]["model"], "spectranox-browser-ai:latest")

    def test_the_native_option_uses_the_http_api_even_when_docker_is_installed(self):
        _, digest = self._write_gguf()
        with StandInEngine() as engine:
            code, out, docker_calls = self._main("--host", engine.url, "--native", docker="/usr/bin/docker")
        self.assertEqual(code, 0, out)
        self.assertEqual(docker_calls, [])
        self.assertEqual(self._creates(engine)[0]["files"], {"spectranox-security-ai.gguf": f"sha256:{digest}"})

    def test_the_spectranox_ollama_url_variable_selects_the_native_path_and_the_engine_address(self):
        self._write_gguf()
        with StandInEngine() as engine:
            os.environ["SPECTRANOX_OLLAMA_URL"] = engine.url
            code, out, docker_calls = self._main(docker="/usr/bin/docker")
        self.assertEqual(code, 0, out)
        self.assertEqual(docker_calls, [])
        self.assertEqual(self._creates(engine)[0]["model"], "spectranox-security-ai")

    def test_with_docker_installed_and_no_native_request_the_docker_path_is_kept(self):
        self._write_gguf()
        with StandInEngine() as engine:
            code, out, docker_calls = self._main("--host", engine.url, docker="/usr/bin/docker")
        self.assertEqual(code, 0, out)
        self.assertEqual(len(docker_calls), 1)
        self.assertEqual(docker_calls[0][:3], ["docker", "exec", "spectranox-ollama"])
        self.assertEqual(engine.calls("POST", "/api/blobs"), [])

    def test_a_blob_the_engine_already_has_is_not_uploaded_again(self):
        gguf, digest = self._write_gguf()
        with StandInEngine() as engine:
            engine.blobs[digest] = gguf.read_bytes()
            code, out, _ = self._main("--host", engine.url, "--native")
        self.assertEqual(code, 0, out)
        self.assertEqual(engine.calls("POST", "/api/blobs"), [])
        self.assertEqual(self._creates(engine)[0]["files"]["spectranox-security-ai.gguf"], f"sha256:{digest}")

    def test_the_blob_upload_streams_the_file_instead_of_reading_it_into_memory(self):
        self._write_gguf()
        seen: list = []
        real_urlopen = urllib.request.urlopen

        def spy(req, *a, **kw):
            if isinstance(req, urllib.request.Request) and req.get_method() == "POST" and "/api/blobs/" in req.full_url:
                seen.append(req.data)
            return real_urlopen(req, *a, **kw)

        with StandInEngine() as engine, mock.patch.object(self.build.urllib.request, "urlopen", side_effect=spy):
            code, out, _ = self._main("--host", engine.url, "--native")
        self.assertEqual(code, 0, out)
        self.assertEqual(len(seen), 1)
        self.assertFalse(isinstance(seen[0], (bytes, bytearray)), "blob body was read into memory")
        self.assertTrue(hasattr(seen[0], "read"))

    def test_merged_safetensors_are_uploaded_file_by_file_and_quantized_like_the_docker_path(self):
        hf = self.trained / "hf-merged"
        hf.mkdir()
        (hf / "config.json").write_text('{"model_type": "qwen2"}', encoding="utf-8")
        (hf / "model.safetensors").write_bytes(os.urandom(4096))
        self.train.write_ollama_modelfile(self.trained, "/root/.ollama/knowledge/trained-model/hf-merged", self.system, self.params)
        with StandInEngine() as engine:
            code, out, _ = self._main("--host", engine.url, "--native")
        self.assertEqual(code, 0, out)
        primary = self._creates(engine)[0]
        self.assertEqual(primary["quantize"], "Q4_K_M")
        self.assertEqual(sorted(primary["files"]), ["config.json", "model.safetensors"])
        for name, ref in primary["files"].items():
            self.assertEqual(ref, "sha256:" + hashlib.sha256((hf / name).read_bytes()).hexdigest())

    def test_modelfile_template_stop_and_system_lines_map_onto_the_create_fields(self):
        mf = self.trained / "x.Modelfile"
        mf.write_text(
            'FROM ./w.gguf\n# comment\nPARAMETER num_ctx 2048\nPARAMETER stop "<|im_end|>"\nPARAMETER stop <|end|>\n'
            'PARAMETER temperature 0.2\nTEMPLATE """{{ .System }}\n{{ .Prompt }}"""\nSYSTEM You are short.\n',
            encoding="utf-8",
        )
        parsed = self.build.parse_modelfile(mf.read_text(encoding="utf-8"))
        self.assertEqual(parsed["from"], "./w.gguf")
        self.assertEqual(parsed["parameters"], {"num_ctx": 2048, "stop": ["<|im_end|>", "<|end|>"], "temperature": 0.2})
        self.assertEqual(parsed["template"], "{{ .System }}\n{{ .Prompt }}")
        self.assertEqual(parsed["system"], "You are short.")


def _has_module(name: str) -> bool:
    return importlib.util.find_spec(name) is not None


class TrainingToolsWithoutTorchTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="fix-tooling-t3b-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def _run(self, script: Path, *args: str) -> subprocess.CompletedProcess:
        env = dict(os.environ)
        env.update({"HOME": str(self.tmp), "SPECTRANOX_KNOWLEDGE_DIR": str(self.tmp / "k"), "PYTHONDONTWRITEBYTECODE": "1"})
        # Run as an administrator of the OS, with the programs it starts itself (the refusal of
        # others: test_os_admin_role.py).
        as_admin = self.tmp / "as-admin"
        as_admin.mkdir(exist_ok=True)
        (as_admin / "sitecustomize.py").write_text(
            "import sys\nsys.path.append(%r)\nimport spectranox_customization\n"
            "spectranox_customization.os_admin = lambda: True\n" % str(HERE), encoding="utf-8")
        env["PYTHONPATH"] = str(as_admin)
        return subprocess.run([sys.executable, str(script), *args], capture_output=True, text=True, env=env, timeout=300, cwd=str(self.tmp))

    def test_help_works_for_both_training_tools_without_the_training_libraries(self):
        for script in (TRAIN, GENERATE):
            proc = self._run(script, "--help")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("usage:", proc.stdout)
            self.assertNotIn("Traceback", proc.stderr)

    @unittest.skipIf(_has_module("torch"), "torch is installed here; this checks the OS case without it")
    def test_running_the_trainer_without_torch_ends_with_a_message_not_a_traceback(self):
        proc = self._run(TRAIN)
        self.assertNotEqual(proc.returncode, 0)
        self.assertNotIn("Traceback", proc.stderr)
        self.assertIn("Missing ML dependency", proc.stderr)

    def test_running_the_dataset_compiler_with_no_arguments_needs_no_training_libraries(self):
        proc = self._run(GENERATE)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNotIn("Traceback", proc.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
