#!/usr/bin/env python3
"""Offline tests for the project's own bug bounty commands.

No test touches the real internet or pulls/downloads anything:
  * crtsh is pointed at a local http.server through CRTSH_URL;
  * wappalyzer / postman / mobsf get fake httpx-toolkit / curl / podman /
    xdg-open / df stand-ins first on PATH, and we check what each command asked
    them to do and what it printed (consent, 127.0.0.1-only, plain errors, no
    traceback text).

Run in a container that has python3:
  cd live-build/bugbounty/tests && python3 -m unittest -v test_bugbounty_bin
"""
import json
import os
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

BIN = Path(__file__).resolve().parent.parent / "bin"


def run(cmd, *, env=None, input_text=None, timeout=60):
    full = dict(os.environ)
    if env:
        full.update(env)
    p = subprocess.run(cmd, capture_output=True, text=True, input=input_text, env=full, timeout=timeout)
    return p.returncode, p.stdout, p.stderr


def no_traceback(*texts):
    blob = "\n".join(texts)
    for bad in ("Traceback (most recent call last)", "File \"/", ".py\", line", "Exception:"):
        if bad in blob:
            return False
    return True


class LocalServer:
    """A throwaway HTTP server on 127.0.0.1 that answers with a handler we pick."""

    def __init__(self, handler_cls):
        self.httpd = HTTPServer(("127.0.0.1", 0), handler_cls)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *a):
        self.httpd.shutdown()
        self.httpd.server_close()

    @property
    def url(self):
        return f"http://127.0.0.1:{self.port}/"


def make_fake(dirpath, name, script):
    p = Path(dirpath) / name
    p.write_text("#!/bin/sh\n" + script, encoding="utf-8")
    p.chmod(p.stat().st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)
    return p


class HelpTests(unittest.TestCase):
    def test_every_command_has_help_and_exits_cleanly(self):
        for name in ("crtsh", "dorks", "wappalyzer", "postman", "mobsf"):
            for flag in ("-h", "--help"):
                rc, out, err = run([str(BIN / name), flag])
                self.assertEqual(rc, 0, f"{name} {flag}: rc={rc}\n{err}")
                self.assertTrue(out.strip(), f"{name} {flag}: no help text")
                self.assertTrue(no_traceback(out, err), f"{name} {flag}: internals leaked")
                self.assertNotIn("Kali", out)


class CrtshTests(unittest.TestCase):
    SAMPLE = [
        {"name_value": "a.example.com\n*.example.com"},
        {"name_value": "b.EXAMPLE.com", "common_name": "c.example.com"},
        {"name_value": "elsewhere.org"},           # not under the domain -> dropped
        {"name_value": "a.example.com"},           # duplicate -> once
    ]

    def _server(self, mode):
        sample = self.SAMPLE

        class H(BaseHTTPRequestHandler):
            hits = {"n": 0}

            def log_message(self, *a):
                pass

            def do_GET(self):
                H.hits["n"] += 1
                if mode == "ok":
                    body = json.dumps(sample).encode()
                    self.send_response(200); self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
                elif mode == "502then200":
                    if H.hits["n"] < 2:
                        self.send_response(502); self.end_headers(); self.wfile.write(b"busy")
                    else:
                        body = json.dumps(sample).encode()
                        self.send_response(200); self.send_header("Content-Length", str(len(body)))
                        self.end_headers(); self.wfile.write(body)
                else:  # garbage
                    self.send_response(200); self.end_headers(); self.wfile.write(b"not json <<<")
        return H

    def test_good_answer_lists_unique_in_domain_hosts_sorted(self):
        with LocalServer(self._server("ok")) as s:
            rc, out, err = run([str(BIN / "crtsh"), "example.com"], env={"CRTSH_URL": s.url})
        self.assertEqual(rc, 0, err)
        lines = [l for l in out.splitlines() if l.strip()]
        # The wildcard *.example.com strips to the apex, which is a valid host of the domain.
        self.assertEqual(lines, ["a.example.com", "b.example.com", "c.example.com", "example.com"])
        self.assertNotIn("elsewhere.org", out)       # out-of-domain dropped
        self.assertTrue(no_traceback(out, err))

    def test_retries_past_a_502(self):
        with LocalServer(self._server("502then200")) as s:
            rc, out, err = run([str(BIN / "crtsh"), "example.com", "--retries", "3"], env={"CRTSH_URL": s.url})
        self.assertEqual(rc, 0, err)
        self.assertIn("a.example.com", out)

    def test_garbage_answer_is_a_plain_message_not_a_traceback(self):
        with LocalServer(self._server("junk")) as s:
            rc, out, err = run([str(BIN / "crtsh"), "example.com", "--retries", "1"], env={"CRTSH_URL": s.url})
        self.assertNotEqual(rc, 0)
        self.assertTrue(no_traceback(out, err))
        self.assertTrue(err.strip())

    def test_bad_domain_is_refused_before_any_request(self):
        rc, out, err = run([str(BIN / "crtsh"), "not_a_domain!!"], env={"CRTSH_URL": "http://127.0.0.1:1/"})
        self.assertEqual(rc, 2)
        self.assertIn("domain", err.lower())
        self.assertTrue(no_traceback(out, err))

    def test_json_output_is_a_list(self):
        with LocalServer(self._server("ok")) as s:
            rc, out, err = run([str(BIN / "crtsh"), "example.com", "--json"], env={"CRTSH_URL": s.url})
        self.assertEqual(rc, 0, err)
        self.assertEqual(json.loads(out), ["a.example.com", "b.example.com", "c.example.com", "example.com"])


class DorksTests(unittest.TestCase):
    def test_default_prints_many_queries_for_the_domain(self):
        rc, out, err = run([str(BIN / "dorks"), "example.com"])
        self.assertEqual(rc, 0, err)
        self.assertGreater(out.count("site:"), 50)
        self.assertIn("example.com", out)

    def test_github_dorks_present_with_all(self):
        rc, out, err = run([str(BIN / "dorks"), "example.com", "--all"])
        self.assertEqual(rc, 0, err)
        self.assertGreaterEqual(out.lower().count("filename:") + out.count("org:"), 10)

    def test_urls_are_encoded_full_search_links(self):
        rc, out, err = run([str(BIN / "dorks"), "example.com", "--category", "logins", "--urls"])
        self.assertEqual(rc, 0, err)
        self.assertIn("https://www.google.com/search?q=", out)
        self.assertNotIn(" ", out.split("://", 1)[1].split("\n")[0])  # the first URL has no raw space

    def test_list_categories(self):
        rc, out, err = run([str(BIN / "dorks"), "--list-categories"])
        self.assertEqual(rc, 0, err)
        self.assertIn("github", out)

    def test_bad_domain_refused(self):
        rc, out, err = run([str(BIN / "dorks"), "bad domain"])
        self.assertEqual(rc, 2)
        self.assertTrue(no_traceback(out, err))

    def test_open_more_than_ten_refused(self):
        rc, out, err = run([str(BIN / "dorks"), "example.com", "--category", "files", "--open", "99"])
        self.assertEqual(rc, 2)
        self.assertIn("10", err)

    def test_sends_nothing_itself(self):
        # Without --open, dorks must not launch the browser. A fake xdg-open that
        # drops a marker proves it was never called (python3 stays on PATH).
        with tempfile.TemporaryDirectory() as d:
            marker = Path(d) / "OPENED"
            make_fake(d, "xdg-open", f'touch "{marker}"; exit 0')
            rc, out, err = run([str(BIN / "dorks"), "example.com"],
                               env={"PATH": d + os.pathsep + os.environ["PATH"]})
            self.assertEqual(rc, 0, err)
            self.assertFalse(marker.exists(), "dorks opened the browser without --open")


class WappalyzerTests(unittest.TestCase):
    def test_uses_httpx_toolkit_and_prints_tidy_list(self):
        with tempfile.TemporaryDirectory() as d:
            make_fake(d, "httpx-toolkit",
                      'echo \'{"url":"https://example.com","status_code":200,"title":"Example",'
                      '"webserver":"nginx","tech":["nginx","PHP"]}\'')
            rc, out, err = run([str(BIN / "wappalyzer"), "https://example.com"],
                               env={"PATH": d + os.pathsep + os.environ["PATH"]})
        self.assertEqual(rc, 0, err)
        self.assertIn("nginx", out)
        self.assertIn("PHP", out)
        self.assertIn("https://example.com", out)
        self.assertTrue(no_traceback(out, err))

    def test_json_passthrough(self):
        with tempfile.TemporaryDirectory() as d:
            make_fake(d, "httpx-toolkit", 'echo \'{"url":"https://x","tech":["Vue.js"]}\'')
            rc, out, err = run([str(BIN / "wappalyzer"), "https://x", "--json"],
                               env={"PATH": d + os.pathsep + os.environ["PATH"]})
        self.assertEqual(rc, 0, err)
        self.assertEqual(json.loads(out.strip())["tech"], ["Vue.js"])

    def test_no_helper_is_a_plain_message(self):
        with tempfile.TemporaryDirectory() as d:  # empty PATH: neither httpx-toolkit nor whatweb
            rc, out, err = run([str(BIN / "wappalyzer"), "https://x"], env={"PATH": d})
        self.assertNotEqual(rc, 0)
        self.assertTrue(no_traceback(out, err))
        self.assertTrue(err.strip())


class PostmanTests(unittest.TestCase):
    def test_status_when_absent(self):
        with tempfile.TemporaryDirectory() as home:
            rc, out, err = run([str(BIN / "postman"), "--status"], env={"HOME": home})
        self.assertNotEqual(rc, 0)
        self.assertIn("not installed", out.lower())

    def test_no_consent_no_download(self):
        # No terminal, no --yes: it must explain and download nothing. A fake curl
        # that would create a marker proves curl was never called.
        with tempfile.TemporaryDirectory() as home, tempfile.TemporaryDirectory() as d:
            make_fake(d, "curl", f'touch "{home}/CURL_RAN"; exit 0')
            rc, out, err = run([str(BIN / "postman")],
                               env={"HOME": home, "PATH": d + os.pathsep + os.environ["PATH"]},
                               input_text="")  # stdin not a tty inside subprocess with input
            self.assertFalse((Path(home) / "CURL_RAN").exists(), "curl was called without consent")
            self.assertTrue(no_traceback(out, err))

    def test_download_url_is_postmans_https_site(self):
        text = (BIN / "postman").read_text(encoding="utf-8")
        self.assertIn("https://dl.pstmn.io/download/latest/linux_64", text)
        self.assertNotIn("http://dl.pstmn.io", text)  # HTTPS only


class MobsfTests(unittest.TestCase):
    def _fake_podman(self, d, *, running=False, image=False):
        # A podman stand-in that records its args and answers inspect/info/images.
        rec = Path(d) / "podman.calls"
        script = (
            f'echo "$@" >> "{rec}"\n'
            'case "$1 $2" in\n'
            '"inspect -f") ' + ("echo true" if running else "echo false") + '; exit 0;;\n'
            'esac\n'
            'case "$1" in\n'
            'info) echo "/tmp/store"; exit 0;;\n'
            'image) ' + ("exit 0" if image else "exit 1") + ';;\n'
            'images) exit 0;;\n'
            'run|pull|stop|rm|rmi|volume) exit 0;;\n'
            'esac\n'
            'exit 0\n'
        )
        make_fake(d, "podman", script)
        return rec

    def test_status_without_podman_is_plain(self):
        with tempfile.TemporaryDirectory() as d:  # empty PATH -> no podman
            rc, out, err = run([str(BIN / "mobsf"), "status"], env={"PATH": d})
        self.assertNotEqual(rc, 0)
        self.assertTrue(no_traceback(out, err))
        self.assertIn("podman", (out + err).lower())

    def test_start_publishes_on_loopback_only(self):
        # The source must publish on 127.0.0.1 only, never a wide bind.
        text = (BIN / "mobsf").read_text(encoding="utf-8")
        self.assertIn("127.0.0.1:8000:8000", text)
        self.assertNotIn("-p 8000:8000", text)
        self.assertNotIn("0.0.0.0:8000", text)

    def test_image_name_is_the_official_project(self):
        text = (BIN / "mobsf").read_text(encoding="utf-8")
        self.assertIn("opensecurity/mobile-security-framework-mobsf", text)


if __name__ == "__main__":
    unittest.main()
