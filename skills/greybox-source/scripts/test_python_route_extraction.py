"""Regression tests for Python route extraction in ARTEX."""

import json
import subprocess
import tempfile
import unittest
from pathlib import Path


SCRIPT = (
    Path(__file__).resolve().parent
    / "extract_source_surface.py"
)


class PythonRouteExtractionTest(unittest.TestCase):
    def test_middleware_auth_is_preserved_but_signature_strings_are_masked(self):
        source = '''
from flask import Flask

app = Flask(__name__)

@middleware("auth")
@app.route("/private")
def private():
    pass

@middleware(
    "auth"
)
@app.route(
    "/wrapped-private"
)
def wrapped_private():
    pass

@app.route("/default")
def default(subject: str = "current_user"):
    pass
'''

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text(source, encoding="utf-8")
            completed = subprocess.run(
                ["python3", str(SCRIPT), str(root)],
                check=False,
                capture_output=True,
                text=True,
            )

        self.assertEqual(
            completed.returncode,
            0,
            msg=(
                "extract_source_surface.py failed\n"
                f"stdout:\n{completed.stdout}\n"
                f"stderr:\n{completed.stderr}"
            ),
        )
        result = json.loads(completed.stdout)
        routes = {route["path"]: route for route in result.get("routes", [])}

        self.assertEqual(routes["/private"]["auth_hint"], "protected")
        self.assertIn("authn_authz", routes["/private"].get("risk_hints", []))
        self.assertEqual(routes["/wrapped-private"]["auth_hint"], "protected")
        self.assertIn(
            "authn_authz",
            routes["/wrapped-private"].get("risk_hints", []),
        )
        self.assertEqual(routes["/default"]["auth_hint"], "unknown")
        self.assertNotIn("authn_authz", routes["/default"].get("risk_hints", []))

    def test_fastapi_api_route_extraction(self):
        source = r'''
from fastapi import FastAPI, Depends

app = FastAPI()

@app.get("/health")
async def health():
    return {"ok": True}

@app.api_route(
    "/admin/export/{record_id}",
    methods=["GET", "POST"]
)
async def export_record(record_id: int):
    return {"record_id": record_id}

@app.api_route(path="/keyword", methods=["POST"])
async def keyword():
    pass

@app.api_route(
    "/dependency",
    dependencies=[Depends(get_user(role))],
    methods=["POST", "DELETE"],
)
async def dependency():
    pass

@app.api_route("/tuple", methods=("POST",))
async def tuple_route():
    pass

@app.api_route("/set", methods={"POST"})
async def set_route():
    pass
'''

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text(source, encoding="utf-8")
            completed = subprocess.run(
                ["python3", str(SCRIPT), str(root)],
                check=False,
                capture_output=True,
                text=True,
            )

        self.assertEqual(
            completed.returncode,
            0,
            msg=(
                "extract_source_surface.py failed\n"
                f"stdout:\n{completed.stdout}\n"
                f"stderr:\n{completed.stderr}"
            ),
        )

        try:
            result = json.loads(completed.stdout)
        except json.JSONDecodeError as exc:
            self.fail(
                f"Extractor did not return valid JSON: {exc}\n"
                f"Output:\n{completed.stdout}"
            )

        found = {
            f"{route.get('method')} {route.get('path')}"
            for route in result.get("routes", [])
        }
        expected = {
            "GET /admin/export/{record_id}",
            "POST /admin/export/{record_id}",
            "POST /keyword",
            "POST /dependency",
            "DELETE /dependency",
            "POST /tuple",
            "POST /set",
        }
        missing = sorted(expected - found)
        self.assertFalse(
            missing,
            msg="ARTEX failed to detect routes:\n" + "\n".join(missing),
        )


if __name__ == "__main__":
    unittest.main()
