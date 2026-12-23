import json
import os
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(__file__))
import electron_fuses as ef  # noqa: E402


def build_wire(states: str, version: int = 1) -> bytes:
    raw = states.encode("ascii")
    return ef.SENTINEL + bytes([version, len(raw)]) + raw


def build_asar(header_obj: dict, body: bytes = b"") -> bytes:
    hj = json.dumps(header_obj, separators=(",", ":")).encode("utf-8")
    pad = (4 - (len(hj) % 4)) % 4
    hdr_obj_size = 4 + len(hj)
    hdr_buf_size = hdr_obj_size + 4 + pad
    preamble = struct.pack("<IIII", 4, hdr_buf_size, hdr_obj_size, len(hj))
    return preamble + hj + (b"\x00" * pad) + body


class TestElectronFuses(unittest.TestCase):
    def test_decode_wire_states_and_names(self):
        wire = build_wire("01001100r")
        res = ef.decode_wire(wire[len(ef.SENTINEL) :])
        self.assertIsNotNone(res)
        self.assertEqual(res["wire_version"], 1)
        self.assertEqual(res["wire_length"], 9)
        self.assertEqual(res["by_name"]["RunAsNode"], "DISABLED")
        self.assertEqual(res["by_name"]["EnableCookieEncryption"], "ENABLED")
        self.assertEqual(res["by_name"]["EnableEmbeddedAsarIntegrityValidation"], "ENABLED")
        self.assertEqual(res["by_name"]["OnlyLoadAppFromAsar"], "ENABLED")
        self.assertEqual(res["by_name"]["WasmTrapHandlers"], "REMOVED")

    def test_decode_wire_rejects_bad_version_and_truncation(self):
        self.assertIsNone(ef.decode_wire(b"\x02\x040000"))
        self.assertIsNone(ef.decode_wire(b"\x01\x080000"))
        self.assertIsNone(ef.decode_wire(b"\x01\x41" + b"0" * 65))
        self.assertIsNone(ef.decode_wire(b"\x01"))

    def test_version_prefers_ua_string(self):
        buf = b"noise Electron/1.0.0 pad Chrome/136.0.7103.48 Electron/40.8.5 tail"
        ver, from_ua = ef.detect_electron_version(buf)
        self.assertEqual(ver, "40.8.5")
        self.assertTrue(from_ua)

    def test_scan_binary_handles_chunk_boundary_sentinel(self):
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "sample.bin")
            wire = build_wire("10110001")
            # Place sentinel right across a tiny 64-byte chunk boundary.
            data = b"\x7fELF" + b"\x00" * 50 + wire + b" Chrome/130.0.0.0 Electron/39.8.7"
            with open(p, "wb") as fh:
                fh.write(data)
            rep = ef.scan_binary(p, chunk_size=64)
            self.assertTrue(rep["found"])
            self.assertEqual(rep["format"], "elf")
            self.assertEqual(rep["by_name"]["RunAsNode"], "ENABLED")
            self.assertEqual(rep["electron_version"], "39.8.7")

    def test_cve_2026_70597_boundaries(self):
        self.assertTrue(ef.is_cve_2026_70597_affected("39.8.7", "macho"))
        self.assertFalse(ef.is_cve_2026_70597_affected("39.8.8", "macho"))
        self.assertTrue(ef.is_cve_2026_70597_affected("40.8.5", "macho"))
        self.assertFalse(ef.is_cve_2026_70597_affected("40.9.0", "macho"))
        self.assertTrue(ef.is_cve_2026_70597_affected("41.2.0", "macho"))
        self.assertFalse(ef.is_cve_2026_70597_affected("41.2.1", "macho"))
        self.assertFalse(ef.is_cve_2026_70597_affected("42.0.0", "macho"))
        self.assertIsNone(ef.is_cve_2026_70597_affected("39.8.7", "elf"))

    def test_inspect_asar_valid_and_sibling_app_dir(self):
        with tempfile.TemporaryDirectory() as td:
            res_dir = os.path.join(td, "resources")
            os.makedirs(os.path.join(res_dir, "app"))
            pkg = json.dumps({"name": "demo", "version": "1.2.3", "main": "dist/main.js"}).encode("utf-8")
            header = {"files": {"package.json": {"offset": "0", "size": len(pkg)}}}
            asar_path = os.path.join(res_dir, "app.asar")
            with open(asar_path, "wb") as fh:
                fh.write(build_asar(header, pkg))
            rep = ef.inspect_asar(asar_path)
            self.assertTrue(rep["valid_header"])
            self.assertEqual(rep["app_name"], "demo")
            self.assertEqual(rep["main_entry"], "dist/main.js")
            self.assertTrue(rep["unpacked_sibling_dir"])

    def test_inspect_asar_rejects_bad_header_and_flags_traversal(self):
        with tempfile.TemporaryDirectory() as td:
            bad = os.path.join(td, "bad.asar")
            with open(bad, "wb") as fh:
                fh.write(struct.pack("<IIII", 4, 200, 100, 90))
            rep = ef.inspect_asar(bad)
            self.assertFalse(rep["valid_header"])

            trav = os.path.join(td, "trav.asar")
            with open(trav, "wb") as fh:
                fh.write(build_asar({"files": {"../evil.js": {"offset": "0", "size": 1}}}))
            rep2 = ef.inspect_asar(trav)
            self.assertTrue(rep2["valid_header"])
            self.assertEqual(rep2["traversal_entries"], ["../evil.js"])

    def test_macos_framework_discovery_and_checks(self):
        with tempfile.TemporaryDirectory() as td:
            fw = os.path.join(
                td,
                "Example.app",
                "Contents",
                "Frameworks",
                "Electron Framework.framework",
                "Electron Framework",
            )
            os.makedirs(os.path.dirname(fw))
            with open(fw, "wb") as fh:
                fh.write(
                    b"\xcf\xfa\xed\xfe"
                    + build_wire("10111001")
                    + b" Chrome/136.0.0.0 Electron/40.8.5"
                )
            rep = ef.scan_target(td)
            self.assertTrue(rep["offline_static_analysis"])
            self.assertEqual(len(rep["binaries"]), 1)
            ids = {c["id"] for c in rep["checks"]}
            self.assertIn("fuse.AsarIntegrityWithoutOnlyLoad", ids)
            self.assertIn("runtime.CVE-2026-70597", ids)
            self.assertIn("fuse.RunAsNode", ids)

    def test_max_bytes_guard(self):
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "big.bin")
            with open(p, "wb") as fh:
                fh.write(b"\x00" * 1024)
            with self.assertRaises(ValueError):
                ef.scan_binary(p, max_bytes=128)


    def test_decoy_sentinel_does_not_shadow_real_wire(self):
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "decoy.bin")
            decoy = ef.SENTINEL + b"\x02\x04junk"
            real = build_wire("01001100")
            with open(p, "wb") as fh:
                fh.write(b"\x7fELF" + decoy + b"\x00" * 16 + real)
            rep = ef.scan_binary(p)
            self.assertTrue(rep["found"])
            self.assertEqual(rep["offset"], 4 + len(decoy) + 16)
            self.assertEqual(rep["by_name"]["EnableCookieEncryption"], "ENABLED")

    def test_cli_json_output(self):
        import subprocess
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "demo.bin")
            with open(p, "wb") as fh:
                fh.write(b"\xcf\xfa\xed\xfe" + build_wire("01001100") + b" Chrome/136.0.0.0 Electron/41.2.1")
            out = subprocess.check_output(
                [sys.executable, os.path.join(os.path.dirname(__file__), "electron_fuses.py"), p, "--pretty"],
                text=True,
            )
            doc = json.loads(out)
            self.assertTrue(doc["offline_static_analysis"])
            self.assertEqual(doc["binaries"][0]["by_name"]["OnlyLoadAppFromAsar"], "ENABLED")
            self.assertTrue(
                any(c["id"] == "runtime.CVE-2026-70597" and c["status"] == "PASS" for c in doc["checks"])
            )

if __name__ == "__main__":
    unittest.main()
