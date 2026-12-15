import unittest

from harvest_static import WINDOWS_RESERVED, local_js_name


class LocalJsNameTests(unittest.TestCase):
    def test_normal_chunk_keeps_its_name(self):
        self.assertEqual(local_js_name("https://t.example/assets/index-3f2a.js"), "index-3f2a.js")
        self.assertEqual(local_js_name("https://t.example/js/app.js?v=2"), "app.js")

    def test_non_js_is_skipped(self):
        self.assertIsNone(local_js_name("https://t.example/style.css"))
        self.assertIsNone(local_js_name("https://t.example/"))

    def test_reserved_names_are_prefixed(self):
        for name in sorted(WINDOWS_RESERVED):
            for fn in (f"{name}.js", f"{name.lower()}.js", f"{name}.chunk.js", f"{name} .js"):
                with self.subTest(fn=fn):
                    self.assertEqual(local_js_name(f"https://t.example/static/{fn}"), "_" + fn)

    def test_names_that_only_start_like_a_device_are_kept(self):
        for fn in ("console.js", "nullable.js", "com10.js", "auxiliary.js", "lpt.js"):
            with self.subTest(fn=fn):
                self.assertEqual(local_js_name(f"https://t.example/{fn}"), fn)


if __name__ == "__main__":
    unittest.main()
