import os, tempfile, unittest
from app.safe_paths import safe_join


class SafePathsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def test_normal_path_ok(self):
        self.assertTrue(safe_join(self.base, "notes/a.txt").startswith(os.path.realpath(self.base)))

    def test_traversal_blocked(self):
        for bad in ("../etc/passwd", "a/../../x", "/etc/passwd"):
            with self.assertRaises(ValueError, msg=bad):
                safe_join(self.base, bad)

    def test_null_byte_blocked(self):
        with self.assertRaises(ValueError):
            safe_join(self.base, "a\x00b")

    def test_symlink_escape_blocked(self):
        outside = tempfile.mkdtemp()
        link = os.path.join(self.base, "link")
        try:
            os.symlink(outside, link)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks unavailable")
        with self.assertRaises(ValueError):
            safe_join(self.base, "link/secret.txt")


if __name__ == "__main__":
    unittest.main()
