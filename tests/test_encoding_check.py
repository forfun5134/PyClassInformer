"""Every text call names its encoding, held to it by `tools/encoding_check.py` (round 260).

``open(name)`` in Python 3 decodes with the encoding of the machine it runs on,
so a test that writes a file and reads it back tests the platform as much as the
code: ASCII passes everywhere, and the first non-ASCII character in a fixture is
a `UnicodeDecodeError` on somebody else's Windows install.  This repository is a
plugin for IDA, which is a Windows program.

Each rule is asked for here on a stand-in file, one call per test; the last two
ask the same of this checkout, where round 260 found **56** text calls that left
the encoding to the machine -- all of them in `tests/`, none in the package or
the tools -- and every one of them names `utf-8` now.
"""

import contextlib
import io
import os
import shutil
import sys
import tempfile
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "tools"))

import encoding_check                                    # noqa: E402


class Stand(unittest.TestCase):
    """A throwaway tree with one module in it, written per test."""

    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="encoding-")
        self.addCleanup(shutil.rmtree, self.root, True)

    def write(self, text):
        with open(os.path.join(self.root, "sample.py"), "w",
                  encoding="utf-8") as handle:
            handle.write(text)

    def check(self):
        """``(exit code, everything it printed)`` for the stand-in tree."""
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            value = encoding_check.check(self.root)
        return value, out.getvalue()


class TestTheCallsThatNameTheirBytes(Stand):
    """One call per test: the four shapes of text I/O, and the two that are not."""

    def test_a_tree_that_names_every_encoding_is_quiet(self):
        self.write('with open("a.txt", "w", encoding="utf-8") as handle:\n'
                   '    handle.write("x")\n')
        value, out = self.check()
        self.assertEqual(0, value, out)
        self.assertIn("encoding: 1 python files, 1 text calls, 1 of them naming "
                      "their encoding, 0 leaving it to the machine, 0 binary "
                      "calls not asked", out)

    def test_an_open_with_a_mode_and_no_encoding_is_red(self):
        self.write('with open("a.txt", "w") as handle:\n    handle.write("x")\n')
        value, out = self.check()
        self.assertEqual(1, value, out)
        self.assertIn("sample" + ".py:1 opens a text file and leaves the encoding to "
                      "the machine: open()", out)

    def test_an_open_with_no_mode_at_all_is_text(self):
        """The default mode is "r", and "r" decodes with the machine's guess."""
        self.write('with open("a.txt") as handle:\n    handle.read()\n')
        value, out = self.check()
        self.assertEqual(1, value, out)
        self.assertIn("sample" + ".py:1 opens a text file", out)

    def test_a_binary_mode_is_not_text_and_is_not_asked(self):
        self.write('with open("a.bin", "rb") as handle:\n    handle.read()\n')
        value, out = self.check()
        self.assertEqual(0, value, out)
        self.assertIn("0 text calls, 0 of them naming their encoding", out)
        self.assertIn("1 binary calls not asked", out)

    def test_a_mode_written_as_a_keyword_is_read_the_same_way(self):
        self.write('open("a.bin", mode="wb")\n')
        value, out = self.check()
        self.assertEqual(0, value, out)
        self.assertIn("1 binary calls not asked", out)

    def test_the_two_pathlib_methods_are_text_io_by_definition(self):
        self.write('import pathlib\npathlib.Path("a.txt").read_text()\n'
                   'pathlib.Path("b.txt").write_text("x", encoding="utf-8")\n')
        value, out = self.check()
        self.assertEqual(1, value, out)
        self.assertIn("sample" + ".py:2 opens a text file and leaves the encoding to "
                      "the machine: read_text()", out)
        self.assertIn("2 text calls, 1 of them naming their encoding", out)

    def test_a_file_descriptor_is_not_a_text_file(self):
        """``os.open`` takes flags and answers an integer: no encoding to name."""
        self.write('import os\nos.open("a.txt", os.O_RDONLY)\n')
        value, out = self.check()
        self.assertEqual(0, value, out)
        self.assertIn("0 text calls", out)


class TestThisCheckout(unittest.TestCase):
    """The real tree, and the command that says so in CI."""

    def test_every_text_call_of_this_tree_names_its_encoding(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            value = encoding_check.check(REPO)
        text = out.getvalue()
        self.assertEqual(0, value, text)
        self.assertIn("0 leaving it to the machine", text)

    def test_the_command_exits_one_on_a_tree_that_does_not(self):
        root = tempfile.mkdtemp(prefix="encoding-red-")
        self.addCleanup(shutil.rmtree, root, True)
        with open(os.path.join(root, "sample.py"), "w", encoding="utf-8") as handle:
            handle.write('open("a.txt")\n')
        printed = io.StringIO()
        with contextlib.redirect_stdout(printed):
            value = encoding_check.main(["check", "--root", root])
        self.assertEqual(1, value, printed.getvalue())
        self.assertIn("sample" + ".py:1 opens a text file", printed.getvalue())


if __name__ == "__main__":
    unittest.main()
