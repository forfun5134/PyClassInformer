"""The whitespace nobody can see, held to the four ends a format allows (round 259).

`tools/whitespace_check.py` reads where a line stops: two spaces at the end of a
markdown line are a line break, a tab inside a `.py` is a block, a carriage
return is an editor's choice, and a file ends in one newline.  None of those
shows in an editor or in a diff, which is why nothing in the suite could see
them: the five documents were read word by word, and a word is the same word
whether or not a space follows it.

Each rule is asked for here on a stand-in tree of four files, one break each;
the last tests ask the same of this checkout, where round 259 found what no gate
had: seven lines that ended in whitespace no format gives a meaning to (four in
the README, two in the block of the API document that quotes `sdk_check`'s lines
verbatim, one in a test), a JSON file written throughout with carriage returns,
a module that ended in a blank line, and the licence, which stopped without a
newline.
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

import whitespace_check                                  # noqa: E402


class Stand(unittest.TestCase):
    """A throwaway tree, one file per rule."""

    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="whitespace-")
        self.addCleanup(shutil.rmtree, self.root, True)

    def write(self, name, data):
        with open(os.path.join(self.root, name), "wb") as handle:
            handle.write(data if isinstance(data, bytes) else data.encode("utf-8"))

    def check(self):
        """``(exit code, everything it printed)`` for the stand-in tree."""
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            value = whitespace_check.check(self.root)
        return value, out.getvalue()


class TestTheEndOfALine(Stand):
    """One file per rule: red for the break, green for the shape the format has."""

    def test_a_clean_tree_is_quiet(self):
        self.write("notes.md", "A line.\n\nAnother line.\n")
        self.write("sample.py", "LIMIT = 240\n")
        value, out = self.check()
        self.assertEqual(0, value, out)
        self.assertIn("whitespace: 2 text files, 4 lines, 0 lines that end in "
                      "whitespace no format gives, 0 markdown line breaks, 0 "
                      "files with a carriage return, 0 files that do not end "
                      "with one newline", out)

    def test_two_spaces_in_markdown_are_a_line_break_and_are_counted(self):
        """The one trailing whitespace a format gives a job to."""
        self.write("notes.md", "first line  \nsecond line\n")
        value, out = self.check()
        self.assertEqual(0, value, out)
        self.assertIn("1 markdown line breaks", out)

    def test_one_space_in_markdown_is_red(self):
        """A single space breaks nothing and is a typo nobody can see."""
        self.write("notes.md", "a line \nthat goes on\n")
        value, out = self.check()
        self.assertEqual(1, value, out)
        self.assertIn("notes.md:1 ends in 1 space", out)

    def test_a_python_line_that_ends_in_a_space_is_red(self):
        self.write("sample.py", "LIMIT = 240 \n")
        value, out = self.check()
        self.assertEqual(1, value, out)
        self.assertIn("sample" + ".py:1 ends in 1 space", out)

    def test_a_tab_inside_a_python_file_is_red(self):
        """A tab is not whitespace at the end of the line but indentation."""
        self.write("sample.py", "def f():\n\treturn 1\n")
        value, out = self.check()
        self.assertEqual(1, value, out)
        self.assertIn("sample" + ".py:2 holds a tab", out)

    def test_a_tab_in_markdown_is_a_tab_in_markdown(self):
        """The `.py` rule is about blocks; a tab elsewhere is only a tab."""
        self.write("notes.md", "a\tb\n")
        value, out = self.check()
        self.assertEqual(0, value, out)

    def test_a_file_that_does_not_end_with_a_newline_is_red(self):
        self.write("LICENSE.txt", "the last line has no end")
        value, out = self.check()
        self.assertEqual(1, value, out)
        self.assertIn("LICENSE.txt does not end with a newline", out)

    def test_a_file_that_ends_with_a_blank_line_is_red(self):
        """One newline ends the last line; a second is a line that is not there."""
        self.write("sample.py", "LIMIT = 240\n\n")
        value, out = self.check()
        self.assertEqual(1, value, out)
        self.assertIn("sample.py ends with a blank line", out)

    def test_a_carriage_return_is_red_and_the_line_is_named(self):
        self.write("notes.md", "one\ntwo\r\nthree\n")
        value, out = self.check()
        self.assertEqual(1, value, out)
        self.assertIn("notes.md:2 has a carriage return", out)
        self.assertIn("1 files with a carriage return", out)

    def test_a_file_that_is_not_utf8_is_not_a_line_either(self):
        """A byte sequence no decoder accepts has no lines to check."""
        #: the byte is the fixture: latin-1 where UTF-8 is asked for, and no
        #: letters around it -- the spelling job reads these fixtures too, and a
        #: three-letter stand-in for a word kept that job red for two rounds
        #: before somebody read its runs (round 264).
        self.write("legacy.txt", b"\xe9\n")
        self.write("notes.md", "a line.\n")
        value, out = self.check()
        self.assertEqual(0, value, out)
        self.assertIn("whitespace: 1 text files", out)

    def test_an_empty_file_ends_before_it_begins(self):
        self.write("empty.txt", b"")
        value, out = self.check()
        self.assertEqual(0, value, out)
        self.assertIn("whitespace: 1 text files, 0 lines", out)

    def test_a_line_that_ends_in_a_space_and_a_tab_says_both(self):
        self.write("sample.py", "LIMIT = 240 \t\n")
        value, out = self.check()
        self.assertEqual(1, value, out)
        self.assertIn("sample" + ".py:1 ends in 1 space and 1 tab", out)

    def test_a_picture_is_not_a_line_and_is_not_asked(self):
        """A byte of its own, or not UTF-8: text is what has lines at all."""
        self.write("icon.png", b"\x89PNG\r\n\x1a\n\x00\x00\x00\r\n \t")
        self.write("notes.md", "a line.\n")
        value, out = self.check()
        self.assertEqual(0, value, out)
        self.assertIn("whitespace: 1 text files", out)


class TestThisCheckout(unittest.TestCase):
    """The real tree, and the command that says so in CI."""

    def test_the_repository_has_no_invisible_end(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            value = whitespace_check.check(REPO)
        self.assertEqual(0, value, out.getvalue())
        self.assertIn("0 lines that end in whitespace no format gives, 46 "
                      "markdown line breaks, 0 files with a carriage return, 0 "
                      "files that do not end with one newline", out.getvalue())

    def test_the_command_exits_one_on_a_tree_that_has_one(self):
        root = tempfile.mkdtemp(prefix="whitespace-red-")
        self.addCleanup(shutil.rmtree, root, True)
        with open(os.path.join(root, "sample.py"), "w", encoding="utf-8") as handle:
            handle.write("LIMIT = 240 ")
        code, text = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(text):
            value = whitespace_check.main(["check", "--root", root])
        self.assertEqual(1, value, text.getvalue())
        self.assertIn("sample" + ".py:1 ends in 1 space", text.getvalue())


if __name__ == "__main__":
    unittest.main()
