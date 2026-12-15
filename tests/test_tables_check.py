"""The tables the documents write, held against what a table is (round 256).

A markdown table is a header row, the ``| --- |`` line under it, and rows as wide
as that header.  Nothing in the suite could see one: `tests/test_docs.py` reads
the *words* of the documents and a word is the same word whether or not the line
it is on renders.  Round 256 read the shape and found six places where what a
reader sees is not what the author wrote -- a blank line inside the table of §5's
numbers (twice) and inside the table of the API checks (twice), the ``literals``
row of §9 wrapped so that three of its four lines were no longer rows, two rows
of the checklist (9.85, 9.86) whose last cell was cut off mid-sentence, a
paragraph appended to the last cell of a row of §9.3, and in `tests/README.md`
two rows wrapped over four lines and nine rows whose description a stray ``|``
had split in two.

The walk reads the repository it is pointed at, so the fixtures here are small
stand-ins: five documents, and the one table each test is about.
"""

import contextlib
import io
import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "tools"))

import tables_check                                       # noqa: E402

DOCUMENT = """\
# A document

| File | Purpose |
| --- | --- |
| `one.py` | the first one |
| `two.py` | the second one |

The prose after the table says what the table is.
"""


class Stand(unittest.TestCase):
    """A throwaway tree of the five documents, each written per test."""

    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="tables-")
        self.addCleanup(shutil.rmtree, self.root, True)
        os.makedirs(os.path.join(self.root, "docs"))
        os.makedirs(os.path.join(self.root, "tests"))
        for name in tables_check.DOCUMENTS:
            self.write(name, DOCUMENT)

    def write(self, name, text):
        with open(os.path.join(self.root, name), "w", encoding="utf-8") as handle:
            handle.write(text)

    def check(self, text):
        """``(exit code, what it printed)`` with one document replaced."""
        self.write("docs/inventory.md", text)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            value = tables_check.check(self.root)
        return value, out.getvalue()


class TestTheShapeOfATable(Stand):
    """The four things a table is, and what it costs to lose one of them."""

    def test_a_document_of_clean_tables_is_quiet(self):
        value, out = self.check(DOCUMENT)
        self.assertEqual(0, value, out)
        self.assertIn("tables: 5 tables in 5 documents, 10 rows, 0 rows that are "
                      "not the width of their header, 0 tables with no header, 0 "
                      "rows that do not close, 0 fences left open", out)

    def test_a_row_that_does_not_close_is_red(self):
        """The two cut rows of the checklist: a cell an edit stopped writing."""
        value, out = self.check(DOCUMENT.replace(
            "| `two.py` | the second one |", "| `two.py` | the second one"))
        self.assertEqual(1, value, out)
        self.assertIn("docs/inventory.md: line 6 begins a row and does not end "
                      "with a pipe", out)

    def test_a_table_with_no_header_is_red(self):
        """A blank line inside a table ends it: the rest is text with pipes."""
        value, out = self.check(DOCUMENT.replace(
            "| `one.py` | the first one |\n| `two.py`",
            "| `one.py` | the first one |\n\n| `two.py`"))
        self.assertEqual(1, value, out)
        self.assertIn("docs/inventory.md: line 7 begins a table with no header",
                      out)

    def test_two_rows_after_a_blank_line_are_one_complaint(self):
        """The skip loop walks to the end of what is left: one table, one
        complaint, however many rows were cut off with it."""
        value, out = self.check(DOCUMENT.replace(
            "| `one.py` | the first one |\n| `two.py`",
            "| `one.py` | the first one |\n| `two.py` | the second one |\n\n"
            "| `one.py`"))
        self.assertEqual(1, value, out)
        self.assertEqual(1, out.count("begins a table with no header"), out)
        self.assertIn("line 8 begins a table with no header", out)

    def test_a_row_that_is_not_the_width_of_its_header_is_red(self):
        value, out = self.check(DOCUMENT.replace(
            "| `two.py` | the second one |", "| `two.py` |"))
        self.assertEqual(1, value, out)
        self.assertIn("docs/inventory.md: line 6 has 1 cells, and the header of "
                      "its table has 2", out)

    def test_a_pipe_inside_a_code_span_moves_the_columns(self):
        """``FRB_OFFSET``/``REF_OFF64|REFINFO_RVAOFF`` was three cells, not two."""
        value, out = self.check(DOCUMENT.replace(
            "| `two.py` | the second one |",
            "| `two.py` | the pair `REF_OFF64|REFINFO_RVAOFF` |"))
        self.assertEqual(1, value, out)
        self.assertIn("line 6 has 3 cells, and the header of its table has 2", out)

    def test_an_escaped_pipe_is_a_pipe_in_a_cell(self):
        value, out = self.check(DOCUMENT.replace(
            "| `two.py` | the second one |",
            "| `two.py` | the pair `REF_OFF64\\|REFINFO_RVAOFF` |"))
        self.assertEqual(0, value, out)

    def test_a_header_wider_than_its_delimiter_is_red(self):
        value, out = self.check(DOCUMENT.replace(
            "| File | Purpose |\n| --- | --- |",
            "| File | Purpose |\n| --- |"))
        self.assertEqual(1, value, out)
        self.assertIn("line 3 is a header of 2 cells and its | --- | line has 1",
                      out)


class TestTheFences(Stand):
    """A fence is the other thing that ends a table, and it must end too."""

    def test_a_table_inside_a_fence_is_not_a_table(self):
        fenced = DOCUMENT.replace(
            "The prose after the table says what the table is.",
            "```text\n| a | b |\n| --- | --- |\n| 1 |\n```\n")
        value, out = self.check(fenced)
        self.assertEqual(0, value, out)
        self.assertIn("10 rows", out)

    def test_a_fence_left_open_is_red(self):
        value, out = self.check(DOCUMENT + "```text\n| a |\n")
        self.assertEqual(1, value, out)
        self.assertIn("the fence opened on line 9 is never closed", out)

    def test_a_fence_opened_inside_a_table_ends_it(self):
        """A fence is not a row: the table stops, and the rows under it are text."""
        value, out = self.check(DOCUMENT.replace(
            "| `one.py` | the first one |\n| `two.py` | the second one |",
            "| `one.py` | the first one |\n```\n| a | b |\n```\n"
            "| `two.py` | the second one |"))
        self.assertEqual(1, value, out)
        self.assertIn("line 9 begins a table with no header", out)


class TestThisRepository(unittest.TestCase):
    """The five documents of this checkout, which is the reason for the walk."""

    def test_the_five_documents_are_tables(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            value = tables_check.check(ROOT)
        text = out.getvalue()
        self.assertEqual(0, value, text)
        self.assertIn("tables: 109 tables in 5 documents, 1142 rows, 0 rows that "
                      "are not the width of their header, 0 tables with no "
                      "header, 0 rows that do not close, 0 fences left open", text)

    def test_every_document_is_read(self):
        """Five documents, and each of them has tables: the count is not one."""
        found = 0
        for path in tables_check.documents(ROOT):
            tables, problems = tables_check.walk(tables_check.read(path))
            self.assertEqual([], problems, path)
            self.assertGreater(len(tables), 0, path)
            found += 1
        self.assertEqual(5, found)

    def test_the_tool_refuses_a_root_that_is_not_the_repository(self):
        directory = tempfile.mkdtemp(prefix="tables-wrong-")
        self.addCleanup(shutil.rmtree, directory, True)
        out = io.StringIO()
        with contextlib.redirect_stderr(out):
            value = tables_check.main(["check", "--root", directory])
        self.assertEqual(2, value)
        self.assertIn("README.md is not there", out.getvalue())


if __name__ == "__main__":
    unittest.main()
