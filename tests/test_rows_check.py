"""The two files of open questions, held together (``tools/rows_check.py``, round 168).

``docs/real-ida-checks.md`` is the checklist of what only a real IDA can prove,
numbered ``9.89`` and the like.  §6 of ``docs/inventory.md`` is the shorter table
of the same doubts, and its last column names the row that settles each one.
Round 167 found that two of the six rows pointed at nothing a reader could
follow: "the dock rows of real-ida-checks.md" (a file, not a row) and "a real
binary where two prefixes fit" (no row existed).  A doubt that no row asks is a
doubt nobody checks.

The walk reads the repository it is pointed at, so the fixtures here are small
stand-ins: a checklist with four rows and an inventory with one table.
"""

import contextlib
import io
import os
import pathlib
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "tools"))

import rows_check                                          # noqa: E402

CHECKLIST = """\
# What only a real IDA can prove

| # | Check | How | Expected |
| --- | --- | --- | --- |
| 9.1 | One | do it | this |
| 9.2 | Two | do it | this |
| 9.3 | Three | do it | this |
"""

PROBES = """\
\"\"\"The open questions, as one script to run inside IDA.\"\"\"


def probe(row):
    def wrap(function):
        return function
    return wrap


@probe("9.2")
def probe_two():
    \"\"\"Does `9.2` answer?\"\"\"
    print("[9.2] two")


PROBES = (probe_two,)
"""

INVENTORY = """\
# The inventory

## 6. Doubtful, and what would settle it

| Doubt | What the code does | What settles it |
| --- | --- | --- |
| a doubt | it does something | real IDA, row 9.2 |
| another | it does something else | nothing -- the sentence is gone |
"""


class Walked(unittest.TestCase):
    """A throwaway tree with a checklist and an inventory, written per test."""

    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="rows-")
        self.addCleanup(shutil.rmtree, self.root, True)
        os.makedirs(os.path.join(self.root, "docs"))
        os.makedirs(os.path.join(self.root, "tools"))
        self.write(rows_check.CHECKLIST, CHECKLIST)
        self.write(rows_check.INVENTORY, INVENTORY)
        self.write(rows_check.PROBES, PROBES)

    def write(self, name, text):
        with open(os.path.join(self.root, name), "w", encoding="utf-8") as handle:
            handle.write(text)

    def problems(self):
        return rows_check.check(self.root, pins={})


class TestTheRows(Walked):
    """What a row of the checklist is, and what a hole in it is."""

    def test_a_row_is_its_first_cell(self):
        self.assertEqual(["9.1", "9.2", "9.3"],
                         list(rows_check.checklist(self.root)))

    def test_a_hole_between_two_rows_is_a_complaint(self):
        """The row is gone, so the citation of it is dangling too: both are said."""
        self.write(rows_check.CHECKLIST,
                   CHECKLIST.replace("| 9.2 | Two | do it | this |\n", ""))
        self.assertIn("9.2 is missing between rows", self.problems())
        self.assertIn("row 9.2 is cited by inventory.md and is not in the "
                      "checklist", self.problems())

    def test_the_last_row_may_stop_where_it_likes(self):
        """Only a hole *between* rows is a complaint: the file is still growing.

        Round 176 found this test doing what its neighbour in `TestTheCitations`
        does -- asserting the fixture is clean and calling that "the last row may
        stop where it likes".  It now adds a row *after* the last one, which is
        what a growing checklist does, and holds that nothing is said.
        """
        self.write(rows_check.CHECKLIST,
                   CHECKLIST + "| 9.4 | Four | do it | this |\n")
        self.assertEqual([], self.problems())


class TestTheCitations(Walked):
    """A citation of a row that is not there is a promise nothing keeps."""

    def test_a_citation_of_a_row_that_exists_is_quiet(self):
        self.assertEqual([], self.problems())

    def test_a_citation_of_a_row_that_does_not_is_a_complaint(self):
        self.write(rows_check.INVENTORY,
                   INVENTORY.replace("row 9.2", "row 9.9"))
        self.assertIn("row 9.9 is cited by inventory.md and is not in the "
                      "checklist", self.problems())
        self.assertIn('§6\'s "a doubt" is row 9.9, and tools/ida_probe.py does '
                      'not probe it', self.problems())

    def test_a_range_is_read_as_the_rows_it_names(self):
        self.write(rows_check.INVENTORY,
                   INVENTORY.replace("row 9.2", "rows 9.5-9.7"))
        # the two ends of the range are dangling citations, and the §6 doubt
        # that named 9.2 names a row that no longer parses as one
        self.assertEqual(3, len(self.problems()), self.problems())


class TestTheDoubtTable(Walked):
    """Every doubt names a row, or says that nothing can settle it."""

    def test_nothing_is_an_answer(self):
        self.assertEqual([], rows_check.unsettled(self.root))

    def test_a_doubt_that_names_no_row_is_loose(self):
        self.write(rows_check.INVENTORY, INVENTORY.replace(
            "real IDA, row 9.2", "the dock rows of real-ida-checks.md"))
        self.assertEqual(["a doubt"], rows_check.unsettled(self.root))


class TestTheProbes(Walked):
    """A doubt is evidence somebody can collect, and the probe collects it."""

    def test_a_probe_is_its_decorator(self):
        self.assertEqual({"9.2": "probe_two"},
                         rows_check.probes(self.root))

    def test_a_doubt_without_a_probe_is_a_complaint(self):
        self.write(rows_check.INVENTORY,
                   INVENTORY.replace("row 9.2", "row 9.3"))
        self.assertEqual(1, len([line for line in self.problems()
                                 if "does not probe it" in line]))

    def test_a_probe_for_a_row_that_does_not_exist_is_a_complaint(self):
        self.write(rows_check.PROBES, PROBES.replace('@probe("9.2")',
                                                     '@probe("9.9")'))
        self.assertIn("tools/ida_probe.py probes row 9.9, which is not in the "
                      "checklist", self.problems())

    def test_the_probes_the_script_is_told_to_run_are_the_ones_it_defines(self):
        """Round 190: the decorator is read by four rules, ``PROBES`` by ``main()``.

        Nothing held the two together.  A probe could be written, counted as the
        evidence of its row, and never executed -- which is the same shape as the
        defect row 9.37's probe had before round 189, one level up.
        """
        self.assertEqual([], rows_check.orphans(self.root))
        self.assertEqual(["probe_two"], rows_check.listed(self.root))

    def test_a_probe_that_is_not_in_the_tuple_is_a_complaint(self):
        self.write(rows_check.PROBES, PROBES.replace("PROBES = (probe_two,)",
                                                     "PROBES = ()"))
        self.assertIn("tools/ida_probe.py defines probe_two() for row 9.2 and "
                      "PROBES does not run it", self.problems())

    def test_a_script_without_a_tuple_runs_nothing_and_says_so(self):
        self.write(rows_check.PROBES, PROBES.replace("\n\nPROBES = (probe_two,)\n",
                                                     "\n"))
        self.assertIn("tools/ida_probe.py has no PROBES tuple, so none of its "
                      "@probe functions runs (1 of them)", self.problems())

    def test_a_name_in_the_tuple_that_is_not_a_probe_is_a_complaint(self):
        self.write(rows_check.PROBES, PROBES.replace(
            "PROBES = (probe_two,)", "PROBES = (probe_two, probe_nine)"))
        self.assertIn("tools/ida_probe.py's PROBES names probe_nine(), which is "
                      "not a @probe function", self.problems())

    def test_a_probe_the_tuple_runs_twice_is_a_complaint(self):
        self.write(rows_check.PROBES, PROBES.replace(
            "PROBES = (probe_two,)", "PROBES = (probe_two, probe_two)"))
        self.assertIn("tools/ida_probe.py's PROBES runs probe_two() twice",
                      self.problems())

    def test_a_script_that_is_not_there_runs_nothing(self):
        os.remove(os.path.join(self.root, rows_check.PROBES))
        self.assertIsNone(rows_check.listed(self.root))
        self.assertEqual({}, rows_check.probes(self.root))
        self.assertEqual([], rows_check.orphans(self.root))

    def test_a_tuple_that_is_not_a_tuple_runs_nothing(self):
        """``PROBES = probe_two`` is a name, not a list of them: nothing runs."""
        self.write(rows_check.PROBES, PROBES.replace("PROBES = (probe_two,)",
                                                     "PROBES = probe_two"))
        self.assertEqual([], rows_check.listed(self.root))
        self.assertIn("tools/ida_probe.py defines probe_two() for row 9.2 and "
                      "PROBES does not run it", self.problems())

    def test_a_script_with_no_probe_at_all_is_quiet(self):
        self.write(rows_check.PROBES, "\"\"\"Nothing to run yet.\"\"\"\n\nSOMETHING = 1\n")
        self.assertEqual([], rows_check.orphans(self.root))

    def test_the_real_probe_script_compiles_and_runs_its_probes(self):
        """It runs inside IDA, so a syntax error would be found by a person.

        Round 190 added the second half: the file compiles *and* the tuple
        ``main()`` iterates is the one its decorators define -- compiling a
        script whose probes are never run was the shape this test could not see.
        """
        with open(os.path.join(ROOT, rows_check.PROBES), encoding="utf-8") as handle:
            source = handle.read()
        code = compile(source, rows_check.PROBES, "exec")
        self.assertEqual("<module>", code.co_name)
        self.assertEqual([], rows_check.orphans(ROOT))
        self.assertTrue(rows_check.listed(ROOT),
                        "the script should run the probes it defines")


#: A module of two functions, and a §6 table that cites three of its lines: two
#: by module and line, one by the shorthand that names the module once.
SOURCE = """\
def first():
    return 1


def second(value):
    return value
"""

X = "x"


def code(module, line):
    """``module.py`` and a line, for a fixture.

    Built rather than written: a literal module-and-line in this file is a
    citation as far as ``sdk_check.py citations`` is concerned, and it asked the
    SDK for a module named ``x`` thirteen times before this (round 235).
    """
    return "{}" ".py:{}".format(module, line)


def inventory_of(*rows):
    """A §6 table of ``(doubt, what the code does, what settles it)`` rows."""
    lines = ["# The inventory", "",
             "## 6. Doubtful, and what would settle it", "",
             "| Doubt | What the code does | What settles it |",
             "| --- | --- | --- |"]
    for cells in rows:
        lines.append("| " + " | ".join(cells) + " |")
    return "\n".join(lines) + "\n"


CITING = inventory_of(
    ("the first function (`" + code(X, 2) + "`)", "it returns one",
     "real IDA, row 9.2"),
    ("the second's value (`" + code(X, 5) + "`, `:6`)",
     "it returns what it is given", "real IDA, row 9.2"))


class TestTheCodeCitations(Walked):
    """The lines §6 points at, and what they say (round 235).

    Four of the eight rows of §6 pointed at a line that had moved under the
    citation -- ``method_classifier.py:242`` for the class a method is filed
    under, ten lines past where the parse reads it -- and the citation resolved,
    so the citation check of the documents, which only asks whether the line
    exists, said nothing.  ``PINS`` quotes a fragment of each cited line, and the
    walk holds both directions: every citation pinned, every pin cited.
    """

    def setUp(self):
        super().setUp()
        os.makedirs(os.path.join(self.root, "pyclassinformer"))
        with open(os.path.join(self.root, "pyclassinformer", "x.py"), "w",
                  encoding="utf-8") as handle:
            handle.write(SOURCE)

    def cite(self, text):
        with open(os.path.join(self.root, rows_check.INVENTORY), "w",
                  encoding="utf-8") as handle:
            handle.write(text)

    def problems_with(self, pins):
        return rows_check.unpinned(self.root, pins)

    def pins(self, **over):
        """The three pins of ``CITING``, with the ones ``over`` names replaced."""
        held = {("pyclassinformer/x.py", 2): "return 1",
                ("pyclassinformer/x.py", 5): "def second(value):",
                ("pyclassinformer/x.py", 6): "return value"}
        for line, fragment in over.items():
            held[("pyclassinformer/x.py", int(line.lstrip("l")))] = fragment
        return held

    def test_a_shorthand_is_the_line_of_the_module_the_row_named_last(self):
        self.cite(CITING)
        self.assertEqual([("pyclassinformer/x.py", 2),
                          ("pyclassinformer/x.py", 5),
                          ("pyclassinformer/x.py", 6)],
                         sorted(rows_check.code_citations(self.root)))

    def test_a_header_is_named_so_the_line_after_it_is_not_the_modules(self):
        """``kernwin.hpp:7462`` then ``:7438``: the line is the header's."""
        self.cite(inventory_of(
            ("a doubt", "it does something",
             "`kernwin.hpp:7462`, `:7438`")))
        self.assertEqual({}, rows_check.code_citations(self.root))

    def test_a_range_is_pinned_at_the_line_it_starts_on(self):
        self.cite(inventory_of(
            ("a doubt (`" + code(X, 2) + "-4`)", "it does something",
             "real IDA, row 9.2")))
        self.assertIn(("pyclassinformer/x.py", 2),
                      rows_check.code_citations(self.root))

    def test_a_pin_that_holds_is_quiet(self):
        self.cite(CITING)
        self.assertEqual([], self.problems_with(self.pins()))

    def test_a_citation_nothing_pins_is_a_complaint(self):
        self.cite(CITING)
        held = self.pins()
        del held[("pyclassinformer/x.py", 5)]
        problems = self.problems_with(held)
        self.assertEqual(1, len(problems), problems)
        self.assertIn("§6 cites " + code("pyclassinformer/x", 5)
                      + " and PINS does not say what the line holds",
                      problems[0])

    def test_a_pin_that_no_longer_holds_names_the_line_and_the_fragment(self):
        self.cite(CITING)
        problems = self.problems_with(self.pins(
            l2="the line the round before this one had"))
        self.assertEqual(1, len(problems), problems)
        self.assertIn(code("pyclassinformer/x", 2) + " does not hold",
                      problems[0])
        self.assertIn("the line the round before this one had", problems[0])

    def test_a_pin_that_no_row_cites_is_a_complaint(self):
        self.cite(CITING)
        held = self.pins()
        held[("pyclassinformer/x.py", 9)] = "nothing"
        self.assertEqual(["PINS names " + code("pyclassinformer/x", 9)
                          + " and §6 no longer cites it"],
                         self.problems_with(held))

    def test_a_line_past_the_end_of_the_file_is_a_complaint(self):
        self.cite(inventory_of(
            ("a doubt (`" + code(X, 99) + "`)", "it does something",
             "real IDA, row 9.2")))
        held = {("pyclassinformer/x.py", 99): "return 1"}
        self.assertEqual(["§6 cites " + code("pyclassinformer/x", 99)
                          + ", which is past the end of the file"],
                         self.problems_with(held))

    def test_a_file_that_is_not_there_is_a_complaint(self):
        self.cite(inventory_of(
            ("a doubt (`" + code("gone", 2) + "`)", "it does something",
             "real IDA, row 9.2")))
        held = {("pyclassinformer/gone.py", 2): "x"}
        self.assertEqual(["§6 cites " + code("pyclassinformer/gone", 2)
                          + " and the file is not there"],
                         self.problems_with(held))

    def test_the_inventory_without_the_sixth_section_cites_no_code(self):
        self.cite("# The inventory\n\nnothing here\n")
        self.assertEqual({}, rows_check.code_citations(self.root))
        self.assertEqual([], self.problems_with({}))

    def test_the_repository_pins_every_line_its_sixth_section_cites(self):
        self.assertEqual([], rows_check.unpinned(ROOT))


class TestARootThatIsNotTheRepository(unittest.TestCase):
    """Round 188: a wrong ``--root`` ended in a traceback, not in a sentence.

    The walk opened ``docs/real-ida-checks.md`` and let the
    ``FileNotFoundError`` out: the person who typed the command saw a Python
    stack trace with a line of *this* file in it, which says nothing about the
    folder they named.  It names the file it wanted and exits 2, the way
    ``sdk_check.py`` has always answered a folder that is not the SDK.
    """

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.root = pathlib.Path(self.tmp)

    def test_the_file_it_wanted_is_named(self):
        self.assertEqual(rows_check.CHECKLIST, rows_check.missing(self.root))

    def test_the_command_exits_two_with_a_sentence(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            status = rows_check.main(["check", "--root", self.tmp])
        self.assertEqual(2, status)
        self.assertIn("rows_check.py: error:", err.getvalue())
        self.assertIn(rows_check.CHECKLIST, err.getvalue())
        self.assertNotIn("Traceback", err.getvalue())

    def test_a_checklist_without_the_inventory_asks_for_the_inventory(self):
        (self.root / "docs").mkdir()
        (self.root / "docs" / "real-ida-checks.md").write_text("", encoding="utf-8")
        self.assertEqual(rows_check.INVENTORY, rows_check.missing(self.root))


class TestATreeThatDoesNotHaveTheFiles(unittest.TestCase):
    """What the three readers answer when what they read is not there.

    Round 189 measured which of the tool's lines no test runs, and three of them
    are the `return []`/`return {}` each reader has for a tree that has no §6,
    or no probe script: the checks that keep the two files together had never
    been shown what they do with a file that is not there.
    """

    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="rows-")
        self.addCleanup(shutil.rmtree, self.root, True)
        os.makedirs(os.path.join(self.root, "docs"))
        os.makedirs(os.path.join(self.root, "tools"))
        for name, text in ((rows_check.CHECKLIST, CHECKLIST),
                           (rows_check.INVENTORY, INVENTORY),
                           (rows_check.PROBES, PROBES)):
            with open(os.path.join(self.root, name), "w", encoding="utf-8") as handle:
                handle.write(text)

    def test_an_inventory_without_the_sixth_section_has_no_doubts(self):
        with open(os.path.join(self.root, rows_check.INVENTORY), "w",
                  encoding="utf-8") as handle:
            handle.write("# The inventory\n\n## 5. Something else\n\nnothing here\n")
        self.assertEqual([], rows_check.doubts(self.root))
        self.assertEqual([], rows_check.unsettled(self.root))
        self.assertEqual([], rows_check.check(self.root, pins={}))

    def test_a_tree_without_the_probe_script_probes_nothing(self):
        os.remove(os.path.join(self.root, rows_check.PROBES))
        self.assertEqual({}, rows_check.probes(self.root))

    def test_a_row_of_six_that_names_no_row_is_a_complaint(self):
        """The rule that caught the two loose ends of rounds 163 and 166.

        `unsettled()` answers the row; `check()` has to say so, and until round
        189 nothing made it: the line was in the tool and no test entered it.
        """
        with open(os.path.join(self.root, rows_check.INVENTORY), "w",
                  encoding="utf-8") as handle:
            handle.write(INVENTORY.replace(
                "| another | it does something else | nothing -- the sentence is gone |",
                "| another | it does something else | a real binary where two "
                "prefixes fit |"))
        self.assertEqual(["another"], rows_check.unsettled(self.root))
        self.assertIn("§6 names no row that settles it: another",
                      rows_check.check(self.root))


class TestThisRepository(unittest.TestCase):
    """The tree as it ships: the three invariants hold."""

    def test_no_row_is_missing_and_no_citation_is_dangling(self):
        self.assertEqual([], rows_check.check(ROOT))

    def test_every_doubt_that_names_a_row_is_probed(self):
        named = {number for _doubt, numbers in rows_check.doubts(ROOT)
                 for number in numbers}
        self.assertTrue(named)
        self.assertEqual(named, set(rows_check.probes(ROOT)))

    def test_the_readme_quotes_the_number_of_rows(self):
        """The README said "of the 135 rows there" for two rounds after 137."""
        with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as handle:
            text = handle.read()
        import re
        quoted = re.search(r"of the (\d+) rows there", text)
        self.assertIsNotNone(quoted)
        self.assertEqual(len(rows_check.checklist(ROOT)), int(quoted.group(1)))

    def test_the_rows_of_the_prefix_guess_and_the_dock_are_cited(self):
        """The two rows round 167 found loose are rows a reader can follow."""
        cited = rows_check.citations(ROOT, rows_check.checklist(ROOT))
        self.assertIn("9.68", cited)
        self.assertIn("9.90", cited)


if __name__ == "__main__":
    unittest.main()
