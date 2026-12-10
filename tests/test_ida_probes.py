"""The IDA probe script, run against the model (``tools/ida_probe.py``, round 175).

`tools/ida_probe.py` only ever runs inside a real IDA, so until this round nothing
had ever executed it: the gate compiled it and held that each §6 doubt has a
probe, and a syntax error was the most it could catch.  Round 175 ran the script
against `tests/mock_ida/`, and two of the six probes died on their first call --
`ida_kernwin.get_chooser_obj()` and `idautils.Functions()` were documented in the
SDK (`kernwin.hpp:7438`, `idautils.py:201`) and missing from the model.  A probe
that raises in the session it was written for is worse than a missing row: it
looks like an answer.

So the model grew both functions, and this file runs every probe: each one must
answer, must print the row it belongs to, and the rows must be the ones the
inventory's §6 names -- seven of them since round 189, which added row 9.92.
"""

import contextlib
import io
import os
import re
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "tools"))
sys.path.insert(0, os.path.join(HERE, "mock_ida"))

import ida_probe                                           # noqa: E402
import harness                                             # noqa: E402


class TestTheProbeScript(unittest.TestCase):
    """The questions of the probe script, run where no IDA is: the model."""

    def output(self):
        stream = io.StringIO()
        with contextlib.redirect_stdout(stream):
            ida_probe.main([])
        return stream.getvalue()

    def sections(self):
        text = self.output()
        return re.split(r"\n== row ", text)[1:]

    def test_every_probe_answers(self):
        self.assertNotIn("the probe itself failed", self.output())

    def test_every_probe_prints_the_row_it_answers(self):
        sections = self.sections()
        self.assertEqual(len(ida_probe.PROBES), len(sections))
        for section in sections:
            row = section.split(" ", 1)[0]
            self.assertIn("[row %s]" % row, section)

    def test_every_probe_the_file_defines_is_one_the_file_runs(self):
        """Round 190: the decorator and the tuple were held by nothing.

        `rows_check.py` reads the decorators (the evidence of a row) and
        `ida_probe.main()` runs `PROBES`; a function in the first and not the
        second is a row whose evidence exists and never runs -- the same shape as
        the defect round 189 found inside one probe, one level up.
        """
        import ast
        path = os.path.join(ROOT, "tools", "ida_probe.py")
        with open(path, encoding="utf-8") as handle:
            tree = ast.parse(handle.read(), path)
        defined = sorted(
            node.name for node in ast.walk(tree)
            if isinstance(node, ast.FunctionDef)
            and any(isinstance(decorator, ast.Call)
                    and getattr(decorator.func, "id", None) == "probe"
                    for decorator in node.decorator_list))
        self.assertEqual(defined,
                         sorted(run.function.__name__ for run in ida_probe.PROBES))

    def test_no_probe_row_is_run_twice(self):
        rows = [getattr(run, "row", None) for run in ida_probe.PROBES]
        self.assertNotIn(None, rows)
        self.assertEqual(sorted(rows), sorted(set(rows)))

    def test_the_rows_are_the_doubts_the_inventory_names(self):
        with open(os.path.join(ROOT, "docs", "inventory.md"),
                  encoding="utf-8") as handle:
            text = handle.read()
        section = text.split("## 6. Doubtful")[1].split("\n## ")[0]
        named = set()
        for line in section.splitlines():
            if line.startswith("|") and "row" in line:
                named.update(re.findall(r"\brows?\s+(\d+\.\d+)", line))
        printed = {section.split(" ", 1)[0] for section in self.sections()}
        self.assertEqual(named, printed)


class TestTheBranchesNoRunHadEntered(unittest.TestCase):
    """The probe script's own answers, and the three probes that stop early.

    Round 189 measured what the tools do that no test runs, and three of the
    six probes never reached the question they exist for under the model: row
    9.37 found no Functions window open and said so, row 9.39 found no RTTI
    structure registered and said so, and row 9.90 listed no mangled name
    because the fixture's functions have demangled ones.  Each of those is the
    *evidence line* the row asks for, printed by nothing.  And the wrapper that
    keeps one failing probe from hiding the five behind it -- "a probe that
    cannot be answered says why and the next one still runs" -- had never run:
    no test made a probe raise.
    """

    def run_probe(self, probe):
        stream, errors = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stream), contextlib.redirect_stderr(errors):
            probe()
        return stream.getvalue(), errors.getvalue()

    @contextlib.contextmanager
    def the_functions_window(self, rows=()):
        """The session holds *this* Functions window and no other.

        ``get_chooser_obj()`` answers the first chooser whose title matches, so
        a test that appended its own window and left it in the registry decided
        what the *next* test saw: with rounds 189 and 195 in one shuffle order,
        row 9.37's window was still there when row 9.92 asked, and the probe
        read two rows where the test had put one (a failure no plain run could
        show).  Each test now parks the registry for the length of its block and
        puts it back in place -- the list object itself, because the tests that
        hold a window keep their reference.
        """
        import ida_kernwin

        class Functions(object):
            """The window the plugin reads its colours from, by its caption."""

            title = "Functions"

        chooser = Functions()
        kept = list(ida_kernwin.CHOSERS)
        ida_kernwin.CHOSERS[:] = [chooser]
        ida_kernwin.CHOOSER_ROWS[chooser] = list(rows)
        try:
            yield chooser
        finally:
            ida_kernwin.CHOSERS[:] = kept
            del ida_kernwin.CHOOSER_ROWS[chooser]

    def test_a_probe_that_fails_is_said_and_the_next_one_still_runs(self):
        ran = []

        #: not "9.99": a bare number here would be a *citation* of a row of
        #: docs/real-ida-checks.md, and rows_check.py refused it the first time
        #: this test was written (a probe test may not invent a row).
        @ida_probe.probe("a99")
        def broken():
            """a question this session cannot answer"""
            raise RuntimeError("no Functions window")

        @ida_probe.probe("a98")
        def after():
            """a question the next pass can"""
            ran.append("after")

        out, err = self.run_probe(broken)
        self.assertIn("[row a99] the probe itself failed in this session:", out)
        self.assertIn("RuntimeError: no Functions window", err)
        self.assertEqual([], ran)
        out, _ = self.run_probe(after)          # the one behind it still runs
        self.assertIn("== row a98 : a question the next pass can", out)
        self.assertEqual(["after"], ran)

    def test_row_9_37_reads_the_rows_when_the_window_is_open(self):
        harness.build(harness.SI_CLASSES, x64=True)
        with self.the_functions_window([("Dog::speak",), ("Animal::speak",)]):
            out, _ = self.run_probe(ida_probe.probe_chooser_rows)
        self.assertIn("[row 9.37] get_chooser_rows(GCRF_ALL) answered: True", out)
        self.assertIn("[row 9.37] 2 row(s) came back", out)
        self.assertNotIn("no Functions chooser", out)

    def test_row_9_39_applies_the_type_once_the_structures_are_there(self):
        import pyclassinformer.msvc_rtti as msvc_rtti
        harness.build(harness.SI_CLASSES, x64=True)
        msvc_rtti.rtti_parser.prepare()          # what "run the plugin first" means
        out, _ = self.run_probe(ida_probe.probe_apply_tinfo)
        self.assertIn("[row 9.39] apply_tinfo(TINFO_DEFINITE):", out)
        self.assertIn("[row 9.39] apply_tinfo(0):", out)
        self.assertNotIn("run the plugin first", out)

    def test_row_9_92_asks_both_forms_when_the_window_is_open(self):
        """Both forms asked, and the row count is what tells them apart here.

        `CHOOSER_ROWS` is keyed by the object the test built and holds no caption,
        so the caption form comes back `True` with no rows -- the model never looks
        at the key on the `GCRF_ALL` path.  That is the model's shape, not IDA's
        answer: this test only holds that the probe asks *both* forms and prints
        what each said.  Which one a live IDA accepts is row 9.92's question.
        """
        harness.build(harness.SI_CLASSES, x64=True)
        with self.the_functions_window([("Dog::speak",), ("Animal::speak",)]):
            out, _ = self.run_probe(ida_probe.probe_chooser_argument)
        self.assertNotIn("no Functions chooser", out)
        # the model answers True for the caption too -- its GCRF_ALL path fills
        # ``cri`` with the rows it has for that key, and it has none -- so the
        # only difference a mock run shows is the row count, and that is the
        # model's own shape, not IDA's answer (the row says so)
        self.assertIn("[row 9.92] get_chooser_rows(the caption) answered: True, "
                      "0 row(s)", out)
        self.assertIn("[row 9.92] get_chooser_rows(the object) answered: True, "
                      "2 row(s)", out)
        self.assertIn("the plugin passes the object", out)

    def test_row_9_92_says_so_when_the_window_is_closed(self):
        import ida_kernwin
        kept = list(ida_kernwin.CHOSERS)
        ida_kernwin.CHOSERS[:] = []
        try:
            out, _ = self.run_probe(ida_probe.probe_chooser_argument)
        finally:
            ida_kernwin.CHOSERS[:] = kept
        self.assertIn("[row 9.92] no Functions chooser in this session", out)
        self.assertIn('get_chooser_obj("Functions"): None', out)

    def test_row_9_92_says_it_when_one_of_the_two_forms_raises(self):
        """In a live IDA the wrong argument may raise instead of answering False.

        The probe may not turn that into "the probe itself failed": a raise is an
        answer to row 9.92, and the line it belongs to has to carry it.
        """
        import ida_kernwin
        saved = ida_kernwin.get_chooser_rows

        def only_objects(cri, what, flags):
            if isinstance(what, str):
                raise TypeError("a chooser object was expected")
            return saved(cri, what, flags)

        ida_kernwin.get_chooser_rows = only_objects
        try:
            with self.the_functions_window([("Dog::speak",)]):
                out, _ = self.run_probe(ida_probe.probe_chooser_argument)
        finally:
            ida_kernwin.get_chooser_rows = saved
        self.assertIn("[row 9.92] get_chooser_rows(the caption) answered: TypeError: "
                      "a chooser object was expected, 0 row(s)", out)
        self.assertIn("[row 9.92] get_chooser_rows(the object) answered: True, "
                      "1 row(s)", out)
        self.assertNotIn("the probe itself failed", out)

    def test_row_9_90_lists_the_mangled_names_of_the_functions(self):
        import image
        img, expected = harness.build(harness.SI_CLASSES, x64=True)
        ea = sorted(image.IMAGE.funcs)[0]
        image.IMAGE.set_name(ea, "?speak@Dog@@UEAAXXZ")
        out, _ = self.run_probe(ida_probe.probe_prefix_guess)
        self.assertIn("?speak@Dog@@UEAAXXZ", out)
        self.assertIn("of them mangled", out)


if __name__ == "__main__":
    unittest.main()
