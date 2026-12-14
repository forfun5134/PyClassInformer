"""The sentence walk as a script (``tools/sentences.py``, round 123).

Round 119 walked this by hand: 112 sentences, 89 of them named by a test, 23
explained in prose.  A hand count cannot be re-run, and when this round wrote the
rule down it turned out that "a prefix of a value-free run, letters only, at
least twelve" reads three ways -- 75, 95 and 108 of the 112 sentences on this
tree.  The script states one reading, prints the sentences it cannot see, and
refuses to let one of them go unexplained; these tests pin the readers, the
refusal, and the numbers the documentation quotes.

The walk reads the repository it is pointed at, so the fixtures here are small
stand-ins: a package with one module that prints, and a ``tests/`` directory with
the strings a test would assert.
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

import sentences                                          # noqa: E402


class TestOneText(unittest.TestCase):
    """What counts as a sentence's text, and what is left of it."""

    def test_a_constant(self):
        import ast
        node = ast.parse('print("a line")').body[0].value.args[0]
        self.assertEqual("a line", sentences.constant_text(node))

    def test_through_percent(self):
        import ast
        node = ast.parse('print("the value is %s" % value)').body[0].value.args[0]
        self.assertEqual("the value is %s", sentences.constant_text(node))

    def test_through_format(self):
        import ast
        node = ast.parse('print("the value is {}".format(value))').body[0].value.args[0]
        self.assertEqual("the value is {}", sentences.constant_text(node))

    def test_an_f_string(self):
        import ast
        node = ast.parse('print(f"the value is {value}")').body[0].value.args[0]
        self.assertEqual("the value is {}", sentences.constant_text(node))

    def test_a_text_assembled_elsewhere_is_not_a_sentence(self):
        """``print(PREFIX + text)``: the words are another function's."""
        import ast
        node = ast.parse('print(PREFIX + text)').body[0].value.args[0]
        self.assertIsNone(sentences.constant_text(node))
        node = ast.parse('print(text)').body[0].value.args[0]
        self.assertIsNone(sentences.constant_text(node))

    def test_the_prefix_and_the_plugin_name_are_not_words(self):
        self.assertEqual("", sentences.body("[PyClassInformer] "))
        self.assertEqual("Names of {}", sentences.body("[PyClassInformer] Names of {}"))
        self.assertEqual(["Namesof", "savedto", ""],
                         sentences.runs_of("[PyClassInformer] Names of {} saved to {}"))
        # the plugin's own name inside a sentence is not evidence either
        self.assertEqual(["thestringat", "isbyteslong"],
                         sentences.runs_of(
                             "[PyClassInformer] the string at {:#x} is PyClassInformer "
                             "bytes long"))


class TestAStandInRepository(unittest.TestCase):
    """A package that prints, and a tests/ directory that may or may not."""

    def build(self, printed, asserted):
        root = tempfile.mkdtemp(prefix="pci_walk_")
        os.makedirs(os.path.join(root, "pyclassinformer"))
        os.makedirs(os.path.join(root, "tests"))
        with open(os.path.join(root, "pyclassinformer_plugin.py"), "w", encoding="utf-8") as handle:
            handle.write("def run():\n")
            for line in printed:
                handle.write("    print(%r)\n" % (line,))
        with open(os.path.join(root, "tests", "test_one.py"), "w", encoding="utf-8") as handle:
            handle.write("import unittest\n\n\nclass T(unittest.TestCase):\n")
            if not asserted:
                handle.write("    def test_it(self):\n        self.assertTrue(True)\n")
            for line in asserted:
                handle.write("    def test_it(self):\n"
                             "        self.assertIn(%r, out)\n\n" % (line,))
        self.addCleanup(shutil.rmtree, root, True)
        return root

    def test_a_sentence_a_test_quotes_whole(self):
        root = self.build(["[PyClassInformer] the alpha value was refused"],
                          ["the alpha value was refused"])
        buckets = {row[2]: row[3] for row in sentences.walk(root)}
        self.assertEqual("whole",
                         buckets["[PyClassInformer] the alpha value was refused"])

    def test_a_sentence_a_test_quotes_in_part(self):
        """The test asserts a fragment: the window says which one."""
        root = self.build(["[PyClassInformer] the alpha value was refused outright"],
                          ["the alpha value was refused"])
        buckets = {row[2]: row[3] for row in sentences.walk(root)}
        self.assertEqual("partly",
                         buckets["[PyClassInformer] the alpha value was refused "
                                 "outright"])

    def test_a_docstring_is_not_evidence(self):
        """Prose about the code is not a test of it (round 181).

        The header of `report_menu_entries()` was counted as "read" by a
        docstring that *described* the bug that used to print it, and no
        assertion named the line.  A docstring does not run.
        """
        root = self.build(["[PyClassInformer] the alpha value was refused"], [])
        with open(os.path.join(root, "tests", "test_one.py"), "a", encoding="utf-8") as handle:
            handle.write('\n\ndef test_it():\n'
                         '    """the alpha value was refused"""\n'
                         '    return True\n')
        buckets = {row[2]: row[3] for row in sentences.walk(root)}
        self.assertEqual("not at all",
                         buckets["[PyClassInformer] the alpha value was refused"])
        values = [value for _name, value in sentences.test_strings(root)]
        self.assertFalse(any("alphavaluewasrefused" in value for value in values),
                         values)

    def test_a_value_in_a_test_is_a_boundary(self):
        """A digit is a boundary: a test's "at 3 was" is not the word "atwas"."""
        root = self.build(["[PyClassInformer] the alpha was refused"], [])
        with open(os.path.join(root, "tests", "test_one.py"), "a", encoding="utf-8") as handle:
            handle.write("OTHER = 'the alpha was at 3 refused'\n")
        values = [value for _name, value in sentences.test_strings(root)]
        self.assertTrue(any("\x00" in value for value in values), values)
        self.assertFalse(any("atwas" in value for value in values), values)

    def test_a_wrapped_test_still_holds_the_sentence(self):
        """The parser joins implicit concatenation: a wrap is not a gap."""
        root = tempfile.mkdtemp(prefix="pci_walk_")
        self.addCleanup(shutil.rmtree, root, True)
        os.makedirs(os.path.join(root, "pyclassinformer"))
        os.makedirs(os.path.join(root, "tests"))
        with open(os.path.join(root, "pyclassinformer_plugin.py"), "w", encoding="utf-8") as handle:
            handle.write("print('[PyClassInformer] the beta value was refused')\n")
        with open(os.path.join(root, "tests", "test_one.py"), "w", encoding="utf-8") as handle:
            handle.write("EXPECTED = ('the beta value was '\n"
                         "            'refused')\n")
        buckets = {row[2]: row[3] for row in sentences.walk(root)}
        self.assertEqual("whole",
                         buckets["[PyClassInformer] the beta value was refused"])

    def test_a_sentence_nothing_quotes_is_a_gap(self):
        root = self.build(["[PyClassInformer] the gamma value was refused"], [])
        self.assertEqual("not at all",
                         {row[2]: row[3] for row in sentences.walk(root)}
                         ["[PyClassInformer] the gamma value was refused"])
        before = sentences.NOT_SENTENCES
        sentences.NOT_SENTENCES = ()
        try:
            self.assertEqual(1, sentences.check(root))
        finally:
            sentences.NOT_SENTENCES = before

    def test_a_reason_that_outlives_its_sentence_fails(self):
        root = self.build(["[PyClassInformer] the delta value was refused"], [])
        before = sentences.NOT_SENTENCES
        sentences.NOT_SENTENCES = (
            ("[PyClassInformer] the delta value was refused", "short", "quoted"),
            ("[PyClassInformer] a sentence that is gone", "short", "quoted"),
        )
        try:
            self.assertEqual(1, sentences.check(root))
        finally:
            sentences.NOT_SENTENCES = before


class TestARootThatIsNotTheRepository(unittest.TestCase):
    """Round 188: a wrong ``--root`` ended in a traceback, not in a sentence.

    The walk listed ``pyclassinformer/`` and ``tests/``, and let the
    ``FileNotFoundError`` out: the person who typed the command saw a Python
    stack trace with a line of *this* file in it, which says nothing about the
    folder they named.  It names what it wanted and exits 2, the way
    ``sdk_check.py`` has always answered a folder that is not the SDK.
    """

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_the_plugin_file_is_the_first_thing_it_asks_for(self):
        self.assertEqual("pyclassinformer_plugin.py", sentences.missing(self.tmp))

    def test_the_package_and_the_tests_are_asked_for_in_turn(self):
        with open(os.path.join(self.tmp, "pyclassinformer_plugin.py"), "w",
                  encoding="utf-8") as handle:
            handle.write("")
        self.assertEqual("pyclassinformer", sentences.missing(self.tmp))
        os.makedirs(os.path.join(self.tmp, "pyclassinformer"))
        self.assertEqual("tests", sentences.missing(self.tmp))

    def test_the_command_exits_two_with_a_sentence(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            status = sentences.main(["--check", "--root", self.tmp])
        self.assertEqual(2, status)
        self.assertIn("sentences.py: error:", err.getvalue())
        self.assertIn("pyclassinformer_plugin.py", err.getvalue())
        self.assertNotIn("Traceback", err.getvalue())

    def test_the_default_root_is_this_repository(self):
        self.assertIsNone(sentences.missing(ROOT))


class TestTheTwoModesOfTheCommand(unittest.TestCase):
    """``main()`` without ``--check``, and ``--verbose``: the tool's own output.

    Round 189 measured what the tools do that no test runs, and the *default*
    mode of this one was among them: every test called `check()` or `walk()`
    directly, so the report `python3 tools/sentences.py` prints -- the mode a
    person runs it in -- had never been produced by anything, nor had the
    `--verbose` list of the sentences quoted whole.
    """

    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="pci_walk_")
        self.addCleanup(shutil.rmtree, self.root, True)
        os.makedirs(os.path.join(self.root, "pyclassinformer"))
        os.makedirs(os.path.join(self.root, "tests"))
        with open(os.path.join(self.root, "pyclassinformer_plugin.py"), "w",
                  encoding="utf-8") as handle:
            handle.write("def run():\n"
                         "    print('[PyClassInformer] the alpha value was refused')\n"
                         "    print('[PyClassInformer] the beta value was reset')\n")
        with open(os.path.join(self.root, "tests", "test_one.py"), "w",
                  encoding="utf-8") as handle:
            handle.write("import unittest\n\n\nclass T(unittest.TestCase):\n"
                         "    def test_it(self):\n"
                         "        self.assertIn('the alpha value was refused', out)\n")

    def output(self, argv):
        stream = io.StringIO()
        with contextlib.redirect_stdout(stream):
            status = sentences.main(argv)
        return status, stream.getvalue()

    def test_the_default_mode_reports_and_says_zero(self):
        """It is the mode a person runs; `--check` is the gate's."""
        status, out = self.output(["--root", self.root])
        self.assertEqual(0, status)
        self.assertTrue(out.startswith("sentences: 2 in 1 files:"), out)
        self.assertIn("the beta value was reset", out)   # what no test reads

    def test_the_verbose_mode_lists_the_sentences_quoted_whole(self):
        status, out = self.output(["--root", self.root, "--verbose"])
        self.assertEqual(0, status)
        #: ``  whole  <file>:<line> <text>``, the file padded to 32 columns
        self.assertRegex(out, r"whole  pyclassinformer_plugin\.py\s+:2 ")
        self.assertIn("[PyClassInformer] the alpha value was refused", out)

    def test_check_is_the_gate_and_a_gap_is_one(self):
        os.remove(os.path.join(self.root, "tests", "test_one.py"))
        with open(os.path.join(self.root, "tests", "test_one.py"), "w",
                  encoding="utf-8") as handle:
            handle.write("import unittest\n\n\nclass T(unittest.TestCase):\n"
                         "    def test_it(self):\n        self.assertTrue(True)\n")
        status, out = self.output(["--root", self.root, "--check"])
        self.assertEqual(1, status)
        self.assertIn("has no words in any test and no reason", out)


class TestTheNumbersOnTheFrontPage(unittest.TestCase):
    """README's sentence, against the walk's six numbers (round 254).

    The documentation quotes the walk twice: ``docs/ida-9.5-api-check.md`` holds
    the ``sentences:`` header verbatim, and a test above compares the two, so
    that copy cannot drift.  The front page had the same numbers in its own
    words -- "the **112** print()/msg() sentences ... 78 before, **89 now** ...
    twelve of them are format skeletons ... two need a crafted binary" -- and
    nothing compared them: round 119 wrote that sentence and round 254 found it
    still there beside 151 sentences, 107 quoted whole, 10 skeletons.  A copy of
    a number that no check reads is a copy that is already wrong, only not yet.
    """

    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="pci_front_")
        self.addCleanup(shutil.rmtree, self.root, True)
        os.makedirs(os.path.join(self.root, "pyclassinformer"))
        os.makedirs(os.path.join(self.root, "tests"))
        with open(os.path.join(self.root, "pyclassinformer_plugin.py"), "w",
                  encoding="utf-8") as handle:
            handle.write("def run():\n"
                         "    print('[PyClassInformer] the alpha value was refused')\n"
                         "    print('[PyClassInformer] the beta value was reset')\n")
        with open(os.path.join(self.root, "tests", "test_one.py"), "w",
                  encoding="utf-8") as handle:
            handle.write("import unittest\n\n\nclass T(unittest.TestCase):\n"
                         "    def test_it(self):\n"
                         "        self.assertIn('the alpha value was refused', out)\n")

    def front_page(self, sentence):
        """README holding ``sentence``, the shape the check reads filled in."""
        with open(os.path.join(self.root, "README.md"), "w",
                  encoding="utf-8") as handle:
            handle.write("# A plugin\n\nThe walk is `tools/sentences.py`, and "
                         + sentence + "\n")

    def says(self, sentences, files, whole, partly, silent, skeletons):
        """The sentence, wrapped the way README wraps it -- over two lines."""
        return ("it states the numbers: **{}** sentences in **{}** files,\n"
                "**{}** quoted whole, **{}** partly, and **{}** with no twelve "
                "letters in a test (**{}** of them format skeletons)"
                .format(sentences, files, whole, partly, silent, skeletons))

    def check(self):
        stream = io.StringIO()
        with contextlib.redirect_stdout(stream):
            status = sentences.check(self.root)
        return status, stream.getvalue()

    def front_page_check(self):
        stream = io.StringIO()
        with contextlib.redirect_stdout(stream):
            status = sentences.check_readme(self.root)
        return status, stream.getvalue()

    def test_the_walks_own_numbers_are_the_ones_it_prints(self):
        """The two copies start from one walk, so they cannot be told apart here."""
        self.assertEqual((2, 1, 1, 0, 1, 0), sentences.numbers(self.root))

    def test_a_front_page_that_says_them_passes(self):
        self.front_page(self.says(2, 1, 1, 0, 1, 0))
        status, out = self.front_page_check()
        self.assertEqual(0, status, out)
        self.assertIn("the six numbers of its sentence are the walk's", out)

    def test_a_front_page_that_says_another_rounds_numbers_is_red(self):
        """The sentence round 119 wrote: six figures that stopped being true."""
        self.front_page(self.says(112, 1, 89, 0, 23, 12))
        status, out = self.front_page_check()
        self.assertEqual(1, status, out)
        self.assertIn("it says 112 sentences in 1 files, 89 whole, 0 partly, "
                      "23 explained (12 skeletons); the walk says 2 1 1 0 1 0",
                      out)

    def test_one_number_off_is_enough(self):
        """A sentence of true words and one stale figure is still wrong."""
        self.front_page(self.says(2, 1, 1, 0, 1, 7))
        status, out = self.front_page_check()
        self.assertEqual(1, status, out)
        self.assertIn("the walk says 2 1 1 0 1 0", out)

    def test_a_reworded_sentence_is_red_rather_than_silent(self):
        """The numbers were taken out of the sentence and put nowhere."""
        self.front_page("it states how many sentences there are")
        status, out = self.front_page_check()
        self.assertEqual(1, status, out)
        self.assertIn("no sentence of the shape this check reads", out)

    def test_a_stand_in_without_a_front_page_is_not_a_fault(self):
        """The fixtures of this file have no README, and that is not a fault."""
        status, out = self.front_page_check()
        self.assertEqual(0, status, out)
        self.assertNotIn("readme:", out)

class TestThisRepository(unittest.TestCase):
    """The walk on the real tree, and the numbers the documentation quotes."""

    def test_every_sentence_is_accounted_for(self):
        self.assertEqual(0, sentences.check(ROOT))

    def test_the_check_prints_the_front_page_line(self):
        """``--check`` is where this is met: the numbers are part of its answer."""
        stream = io.StringIO()
        with contextlib.redirect_stdout(stream):
            status = sentences.check(ROOT)
        out = stream.getvalue()
        self.assertEqual(0, status, out)
        self.assertIn("readme: the six numbers of its sentence are the walk's", out)

    def test_the_front_page_states_the_walks_numbers(self):
        """The second copy, in README's own words: the six numbers, or red."""
        self.assertEqual(sentences.numbers(ROOT), sentences.readme_stated(ROOT))

    def test_the_documentation_quotes_the_walk(self):
        """The header line is in the document verbatim, so it cannot drift."""
        lines, _numbers = sentences.report(ROOT)
        header = lines[0]
        with open(os.path.join(ROOT, "docs", "ida-9.5-api-check.md"),
                  encoding="utf-8") as handle:
            doc = handle.read()
        self.assertIn(header, doc)

    def test_every_partly_quoted_sentence_names_a_window_that_exists(self):
        """``partly`` is printed with its evidence: the window, in a test."""
        strings = sentences.test_strings(ROOT)
        for _path, _line, text, bucket, window in sentences.walk(ROOT):
            if bucket == "partly":
                self.assertTrue(window, text)
                self.assertTrue(any(window in value for _name, value in strings),
                                "{}: the window {!r} is in no test".format(text,
                                                                          window))


class TestTheWalkIsWrittenOnce(unittest.TestCase):
    """The items of §4 of the documentation, as a structure and not as prose.

    Rounds 127, 128 and 129 each inserted an item with a script that anchored on
    a phrase of the *previous* item, and twice the anchor was a line near the end
    of that item: the item was cut in two, its tail left after the new item, and
    nothing noticed -- the sentence count, the number check and the section count
    all read the same either way.  These two tests read the structure those three
    checks cannot see (round 130).
    """

    def section_four(self):
        with open(os.path.join(ROOT, "docs", "ida-9.5-api-check.md"),
                  encoding="utf-8") as handle:
            doc = handle.read()
        return doc[doc.index("\n## 4."):doc.index("\n## 5.")]

    def test_the_items_are_numbered_once_and_without_a_gap(self):
        numbers = [int(line.split(".")[0]) for line in self.section_four().split("\n")
                   if line[:1].isdigit() and ". **" in line[:8]]
        self.assertTrue(numbers)
        self.assertEqual(list(range(1, len(numbers) + 1)), numbers)

    def test_no_two_lines_of_one_item_are_a_copy_of_another(self):
        """What a cut item leaves behind is a block of its own lines, somewhere else.

        Two lines, not three: the tail a cut leaves is usually the last two lines
        of a bullet, and a third line would be the blank after it.  Table rows and
        code fences are not prose and are skipped; a two-line block of at least
        twenty letters has no legitimate reason to be written twice.
        """
        lines = [line.strip() for line in self.section_four().split("\n")]
        seen, repeated = {}, []
        for index in range(len(lines) - 1):
            block = tuple(lines[index:index + 2])
            if not all(block) or len(block[0]) < 20:
                continue
            if block[0].startswith(("```", "|")):
                continue
            if block in seen:
                repeated.append((seen[block] + 1, index + 1, block[0]))
            else:
                seen[block] = index
        self.assertEqual([], repeated)

if __name__ == "__main__":
    unittest.main()
