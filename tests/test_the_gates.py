"""The five gates, run as commands (round 178).

The gates are the campaign's whole verification apparatus: `rows_check`,
`inventory_check`, `sentences` and `sdk_check` are what "nothing doubtful is
left" means, and their answer is an **exit code**.  Until this file existed, no
test had ever looked at one.  Coverage of `tools/` was 78%, and the 407 unrun
statements were bunched in the four `main()` bodies -- the argument parser, the
summary line and the exit status, which is to say exactly the part that says
"green" or "red".

A gate that has stopped gating is the worst defect this repository can have: the
suite stays green, the numbers stay plausible, and the only thing lost is the
thing that was supposed to be checked.  So each gate is run twice here -- once on
this checkout, where it must exit 0 and print a summary that agrees with an
independent count, and once on a copy with one deliberate break, where it must
exit 1 and say what it saw.

`sdk_check` is the exception: its checks need an ida-sdk checkout, so this file
holds the one part of its command line that can be tested offline -- the refusal
of a directory that is not the SDK.  That the checks themselves work is what
`python3 tools/sdk_check.py all --sdk /tmp/ida-sdk/src` says by hand.
"""

import ast
import contextlib
import io
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

import bounds_check
import inventory_check
import rows_check
import tables_check
import sdk_check
import sentences

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def run(function, argv):
    """``(exit code, everything it printed)`` for one run of a gate."""
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        code = function(argv)
    return code, out.getvalue()


class CleanCheckout(unittest.TestCase):
    """Each gate, on this checkout, must say the same thing by hand and by test."""

    def test_rows_check_passes_and_counts_the_rows(self):
        code, text = run(rows_check.main, ["check", "--root", REPO])
        self.assertEqual(0, code, text)
        printed = re.search(r"rows: (\d+) in (docs/\S+), (\d+) of them cited, "
                            r"(\d+) probed", text)
        self.assertIsNotNone(printed, text)
        path = os.path.join(REPO, printed.group(2))
        with open(path, encoding="utf-8") as handle:
            rows = len(re.findall(r"^\| \d+\.\d+ \|", handle.read(), re.M))
        self.assertEqual(rows, int(printed.group(1)))
        self.assertLessEqual(int(printed.group(3)), rows)

    def test_inventory_check_passes(self):
        code, text = run(inventory_check.main, ["check", "--root", REPO])
        self.assertEqual(0, code, text)
        counts = re.search(r"inventory: (\d+) findings, (\d+) accounted, "
                           r"(\d+) unaccounted", text)
        self.assertIsNotNone(counts, text)
        self.assertEqual(int(counts.group(1)), int(counts.group(2)))
        self.assertEqual(0, int(counts.group(3)))

    def test_tables_check_passes_and_counts_the_tables(self):
        code, text = run(tables_check.main, ["check", "--root", REPO])
        self.assertEqual(0, code, text)
        printed = re.search(r"tables: (\d+) tables in (\d+) documents, "
                            r"(\d+) rows", text)
        self.assertIsNotNone(printed, text)
        self.assertEqual(len(tables_check.DOCUMENTS), int(printed.group(2)))
        self.assertGreater(int(printed.group(3)), int(printed.group(1)),
                           "the documents have more rows than tables")

    def test_sentences_check_passes(self):
        code, text = run(sentences.main, ["--check", "--root", REPO])
        self.assertEqual(0, code, text)
        self.assertIn("sentences", text)

    def test_sdk_check_refuses_a_directory_that_is_not_the_sdk(self):
        with self.assertRaises(SystemExit) as raised:
            run(sdk_check.main, ["--sdk", tempfile.gettempdir()])
        self.assertEqual(2, raised.exception.code)

    def test_every_gate_refuses_an_unknown_command(self):
        """The command line is a contract: a typo must be a usage error."""
        for function, argv in ((rows_check.main, ["nonsense"]),
                               (inventory_check.main, ["nonsense"]),
                               (tables_check.main, ["nonsense"]),
                               (sdk_check.main, ["--sdk", ".", "nonsense"])):
            with self.assertRaises(SystemExit, msg=function.__module__) as raised:
                run(function, argv)
            self.assertEqual(2, raised.exception.code, function.__module__)


class TheGatesAsPrograms(unittest.TestCase):
    """The gates run as *programs*, the way a CI job runs them (round 214).

    `CleanCheckout` a class above calls each gate's ``main()`` -- the argument
    parser, the summary line, the exit *status* -- and that is where the numbers
    come from.  What no test ran is the line a person runs::

        if __name__ == "__main__":
            sys.exit(main())

    and the behaviour a CI job depends on: a wrong ``--root`` is refused with a
    message naming what is missing and a non-zero status, not a green line about
    an empty repository.  ``subprocess`` is the only way to see that, because
    ``sys.exit()`` takes the interpreter with it.

    Coverage of ``tools/`` is 83% (round 231): these five lines were the ones a
    coverage run could not see, because the suite cannot follow a subprocess --
    invisible rather than unimplemented.  The larger part of what is left is
    ``tools/sdk_check.py``, whose readers need an SDK checkout (§4.180).
    """

    def run_program(self, name, *arguments, **kwargs):
        environment = kwargs.pop("environment", None)
        return subprocess.run(
            [sys.executable, os.path.join(REPO, "tools", name)] + list(arguments),
            cwd=REPO, capture_output=True, text=True, timeout=180,
            env=environment)

    def scratch(self):
        """A folder that is *not* this repository: docs with nothing in them."""
        directory = tempfile.mkdtemp(prefix="pci_wrong_root_")
        self.addCleanup(shutil.rmtree, directory, True)
        os.makedirs(os.path.join(directory, "docs"))
        for name in ("inventory.md", "real-ida-checks.md"):
            with open(os.path.join(directory, "docs", name), "w",
                      encoding="utf-8") as handle:
                handle.write("# nothing here\n")
        with open(os.path.join(directory, "README.md"), "w",
                  encoding="utf-8") as handle:
            handle.write("# nothing here\n")
        return directory

    def test_every_tool_with_options_answers_help(self):
        """``ida_probe.py`` has no options: it is a script to run inside IDA."""
        for name in ("inventory_check.py", "rows_check.py", "sdk_check.py",
                     "sentences.py", "tables_check.py"):
            finished = self.run_program(name, "--help")
            self.assertEqual(0, finished.returncode, name)
            self.assertIn("usage:", finished.stdout, name)

    def test_the_tools_that_walk_the_repository_refuse_a_wrong_one(self):
        root = self.scratch()
        for name, missing in (("inventory_check.py", "pyclassinformer is not there"),
                              ("sentences.py",
                               "pyclassinformer_plugin.py is not there")):
            finished = self.run_program(name, "--root", root)
            self.assertEqual(2, finished.returncode,
                             "{} exited {} on a wrong root: {}".format(
                                 name, finished.returncode,
                                 (finished.stderr or finished.stdout)[-200:]))
            self.assertIn(missing, finished.stderr + finished.stdout, name)

    def test_the_rows_check_complains_and_exits_one(self):
        """Its two files are there, so it answers with what it found: nothing."""
        finished = self.run_program("rows_check.py", "--root", self.scratch())
        self.assertEqual(1, finished.returncode, finished.stdout[-200:])
        self.assertIn("no row in the checklist", finished.stdout)

    def test_the_probe_script_runs_and_prints_every_row(self):
        """The one file that is only ever run inside IDA, run against the model."""
        environment = dict(os.environ)
        environment["PYTHONPATH"] = os.pathsep.join([
            os.path.join(REPO, "tests"), os.path.join(REPO, "tests", "mock_ida"),
            REPO, os.path.join(REPO, "tools")])
        finished = self.run_program("ida_probe.py", environment=environment)
        self.assertEqual(0, finished.returncode, finished.stderr[-400:])
        rows = [line for line in finished.stdout.splitlines()
                if line.startswith("== row ")]
        self.assertEqual(8, len(rows), finished.stdout[:400])
        self.assertIn("== done: 8 rows.", finished.stdout)
        self.assertNotIn("the probe itself failed", finished.stdout,
                         finished.stdout[:600])
        self.assertNotIn("Traceback", finished.stderr)


class TheTwoBranchesNoRepositoryInputReaches(unittest.TestCase):
    """A branch a gate carries that this repository happens to give no input for.

    Both were found the same way -- by measuring what the tools run -- and both
    are the kind that stays green for ever: the code is right, and nothing would
    notice if it stopped being right.
    """

    def test_a_bare_return_is_nothing(self):
        """``_nothing()`` decides a silent handler; a bare ``return`` is one.

        The walk reads every ``except`` in the package, and not one of them ends
        in a bare ``return``, so the line saying a bare ``return`` is nothing had
        never run.  A handler that gained one would have been read by code no
        test had executed.
        """
        self.assertTrue(inventory_check._nothing(None))
        self.assertTrue(inventory_check._nothing(ast.parse("0").body[0].value))
        self.assertFalse(inventory_check._nothing(ast.parse("x").body[0].value))
        handler = ast.parse("def f():\n"
                            "    try:\n"
                            "        pass\n"
                            "    except Exception:\n"
                            "        return\n").body[0].body[0].handlers[0]
        self.assertTrue(inventory_check._does_nothing(handler.body))

    def test_an_f_string_is_read_by_the_sentence_walk(self):
        """``sentences.test_strings()`` reads an f-string's constant parts.

        The package and the suite held no f-string, so the branch that reads one
        had never run -- and an f-string would have gone into the count unseen,
        which is the one thing that tool exists to prevent.
        """
        root = tempfile.mkdtemp(prefix="pci_fstring_")
        self.addCleanup(shutil.rmtree, root, True)
        os.makedirs(os.path.join(root, "tests"))
        with open(os.path.join(root, "tests", "test_one.py"), "w",
                  encoding="utf-8") as handle:
            handle.write("x = f\"the value is {1} and it is fine\"\n")
        strings = sentences.test_strings(root)
        #: the walk keeps letters only and turns a value into a boundary, so
        #: what it read is the constant parts of the f-string
        self.assertTrue(any("thevalueis" in text for _name, text in strings),
                        strings)
        self.assertFalse(any("1" in text for _name, text in strings), strings)


class TheNumbersThatNeedNoSdk(unittest.TestCase):
    """The block of numbers the documentation quotes, checked without an SDK.

    Round 181: round 175 grew the model by two names and two functions, and the
    verbatim block near the top of the API document kept saying 611 and 119.
    `sdk_check.py counts` sees that -- but only with an `--sdk`, so the suite
    could not, and a hand run read through `tail -3` hid it.  Two of the three
    stale figures are counts of the model itself, which need no SDK at all:
    those are held here, and the rest still need the hand run.
    """

    def numbers(self):
        with open(os.path.join(REPO, "docs", "ida-9.5-api-check.md"),
                  encoding="utf-8") as handle:
            text = handle.read()
        surface = re.search(r"surface: (\d+) names the model exposes", text)
        functions = re.search(r"of the (\d+) module-level functions the model defines",
                              text)
        self.assertIsNotNone(surface, "the document no longer quotes a surface count")
        self.assertIsNotNone(functions, "the document no longer quotes the function count")
        return int(surface.group(1)), int(functions.group(1))

    def test_the_surface_count_is_the_model(self):
        self.assertEqual(len(sdk_check._mock_names()), self.numbers()[0])

    def test_the_function_count_is_the_model(self):
        definitions = [key for key, _module, _names, _required, _where
                       in sdk_check._mock_definitions()
                       if key.count(".") == 1
                       and not key.rsplit(".", 1)[-1].startswith("_")]
        self.assertEqual(len(definitions), self.numbers()[1])


class BrokenCheckout(unittest.TestCase):
    """One deliberate break per gate: the gate has to see it and exit 1."""

    def setUp(self):
        self.directory = tempfile.mkdtemp(prefix="pci_gate_")
        self.root = os.path.join(self.directory, "repo")
        shutil.copytree(REPO, self.root,
                        ignore=shutil.ignore_patterns(".git", "__pycache__", ".arena"))

    def tearDown(self):
        shutil.rmtree(self.directory, ignore_errors=True)

    def append(self, relative, text):
        with open(os.path.join(self.root, relative), "a", encoding="utf-8") as handle:
            handle.write(text)

    def test_rows_check_catches_a_citation_of_a_row_that_is_not_there(self):
        # the row id is built, not written: `rows_check` reads this file too, and
        # writing the two words together here would be a citation of a row that is
        # not there -- the gate would complain about the test that tests the gate.
        self.append("docs/inventory.md",
                    "\nA sentence that names row %s by mistake.\n" % "9.99")
        code, text = run(rows_check.main, ["check", "--root", self.root])
        self.assertEqual(1, code, text)
        self.assertIn("9.99", text)

    def test_inventory_check_catches_a_function_nothing_calls(self):
        self.append("pyclassinformer/utils.py",
                    "\n\ndef never_called_by_anything(argument):\n"
                    "    return argument\n")
        code, text = run(inventory_check.main, ["check", "--root", self.root])
        self.assertEqual(1, code, text)
        self.assertIn("never_called_by_anything", text)

    def test_sentences_check_catches_a_sentence_no_test_reads(self):
        # the words are joined at run time for the same reason the row id is:
        # `sentences` reads this file's string constants, and a sentence written
        # out here would count as a test that reads it.
        words = ["Zebra", "quixotic", "marmalade", "wheelbarrow"]
        self.append("pyclassinformer/utils.py",
                    '\n\ndef a_new_sentence():\n    print("%s.")\n' % " ".join(words))
        code, text = run(sentences.main, ["--check", "--root", self.root])
        self.assertEqual(1, code, text)
        self.assertIn("has no words in any test", text)
        self.assertIn(words[0], text)

    def test_rows_check_catches_a_row_deleted_from_the_middle(self):
        """The checklist is numbered without holes; a deleted row is a hole."""
        path = os.path.join(self.root, "docs/real-ida-checks.md")
        with open(path, encoding="utf-8") as handle:
            lines = handle.read().splitlines(True)
        gone = next(line for line in lines if line.startswith("| 9.68 |"))
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("".join(line for line in lines if line != gone))
        code, text = run(rows_check.main, ["check", "--root", self.root])
        self.assertEqual(1, code, text)
        self.assertIn("is missing between rows", text)


class TheTableOfMutations(unittest.TestCase):
    """``bounds_check.py``'s complaints about its own table (round 257).

    ``check`` is the one command of that file the suite runs, and on this tree it
    says nothing: eleven of its ways to refuse had never printed a word, which is
    why the file was the least covered of the six gates (43%).  Each test here
    hands it one bad case and reads the sentence it answers with; a complaint
    whose format string is wrong, or whose branch reports the wrong thing, is a
    gate that fails on the day it is needed, and by then nobody is watching it.
    """

    def setUp(self):
        import sys
        sys.path.insert(0, os.path.join(REPO, "tools"))
        import bounds_check
        self.bounds_check = bounds_check
        self.cases, self.edges = bounds_check.CASES, bounds_check.EDGES

    def tearDown(self):
        self.bounds_check.CASES = self.cases
        self.bounds_check.EDGES = self.edges

    def case(self, **fields):
        """A copy of the first real case, with one field replaced."""
        first = self.cases[0]
        wanted = dict(row=first.row, title=first.title, edits=list(first.edits),
                      modules=list(first.modules), expect=first.expect,
                      why=first.why)
        wanted.update(fields)
        return self.bounds_check.Case(**wanted)

    def complaints(self):
        return self.bounds_check.problems(REPO)

    def test_an_expectation_that_is_not_a_word_is_refused(self):
        self.bounds_check.CASES = (self.case(expect="maybe"),)
        self.assertTrue(any("expect must be killed or survives, not 'maybe'" in one
                            for one in self.complaints()), self.complaints())

    def test_a_row_the_document_no_longer_holds(self):
        self.bounds_check.CASES = (self.case(row="`no_such_row_anywhere`"),)
        self.assertTrue(any("§5 no longer names" in one
                            for one in self.complaints()), self.complaints())

    def test_a_line_that_is_not_there(self):
        self.bounds_check.CASES = (self.case(edits=[
            ("pyclassinformer/mc_tree.py", 99999, "MAX_FOLDER_NAME = 240",
             "MAX_FOLDER_NAME = 200")]),)
        self.assertTrue(any("has no line 99999" in one
                            for one in self.complaints()), self.complaints())

    def test_a_file_that_is_not_there(self):
        self.bounds_check.CASES = (self.case(edits=[
            ("pyclassinformer/nothing.py", 1, "a", "b")]),)
        self.assertTrue(any("there is no pyclassinformer/nothing.py" in one
                            for one in self.complaints()), self.complaints())

    def test_a_literal_moved_to_itself(self):
        self.bounds_check.CASES = (self.case(edits=[
            ("pyclassinformer/mc_tree.py", 64, "MAX_FOLDER_NAME = 240",
             "MAX_FOLDER_NAME = 240")]),)
        self.assertTrue(any("is moved to itself" in one
                            for one in self.complaints()), self.complaints())

    def test_a_test_module_that_was_renamed(self):
        self.bounds_check.CASES = (self.case(modules=["test_gone"]),)
        self.assertTrue(any("there is no test module test_gone" in one
                            for one in self.complaints()), self.complaints())

    def test_a_row_that_expects_the_tests_not_to_notice_and_does_not_say_so(self):
        """The ``survives`` direction is the document's promise, not the case's."""
        assert "no test reads" not in self.cases[0].row
        self.bounds_check.CASES = (self.case(expect="survives"),)
        self.assertTrue(any("the row does not say" in one
                            for one in self.complaints()), self.complaints())

    def test_a_row_of_five_that_no_case_moves(self):
        self.bounds_check.CASES = self.cases[1:]
        self.assertTrue(any("§5 row with no mutation" in one
                            for one in self.complaints()), self.complaints())

    def test_an_edge_that_is_neither_killed_nor_the_same(self):
        first = self.edges[0]
        broken = self.bounds_check.Case(first.row, first.title, list(first.edits),
                                        list(first.modules), expect="maybe")
        self.bounds_check.EDGES = (broken,)
        self.assertTrue(any("an edge is either killed or provably the same" in one
                            for one in self.complaints()), self.complaints())

    def test_an_edge_that_changes_nothing_has_to_say_why(self):
        first = self.edges[0]
        quiet = self.bounds_check.Case(first.row, first.title, list(first.edits),
                                       list(first.modules), expect="same")
        self.bounds_check.EDGES = (quiet,)
        self.assertTrue(any("has to say why" in one
                            for one in self.complaints()), self.complaints())

    def test_a_case_prints_itself_by_its_title(self):
        """A failing `Case` in a test's output names the row it is about."""
        self.assertEqual("<Case MAX_FOLDER_NAME 240>", repr(self.cases[0]))

    def test_the_command_refuses_a_folder_that_is_not_the_repository(self):
        directory = tempfile.mkdtemp(prefix="bounds_wrong_")
        self.addCleanup(shutil.rmtree, directory, True)
        code, text = run(self.bounds_check.main, ["check", "--root", directory])
        self.assertEqual(2, code, text)
        self.assertIn("is not the repository root", text)


class TheCommandsNoTestRan(unittest.TestCase):
    """Two commands of the gates that nothing had ever run (round 257).

    ``census.py walk`` prints the census as a table -- every literal with the
    role its syntax gives it -- and ``inventory_check.py lists`` prints the four
    lists of what is not known yet as four lines.  Both were written, documented
    and never executed by the suite or by CI: a command that nobody runs is a
    command that is broken the day a reader needs it, and only then.
    """

    def test_the_census_walks_and_prints_its_roles(self):
        import census
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = census.main(["walk", "--root", REPO])
        text = out.getvalue()
        self.assertEqual(0, code, text)
        self.assertIn("integer literals other than 0 and 1", text)
        self.assertIn("structural", text)
        self.assertIn("must be cited by a table", text)

    def test_the_four_lists_are_one_command(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = inventory_check.main(["lists", "--root", REPO])
        lines = out.getvalue().splitlines()
        self.assertEqual(0, code, "\n".join(lines))
        self.assertEqual(5, len(lines), lines)
        for index, tag in enumerate(("§1 not implemented", "§5 hard-coded",
                                     "§6 doubtful", "§13 unknown", "citations:")):
            self.assertTrue(lines[index].startswith(tag), lines[index])


class TheMachineThatMovesTheNumber(unittest.TestCase):
    """``_run``: copy the tree, move one line, run the tests, answer (round 258).

    ``check`` reads the table and ``sites``/``edges`` are run by hand; between
    them sits the only part of the file that touches a real test suite --
    ``_run`` -- and nothing had run it.  A gate whose machine always answers
    "killed" is a gate every mutation passes: it would print 25 of 25 and be
    wrong about all of them, so the survives direction matters as much as the
    killed one, and so does the copy: an edit that leaks into the tree under
    test would be written back, once per case.
    """

    def setUp(self):
        self.directory = tempfile.mkdtemp(prefix="bounds_tree_")
        self.addCleanup(shutil.rmtree, self.directory, True)
        self.root = os.path.join(self.directory, "tree")
        os.makedirs(os.path.join(self.root, "pyclassinformer"))
        os.makedirs(os.path.join(self.root, "tests"))
        self.write("pyclassinformer/sample.py",
                   'LIMIT = 240\nNAME = "sample"\n\n\ndef clamp(n):\n'
                   "    return min(n, LIMIT)\n")
        self.write("tests/test_sample.py",
                   "import os\nimport sys\nimport unittest\n\n"
                   "sys.path.insert(0, os.path.dirname(os.path.dirname(\n"
                   "    os.path.abspath(__file__))))\n\n"
                   "from pyclassinformer import sample\n\n\n"
                   "class TestSample(unittest.TestCase):\n"
                   "    def test_the_limit(self):\n"
                   "        self.assertEqual(240, sample.LIMIT)\n")

    def write(self, relative, text):
        with open(os.path.join(self.root, relative), "w",
                  encoding="utf-8") as handle:
            handle.write(text)

    def read(self, relative):
        with open(os.path.join(self.root, relative), encoding="utf-8") as handle:
            return handle.read()

    def case(self, edits, expect="killed", title="the limit"):
        return bounds_check.Case("`LIMIT`", title, edits, ["test_sample"],
                                 expect=expect)

    def test_a_mutation_a_test_notices_is_killed(self):
        actual, failed = bounds_check._run(self.root, self.case([
            ("pyclassinformer/sample.py", 1, "LIMIT = 240", "LIMIT = 200")]))
        self.assertEqual("killed", actual)
        self.assertIn("FAIL:", failed[0])

    def test_a_mutation_no_test_notices_survives(self):
        """The direction that turns a gate into a rubber stamp."""
        actual, failed = bounds_check._run(self.root, self.case([
            ("pyclassinformer/sample.py", 2, 'NAME = "sample"', 'NAME = "other"')]))
        self.assertEqual("survives", actual)
        self.assertEqual([], failed)

    def test_the_mutation_is_in_a_copy_and_not_in_the_tree(self):
        bounds_check._run(self.root, self.case([
            ("pyclassinformer/sample.py", 1, "LIMIT = 240", "LIMIT = 200")]))
        self.assertIn("LIMIT = 240", self.read("pyclassinformer/sample.py"))

    def test_a_case_that_never_finishes_is_hung_and_not_killed(self):
        """A mutant that loops is not a test that noticed it -- and a walk with
        no limit on the child process waits for it forever, in silence."""
        saved = bounds_check.TIMEOUT
        bounds_check.TIMEOUT = 0.5
        self.addCleanup(setattr, bounds_check, "TIMEOUT", saved)
        self.write("tests/test_sleep.py",
                   "import time\nimport unittest\n\n\n"
                   "class TestSleep(unittest.TestCase):\n"
                   "    def test_it_waits(self):\n"
                   "        time.sleep(30)\n")
        actual, failed = bounds_check._run(self.root, bounds_check.Case(
            "`LIMIT`", "the limit", [("pyclassinformer/sample.py", 1,
                                      "LIMIT = 240", "LIMIT = 200")],
            ["test_sleep"]))
        self.assertEqual("hung", actual)
        self.assertIn("did not finish in 0 seconds", failed[0])

    def test_the_purge_walks_into_the_folders(self):
        """A stale .pyc of the same size is an edit nobody sees."""
        cached = os.path.join(self.root, "pyclassinformer", "__pycache__")
        os.makedirs(cached)
        with open(os.path.join(cached, "sample.cpython-312.pyc"), "w",
                  encoding="utf-8") as handle:
            handle.write("stale")
        bounds_check._purge(self.root)
        self.assertFalse(os.path.exists(cached))
        self.assertTrue(os.path.exists(
            os.path.join(self.root, "pyclassinformer", "sample.py")))


class TheCommandsThatMoveIt(unittest.TestCase):
    """``run``, ``edges`` and ``sites``: what they print, and what they exit.

    The machine is stubbed here -- each case would otherwise be a copy of this
    checkout and a real suite run -- so what is under test is the reporting:
    the three words a table's row can be, the count of the ones that agree, the
    line that names the row a disagreement belongs to, and ``--only``.
    """

    def setUp(self):
        self.cases, self.edges = bounds_check.CASES, bounds_check.EDGES
        self.problems, self.machine = bounds_check.problems, bounds_check._run

    def tearDown(self):
        bounds_check.CASES, bounds_check.EDGES = self.cases, self.edges
        bounds_check.problems, bounds_check._run = self.problems, self.machine

    def case(self, expect="killed", title="the limit", why="a test reads it",
             edits=(("pyclassinformer/sample.py", 1, "LIMIT = 240",
                     "LIMIT = 200"),)):
        return bounds_check.Case("`LIMIT`", title, list(edits), ["test_sample"],
                                 expect=expect, why=why)

    def command(self, argv, answers):
        """``(exit code, what it printed)`` with the machine answering ``answers``."""
        bounds_check.problems = lambda root=None: []
        left = list(answers)
        bounds_check._run = lambda root, case: left.pop(0)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            value = bounds_check.main(argv + ["--root", REPO])
        return value, out.getvalue()

    def test_a_killed_case_agrees_and_the_line_names_its_test(self):
        bounds_check.CASES = (self.case(),)
        value, out = self.command(["run"], [("killed", ["FAIL: test_the_limit"])])
        self.assertEqual(0, value, out)
        self.assertIn("the limit", out)
        self.assertIn("    FAIL: test_the_limit", out)
        self.assertIn("1 of 1 agree with their row", out)

    def test_a_case_that_survives_names_the_row_it_disagrees_with(self):
        bounds_check.CASES = (self.case(),)
        value, out = self.command(["run"], [("survives", [])])
        self.assertEqual(1, value, out)
        self.assertIn("the row says killed -- a test reads it", out)
        self.assertIn("0 of 1 agree with their row", out)

    def test_an_edge_that_changes_nothing_prints_its_reason(self):
        bounds_check.EDGES = (self.case(expect="same", why="the same byte"),)
        value, out = self.command(["edges"], [("survives", [])])
        self.assertEqual(0, value, out)
        self.assertIn("-- the same byte", out)
        self.assertIn("1 of 1 agree with their row", out)

    def test_an_edge_a_test_kills_is_a_disagreement(self):
        bounds_check.EDGES = (self.case(expect="same", why="the same byte"),)
        value, out = self.command(["edges"], [("killed", ["FAIL: x"])])
        self.assertEqual(1, value, out)
        self.assertIn("the row says the same -- the same byte", out)

    def test_a_hung_case_is_a_disagreement_and_names_its_own_reason(self):
        bounds_check.CASES = (self.case(),)
        value, out = self.command(["run"], [("hung", ["the tests did not finish "
                                                      "in 1800 seconds"])])
        self.assertEqual(1, value, out)
        self.assertIn("hung", out)
        self.assertIn("the row says killed", out)
        self.assertIn("0 of 1 agree with their row", out)

    def test_only_runs_the_cases_whose_title_holds_it(self):
        bounds_check.CASES = (self.case(), self.case(title="another one"))
        value, out = self.command(["run", "--only", "limit"], [("killed", [])])
        self.assertEqual(0, value, out)
        self.assertIn("1 of 1 agree with their row", out)
        self.assertNotIn("another one", out)

    def test_sites_moves_one_edit_at_a_time_and_counts_the_ones_nobody_sees(self):
        """A row with two sites is two claims; the first to break hides the rest."""
        bounds_check.CASES = (self.case(edits=(
            ("pyclassinformer/sample.py", 1, "LIMIT = 240", "LIMIT = 200"),
            ("pyclassinformer/sample.py", 2, 'NAME = "sample"',
             'NAME = "other"'))),)
        value, out = self.command(["sites"], [("killed", ["FAIL: a"]),
                                              ("survives", [])])
        self.assertEqual(1, value, out)
        self.assertIn("2 sites of multi-site rows, 1 a test sees", out)

    def test_a_single_site_row_is_not_a_site_to_move(self):
        bounds_check.CASES = (self.case(),)
        value, out = self.command(["sites"], [])
        self.assertEqual(0, value, out)
        self.assertIn("0 sites of multi-site rows, 0 a test sees", out)


class TheCommandsTheWorkflowRuns(unittest.TestCase):
    """The nine commands of the workflow, run as the workflow runs them.

    Round 214's class above runs the tools as programs to reach their option
    parsers; this one runs each step of ``.github/workflows/tests.yml``, because
    that is the path a green or a red build actually takes.

    Six of the eight gates had one statement nothing in the suite ran, and it was
    the same statement in all six: ``sys.exit(main())`` -- the line that turns a
    ``main()`` into a program.  The suite called ``main()`` directly, so nothing
    proved the other side of that call: the interpreter's own path, the exit
    status a shell and a workflow read, and the output as a file rather than a
    string (round 262).

    Each command below is the one its own step in ``.github/workflows/tests.yml``
    runs, with a bound on it (round 261's rule) -- and one of them is red on
    purpose, because a program that cannot say no is not a gate either way.
    """

    #: ``(the script, its arguments, a line its output must hold, the status)``
    COMMANDS = (
        ("tables_check.py", ["check"],
         "0 tables with no header", 0),
        ("whitespace_check.py", ["check"],
         "0 files that do not end with one newline", 0),
        ("encoding_check.py", ["check"],
         "0 leaving it to the machine", 0),
        ("timeout_check.py", ["check"],
         "0 shell calls no bound can reach", 0),
        ("bounds_check.py", ["check"],
         "25 numbers and 13 edges moved", 0),
        ("rows_check.py", ["check"],
         "0 complaints", 0),
        ("sentences.py", ["--check"],
         "the six numbers of its sentence are the walk's", 0),
        ("inventory_check.py", ["lists"],
         "§1 not implemented", 0),
        ("census.py", ["walk"],
         "integer literals other than 0 and 1", 0),
    )

    def run_tool(self, name, arguments, root=None):
        """``(exit status, everything the program printed)``."""
        command = [sys.executable, os.path.join(REPO, "tools", name)] + arguments
        if root:
            command.extend(["--root", root])
        done = subprocess.run(command, cwd=REPO, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, universal_newlines=True,
                              timeout=600)
        return done.returncode, done.stdout

    def test_the_nine_commands_of_the_workflow_are_green_as_programs(self):
        for name, arguments, fragment, wanted in self.COMMANDS:
            code, text = self.run_tool(name, arguments)
            self.assertEqual(wanted, code, name + "\n" + text[-800:])
            self.assertIn(fragment, text, name)

    def test_a_gate_that_should_be_red_is_red_as_a_program(self):
        """The status a workflow reads is the one the program printed."""
        root = tempfile.mkdtemp(prefix="program-red-")
        self.addCleanup(shutil.rmtree, root, True)
        with open(os.path.join(root, "sample.py"), "w", encoding="utf-8") as handle:
            handle.write("LIMIT = 240 ")
        code, text = self.run_tool("whitespace_check.py", ["check"], root)
        self.assertEqual(1, code, text[-800:])
        self.assertIn("sample" + ".py:1 ends in 1 space", text)


if __name__ == "__main__":
    unittest.main()
