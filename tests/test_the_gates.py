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


if __name__ == "__main__":
    unittest.main()
