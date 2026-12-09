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

import contextlib
import io
import os
import re
import shutil
import tempfile
import unittest

import inventory_check
import rows_check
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
                               (sdk_check.main, ["--sdk", ".", "nonsense"])):
            with self.assertRaises(SystemExit, msg=function.__module__) as raised:
                run(function, argv)
            self.assertEqual(2, raised.exception.code, function.__module__)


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
