"""The workflows in ``.github/workflows/``, which nothing in the repository read.

Round 187 asked what runs the gates.  Nothing did: the suite of 1724 tests and
the four tools were commands a person typed, and the only workflow the
repository had was ``codespell.yml``, whose ignore list had been wrong for
several rounds until round 182 read it by hand.  A workflow is a file that says
what will run on the next push, and a command in it that names a script which is
not there fails *after* the push -- or, worse, a gate silently left out of the
list is a gate that never runs again.

The file is read as text, not as YAML: the job carries no third-party package,
so this module has no YAML reader, and the shapes it needs (``run:`` lines, the
action list, the ignore list) are regular expressions over the lines.
"""

import contextlib
import io
import os
import re
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
WORKFLOWS = os.path.join(ROOT, ".github", "workflows")

#: The offline gates, and the command of each.  ``sdk_check.py`` is not here on
#: purpose: it needs a checkout of the SDK (30 MB, not vendored), and the
#: documentation says the hand run is where it happens.
GATES = ("tests/run_tests.py",
         "tools/inventory_check.py check",
         "tools/rows_check.py check",
         "tools/sentences.py --check",
         "tools/inventory_check.py counts")

#: The three words IDA and this repository spell their own way (round 182).
IGNORED = "struc,ptd,referers"


def files():
    return sorted(name for name in os.listdir(WORKFLOWS)
                  if name.endswith((".yml", ".yaml")))


def read(name):
    with open(os.path.join(WORKFLOWS, name), encoding="utf-8") as handle:
        return handle.read()


def script_of(command):
    """The script a ``python3`` command runs, past its options (``-W ...``)."""
    for word in command.split()[1:]:
        if word.endswith(".py"):
            return word
    return ""


def commands(text):
    """Every ``run:`` command of a workflow, comments and blank lines dropped."""
    found = []
    for line in text.splitlines():
        if line.lstrip().startswith("#"):
            continue
        match = re.match(r"\s+run:\s*(\S.*)$", line)
        if match:
            found.append(match.group(1).strip())
    return found


class TestTheOrderOfTheSuite(unittest.TestCase):
    """``--shuffle``: the same tests in an order the file order does not give.

    Round 188 ran the suite in a shuffled order for the first time, and four
    tests failed: one read ``ida_kernwin.ACTIONS`` without registering the
    entries it looked for, two replaced a class attribute that a later
    ``ida_idaapi.require()`` reload replaced again, and one used the RTTI
    structures the test written before it happened to have registered.  The
    file order had hidden all four since they were written, so the order is a
    gate now -- and the seed is printed, so a red run can be reproduced.
    """

    def setUp(self):
        import run_tests
        self.run_tests = run_tests

    def test_the_same_seed_is_the_same_order(self):
        tests = list(range(50))
        self.assertEqual(self.run_tests.order(tests, 7),
                         self.run_tests.order(tests, 7))

    def test_another_seed_is_another_order(self):
        tests = list(range(50))
        self.assertNotEqual(self.run_tests.order(tests, 7),
                            self.run_tests.order(tests, 8))

    def test_the_order_keeps_every_test(self):
        tests = list(range(50))
        self.assertEqual(sorted(self.run_tests.order(tests, 7)), tests)

    def test_a_seed_that_is_not_a_number_is_a_sentence(self):
        """``--seed`` with nothing after it, or with a word, is exit 2.

        The four read-only tools answer a wrong argument with one sentence;
        this runner raised the ``IndexError`` of the line that reads the seed,
        which is the same defect in the one script the whole suite runs through
        (round 188).
        """
        for argv in (["--shuffle", "--seed"], ["--shuffle", "--seed", "seven"]):
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                status = self.run_tests.main(argv)
            self.assertEqual(2, status, argv)
            self.assertIn("run_tests.py: error:", err.getvalue())
            self.assertNotIn("Traceback", err.getvalue())

    def test_the_workflow_runs_the_suite_in_another_order(self):
        ran = [command for name in files() for command in commands(read(name))]
        self.assertIn("python3 tests/run_tests.py --shuffle", ran,
                      "no workflow runs the suite in another order")
        with open(os.path.join(ROOT, "tests", "run_tests.py"),
                  encoding="utf-8") as handle:
            text = handle.read()
        # the workflow names two options, and the runner has to have both
        self.assertIn('"--shuffle"', text)
        self.assertIn('"--seed"', text)


class TestTheWorkflowsAreFilesSomethingReads(unittest.TestCase):
    def test_every_workflow_has_a_name_and_a_trigger(self):
        self.assertTrue(files(), "the repository has no workflow at all")
        for name in files():
            text = read(name)
            self.assertRegex(text, r"(?m)^name: \S", name)
            self.assertRegex(text, r"(?m)^on: ", name)
            self.assertRegex(text, r"(?m)^jobs:\s*$", name)

    def test_every_command_names_a_script_that_is_there(self):
        for name in files():
            for command in commands(read(name)):
                words = command.split()
                self.assertEqual("python3", words[0],
                                 "%s runs %r, and the job has no other Python"
                                 % (name, command))
                script = script_of(command)
                self.assertTrue(os.path.isfile(os.path.join(ROOT, script)),
                                "%s runs %s, which is not in the repository"
                                % (name, script))

    def test_the_job_is_the_standard_library_and_nothing_else(self):
        """No ``pip``, no download, no ``curl``: the job must be reproducible."""
        for name in files():
            text = read(name)
            for command in commands(text):
                for word in ("pip", "curl", "wget", "git "):
                    self.assertNotIn(word, command,
                                     "%s downloads something in a gate" % name)

    def test_the_offline_gates_are_the_ones_the_repository_documents(self):
        """The list here is the list in the workflow, in the order it runs."""
        ran = [command for name in files() for command in commands(read(name))]
        ran = [command[len("python3 "):] for command in ran]
        for gate in GATES:
            self.assertIn(gate, ran, "no workflow runs `%s`" % gate)
        # ... and the suite is run once with the unclosed-file rule turned on
        self.assertIn("-W error::ResourceWarning tests/run_tests.py", ran)

    def test_the_sdk_comparison_is_not_claimed_as_done_here(self):
        for name in files():
            for command in commands(read(name)):
                self.assertNotIn("sdk_check.py", command,
                                 "%s runs the SDK comparison, which needs a "
                                 "checkout the job does not have" % name)

    def test_the_two_files_use_one_version_of_each_action(self):
        """``checkout@v3`` and ``checkout@v4`` in one repository is one to update.

        Round 187 found the same action at two versions -- the spelling job's
        ``checkout`` was the older one -- which is how a file stays behind a
        retirement of the runner it needs.
        """
        versions = {}
        for name in files():
            for action, version in re.findall(r"uses: *(\S+)@(\S+)", read(name)):
                versions.setdefault(action, set()).add(version)
        self.assertTrue(versions)
        for action, seen in versions.items():
            self.assertEqual(1, len(seen),
                             "%s is used at %s" % (action, ", ".join(sorted(seen))))

    def test_the_spelling_job_ignores_the_three_words_and_says_why(self):
        text = read("codespell.yml")
        self.assertIn(IGNORED, text)
        for word in IGNORED.split(","):
            self.assertIn(word, text.replace(IGNORED, ""),
                          "no comment says why `%s` is ignored" % word)
