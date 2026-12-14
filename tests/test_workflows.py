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

import ast
import contextlib
import glob
import io
import os
import re
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
WORKFLOWS = os.path.join(ROOT, ".github", "workflows")

#: The offline gates, and the command of each.  ``sdk_check.py`` is not among
#: them: it needs a checkout of the SDK (300 MB, not vendored).  Since round 229
#: it is a job of its own (``sdk/sdk.yml``), which fetches exactly the commit
#: the documentation names -- see ``TestTheSdkJob`` below.
GATES = ("tests/run_tests.py",
         "tools/inventory_check.py check",
         "tools/rows_check.py check",
         "tools/sentences.py --check",
         "tools/inventory_check.py counts")

#: the job that fetches the SDK, and the only one allowed to download anything
SDK_JOB = "sdk.yml"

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

    def test_a_failed_order_names_its_seed_where_the_log_ends(self):
        """The seed is printed before the run; a red log is read from the tail.

        Round 247 ran the three red runs of `tests.yml` down: the two that
        failed at *the suite in another order* reproduce at their commit, and
        what reproduces them is the seed -- `--shuffle --seed 0` fails in
        `test_port_file_checks` because a reload earlier in the order left the
        port file's alias naming the previous function, and the file order of
        the same tests passes.  The seed line already exists at the *start* of
        the output; this one puts it where the failure is.
        """

        class Result(object):
            def __init__(self, made_it):
                self.made_it = made_it

            def wasSuccessful(self):
                return self.made_it

        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertFalse(self.run_tests.say_the_order(0, Result(True)))
        self.assertEqual("", out.getvalue(), "a green run says nothing")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertTrue(self.run_tests.say_the_order(4, Result(False)))
        self.assertIn("this run was seed 4", out.getvalue())
        self.assertIn("--shuffle --seed 4", out.getvalue())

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


class TestTheSdkJob(unittest.TestCase):
    """The one job that downloads: the SDK, at the commit the document names.

    Round 229 found that the comparison had drifted -- two call sites, and the
    prose figure beside them -- because it was the one gate nobody ran.  The
    answer was not "run it by hand more often": it was a job, with the pin and
    the document held to each other here.
    """

    def setUp(self):
        self.text = read(SDK_JOB)

    def test_the_job_runs_the_whole_comparison(self):
        ran = commands(self.text)
        self.assertIn("python3 tools/sdk_check.py --sdk /tmp/ida-sdk/src all", ran)

    def test_the_only_remote_is_the_official_sdk(self):
        self.assertIn("https://github.com/HexRaysSA/ida-sdk", self.text)
        urls = re.findall(r"https://\S+", self.text)
        self.assertEqual(["https://github.com/HexRaysSA/ida-sdk"], urls)

    def test_the_commit_is_pinned_to_the_one_the_document_names(self):
        """A pin that moves without the document, or the document without the
        pin, is the same defect: two places saying which SDK this is."""
        pinned = re.search(r"IDA_SDK_COMMIT:\s*([0-9a-f]{40})", self.text)
        self.assertIsNotNone(pinned, "the job does not pin the commit")
        with open(os.path.join(ROOT, "docs", "ida-9.5-api-check.md"),
                  encoding="utf-8") as handle:
            doc = handle.read()
        named = re.search(r"`([0-9a-f]{7})`, 2026-", doc)
        self.assertIsNotNone(named, "the document no longer names a commit")
        self.assertTrue(pinned.group(1).startswith(named.group(1)),
                        "the job fetches %s and the document names %s"
                        % (pinned.group(1), named.group(1)))
        # and the fetch asks for that commit by name, not for a branch that
        # happens to point at it
        self.assertIn('fetch --quiet --depth 1 origin "$IDA_SDK_COMMIT"',
                      " ".join(commands(self.text)))
        self.assertNotIn("--branch", self.text)

    def test_the_fetch_is_shallow(self):
        self.assertIn("--depth 1", self.text)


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
                if name == SDK_JOB and not words[0].startswith("python3"):
                    # the one job that fetches the SDK: its shell steps are the
                    # fetch, and TestTheSdkJob holds them to one pinned commit
                    self.assertIn(words[0], ("git",), command)
                    continue
                self.assertEqual("python3", words[0],
                                 "%s runs %r, and the job has no other Python"
                                 % (name, command))
                script = script_of(command)
                self.assertTrue(os.path.isfile(os.path.join(ROOT, script)),
                                "%s runs %s, which is not in the repository"
                                % (name, script))

    def test_the_job_is_the_standard_library_and_nothing_else(self):
        """No ``pip``, no download, no ``curl``: the offline job must be reproducible.

        The SDK job is the exception, and it is exactly one exception: it fetches
        the SDK at a pinned commit and nothing else (``TestTheSdkJob``).
        """
        for name in files():
            if name == SDK_JOB:
                continue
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

    def test_the_sdk_comparison_is_a_job_of_its_own(self):
        """The offline job does not claim it; one job does it, from the SDK."""
        for name in files():
            for command in commands(read(name)):
                if name == SDK_JOB:
                    continue
                self.assertNotIn("sdk_check.py", command,
                                 "%s runs the SDK comparison, which belongs to "
                                 "the %s job" % (name, SDK_JOB))
        self.assertIn(SDK_JOB, files())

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

    def test_no_fixture_spells_a_word_where_a_byte_was_meant(self):
        """A byte fixture is a byte -- and the spelling job reads it anyway.

        ``codespell.yml`` reads every file of the tree, so a fixture written as a
        three-letter word around one non-UTF-8 byte is a spelling mistake to that
        job.  Three letters and one latin-1 byte, written in round 262 to test
        what a file that does not decode does, kept the job red for two rounds
        before anybody read its runs (round 264).  A bytes literal that is not
        UTF-8 and is not a picture's magic is asked here for its letters.
        """
        magics = (b"\x89PNG", b"\xff\xd8\xff", b"GIF8")
        found = []
        for path in sorted(glob.glob(os.path.join(ROOT, "tests", "*.py"))):
            with open(path, encoding="utf-8") as handle:
                source = handle.read()
            for node in ast.walk(ast.parse(source)):
                if not isinstance(node, ast.Constant) \
                        or not isinstance(node.value, bytes):
                    continue
                data = node.value
                if data.startswith(magics):
                    continue
                try:
                    data.decode("utf-8")
                    continue
                except UnicodeDecodeError:
                    pass
                for word in re.findall(rb"[A-Za-z]{3,}", data):
                    found.append((os.path.basename(path), node.lineno, word))
        self.assertEqual([], found,
                         "bytes that spell a word the spelling job reads: "
                         + repr(found))

    def test_the_spelling_job_ignores_the_three_words_and_says_why(self):
        text = read("codespell.yml")
        self.assertIn(IGNORED, text)
        for word in IGNORED.split(","):
            self.assertIn(word, text.replace(IGNORED, ""),
                          "no comment says why `%s` is ignored" % word)
