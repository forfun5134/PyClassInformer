"""A child process nobody waits for, held to naming its bound (round 261).

The suite takes about three minutes and the mutation walk spawns it once per
case.  A child process that never ends looks like nothing at all from outside:
CI sits there until its own limit, and the walk sits there too -- and "the test
did not notice the mutation" and "the test is still running" are opposite facts,
so the answer it would have printed is the one a gate may never guess.

Each rule is asked here on a stand-in module, one call per test: a spawn with no
`timeout=`, a spawn with one, `Popen` in the same shape, the two calls no bound
can reach (`os.system`, `os.popen`), and one that waits for a person.  The last
two tests ask the same of this checkout, where round 261 found the walk's own
spawn unbounded and one `git` call in `test_hygiene.py` in the same shape.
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

import timeout_check                                     # noqa: E402


class Stand(unittest.TestCase):
    """A throwaway tree with one module in it, written per test."""

    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="timeout-")
        self.addCleanup(shutil.rmtree, self.root, True)

    def write(self, text):
        with open(os.path.join(self.root, "sample.py"), "w",
                  encoding="utf-8") as handle:
            handle.write(text)

    def check(self):
        """``(exit code, everything it printed)`` for the stand-in tree."""
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            value = timeout_check.check(self.root)
        return value, out.getvalue()


class TestTheCallsThatCanWait(Stand):
    """One call per test: the three ways to say the same thing."""

    def test_a_tree_whose_spawns_are_bounded_is_quiet(self):
        self.write('import subprocess\n'
                   'subprocess.run(["git", "status"], timeout=60)\n')
        value, out = self.check()
        self.assertEqual(0, value, out)
        self.assertIn("timeout: 1 python files, 1 subprocess calls, 1 of them "
                      "bounded, 0 shell calls no bound can reach, 0 calls that "
                      "would wait for a person", out)

    def test_a_spawn_with_no_timeout_is_red(self):
        self.write('import subprocess\nsubprocess.run(["git", "status"])\n')
        value, out = self.check()
        self.assertEqual(1, value, out)
        self.assertIn("sample" + ".py:2 spawns a process with no timeout: "
                      "subprocess.run()", out)

    def test_popen_is_the_same_rule(self):
        """A spawn that is started and not waited for at all."""
        self.write('import subprocess\n'
                   'subprocess.Popen(["make"], stdout=subprocess.PIPE)\n')
        value, out = self.check()
        self.assertEqual(1, value, out)
        self.assertIn("subprocess.Popen()", out)

    def test_a_shell_is_refused_because_no_bound_can_reach_it(self):
        self.write('import os\nos.system("git status")\n')
        value, out = self.check()
        self.assertEqual(1, value, out)
        self.assertIn("sample" + ".py:2 calls os.system(), which no timeout can bound",
                      out)

    def test_popen_of_os_is_the_same_refusal(self):
        self.write('import os\nos.popen("git log").read()\n')
        value, out = self.check()
        self.assertEqual(1, value, out)
        self.assertIn("os.popen()", out)

    def test_a_call_that_waits_for_a_person_is_red(self):
        self.write('name = input("who?")\n')
        value, out = self.check()
        self.assertEqual(1, value, out)
        self.assertIn("sample" + ".py:1 waits for a person: input() has no answer in "
                      "a build", out)


class TestThisCheckout(unittest.TestCase):
    """The real tree, and the command that says so in CI."""

    def test_every_spawn_of_this_tree_names_its_bound(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            value = timeout_check.check(REPO)
        text = out.getvalue()
        self.assertEqual(0, value, text)
        self.assertIn("0 shell calls no bound can reach, 0 calls that would "
                      "wait for a person", text)

    def test_the_command_exits_one_on_a_tree_that_does_not(self):
        root = tempfile.mkdtemp(prefix="timeout-red-")
        self.addCleanup(shutil.rmtree, root, True)
        with open(os.path.join(root, "sample.py"), "w", encoding="utf-8") as handle:
            handle.write('import subprocess\nsubprocess.call(["sleep", "10"])\n')
        printed = io.StringIO()
        with contextlib.redirect_stdout(printed):
            value = timeout_check.main(["check", "--root", root])
        self.assertEqual(1, value, printed.getvalue())
        self.assertIn("subprocess.call()", printed.getvalue())


if __name__ == "__main__":
    unittest.main()
