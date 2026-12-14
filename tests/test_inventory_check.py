"""The inventory walk (`tools/inventory_check.py`).

Round 163 wrote `docs/inventory.md` by walking the source four ways and
reading every hit.  Round 166 made three of the four a script, because a list
that only a round's author can reproduce is a list that goes stale in silence:
the table in §9 of that document is now written by

    python3 tools/inventory_check.py counts --update

and the checks below hold the walks themselves -- not the answers -- on a
throwaway tree, so a walk that stops seeing things fails here before it fails
the document.  The real tree and the real document are checked by
`TestThisRepository`.
"""

import contextlib
import io
import os
import shutil
import sys
import tempfile
import textwrap
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "tools"))

import inventory_check                                   # noqa: E402


class Walked(unittest.TestCase):
    """A throwaway checkout: a package, the plugin file, and the document."""

    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="inventory-")
        os.mkdir(os.path.join(self.root, "pyclassinformer"))
        os.mkdir(os.path.join(self.root, "docs"))
        self.write("docs/inventory.md", "")

    def tearDown(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def write(self, name, text):
        path = os.path.join(self.root, name)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(textwrap.dedent(text))
        return path

    def module(self, text, name="pyclassinformer/sample.py"):
        return self.write(name, text)

    def keys(self):
        return set(inventory_check.findings(self.root))

    def keys_of(self, kind):
        """The findings of one walk: every synthetic function is also unreached."""
        return {key for key in inventory_check.findings(self.root)
                if key[0] == kind}


class TestTheBodyWalk(Walked):

    def test_a_pass_body_is_a_finding(self):
        self.module("""\
            class chooser(object):
                def OnRefresh(self):
                    pass
            """)
        self.assertEqual({("bodies", "pyclassinformer/sample.py",
                           "chooser.OnRefresh")}, self.keys_of("bodies"))

    def test_a_docstring_and_a_pass_is_the_same_body(self):
        """A docstring is documentation, not an implementation."""
        self.module("""\
            def nothing():
                \"\"\"Says what it does, and does nothing.\"\"\"
                pass
            """)
        self.assertEqual({("bodies", "pyclassinformer/sample.py", "nothing")},
                         self.keys_of("bodies"))

    def test_a_constant_return_is_a_finding(self):
        self.module("""\
            def flags(self):
                return ""

            def bases(self):
                return []

            def ready(self):
                return True
            """)
        self.assertEqual({("bodies", "pyclassinformer/sample.py", "flags"),
                          ("bodies", "pyclassinformer/sample.py", "bases"),
                          ("bodies", "pyclassinformer/sample.py", "ready")},
                         self.keys_of("bodies"))

    def test_a_body_that_computes_something_is_not(self):
        self.module("""\
            def answer(self):
                return self.count + 1

            def says(self):
                print("hello")
            """)
        self.assertEqual(set(), self.keys_of("bodies"))

    def test_the_plugin_file_is_walked_too(self):
        self.write("pyclassinformer_plugin.py", """\
            def nothing():
                pass
            """)
        self.assertIn(("bodies", "pyclassinformer_plugin.py", "nothing"),
                      self.keys_of("bodies"))


class TestTheParameterWalk(Walked):

    def test_a_parameter_nobody_reads_is_a_finding(self):
        self.module("""\
            def activate(self, ctx):
                print("done")
            """)
        self.assertEqual({("parameters", "pyclassinformer/sample.py",
                           "activate", "ctx")}, self.keys_of("parameters"))

    def test_self_and_cls_are_not_parameters(self):
        self.module("""\
            class holder(object):
                @classmethod
                def make(cls):
                    return cls()
            """)
        self.assertEqual(set(), self.keys_of("parameters"))

    def test_a_parameter_that_is_only_stored_is_read(self):
        self.module("""\
            def keep(self, value):
                self.value = value
            """)
        self.assertEqual(set(), self.keys_of("parameters"))

    def test_a_parameter_of_the_plugin_file_is_a_finding(self):
        self.write("pyclassinformer_plugin.py", """\
            def run(self, arg):
                print("running")
            """)
        self.assertEqual({("parameters", "pyclassinformer_plugin.py", "run",
                           "arg")}, self.keys_of("parameters"))


class TestTheCommentWalk(Walked):

    def test_a_comment_that_admits_something_is_a_finding(self):
        self.module("""\
            def f():
                # XXX this is a guess
                return 1
            """)
        self.assertEqual({("comments", "pyclassinformer/sample.py",
                           "XXX this is a guess")}, self.keys_of("comments"))

    def test_a_docstring_is_not_a_comment(self):
        """The documentation says things like "not a guess" all the time."""
        self.module("""\
            def f():
                \"\"\"Not a guess: the SDK says so, and no workaround here.\"\"\"
                return 1
            """)
        self.assertEqual(set(), self.keys_of("comments"))

    def test_a_comment_about_something_else_is_not_a_finding(self):
        """A comment that states a fact is not an admission."""
        self.module("""\
            def f():
                # the name is held by a copy of the plugin that a reload left
                return 1
            """)
        self.assertEqual(set(), self.keys_of("comments"))

    def test_the_words_an_admission_is_made_with_are_found(self):
        self.module("""\
            def f():
                # TODO one
                # FIXME two
                # HACK three
                # XXX four
                # probably five
                # may be six
                # workaround seven
                # untested eight
                # a guess nine
                return 1
            """)
        self.assertEqual(9, len(self.keys_of("comments")))


class TestTheLiteralWalk(Walked):

    def test_an_integer_default_is_a_bound(self):
        self.module("""\
            def read(addr, max_len=8192):
                return addr[:max_len]
            """)
        self.assertEqual({("literals", "pyclassinformer/sample.py", "read",
                           "argument max_len")}, self.keys_of("literals"))

    def test_none_off_and_on_are_not_bounds(self):
        self.module("""\
            def f(icon=-1, modal=0, first=1):
                return icon, modal, first
            """)
        self.assertEqual(set(), self.keys_of("literals"))

    def test_a_colour_default_is_not_a_bound(self):
        self.module("""\
            def show(libcolor=0xffffffe9, defcolor=0xffffffff):
                return libcolor, defcolor
            """)
        self.assertEqual(set(), self.keys_of("literals"))

    def test_a_default_that_is_not_a_number_is_not_a_bound(self):
        self.module("""\
            def f(title=None, data="", on_done=False):
                return title, data, on_done
            """)
        self.assertEqual(set(), self.keys_of("literals"))


class TestTheStringWalk(Walked):

    def test_a_word_compared_twice_is_a_finding(self):
        self.module("""\
            def state():
                return "lib"

            def says(value):
                return "yes" if value == "lib" else "no"

            def says_again(value):
                return "yes" if value == "lib" else "no"
            """)
        self.assertEqual({("strings", "pyclassinformer/sample.py", "'lib'")},
                         self.keys_of("strings"))

    def test_a_word_compared_once_is_not(self):
        self.module("""\
            def says(value):
                return "yes" if value == "lib" else "no"
            """)
        self.assertEqual(set(), self.keys_of("strings"))

    def test_an_empty_string_and_the_main_guard_are_not_words(self):
        self.module("""\
            def f(value):
                return value == ""

            def g(value):
                return value == "__main__"
            """)
        self.assertEqual(set(), self.keys_of("strings"))


class TestTheReachWalk(Walked):
    """The call graph: what is defined and read by no line of the package."""

    def test_a_function_nobody_calls_is_a_finding(self):
        self.module("""\
            def unused():
                return 1
            """)
        self.assertEqual({("reach", "pyclassinformer/sample.py", "unused")},
                         self.keys_of("reach"))

    def test_a_function_called_by_name_is_not(self):
        """The caller is unreached and the callee is not: the point is the name."""
        self.module("""\
            def used():
                return 1

            def caller():
                return used()
            """)
        found = self.keys_of("reach")
        self.assertIn(("reach", "pyclassinformer/sample.py", "caller"), found)
        self.assertNotIn(("reach", "pyclassinformer/sample.py", "used"), found)

    def test_a_method_called_as_an_attribute_is_not(self):
        self.module("""\
            class hook(object):
                def ready_to_run(self):
                    return 1

            def caller(hook):
                return hook.ready_to_run()
            """)
        self.assertNotIn(("reach", "pyclassinformer/sample.py",
                          "hook.ready_to_run"), self.keys_of("reach"))

    def test_a_callback_no_line_calls_is_a_finding(self):
        """A method IDA calls by name looks exactly like dead code."""
        self.module("""\
            class chooser(object):
                def OnGetSize(self):
                    return 0
            """)
        self.assertIn(("reach", "pyclassinformer/sample.py",
                       "chooser.OnGetSize"), self.keys_of("reach"))


class TestTheAnswers(Walked):
    """check(): every finding accounted for, and every reason a sentence."""

    def mark(self, text):
        path = os.path.join(self.root, "docs", "inventory.md")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)

    def quiet(self, call):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            value = call()
        return value, out.getvalue()

    def setUp(self):
        Walked.setUp(self)
        self.saved = inventory_check.ACCOUNTED, inventory_check.FIXED
        inventory_check.ACCOUNTED = {}
        inventory_check.FIXED = ()
        self.mark(inventory_check.BEGIN + inventory_check.END)

    def tearDown(self):
        inventory_check.ACCOUNTED, inventory_check.FIXED = self.saved
        Walked.tearDown(self)

    def test_a_finding_with_no_answer_fails(self):
        self.module("""\
            def nothing():
                pass
            """)
        value, out = self.quiet(lambda: inventory_check.check(self.root, duplicates=False))
        self.assertEqual(1, value)
        self.assertIn("not on the list", out)

    def test_an_answer_whose_finding_is_gone_fails(self):
        inventory_check.ACCOUNTED = {
            ("bodies", "pyclassinformer/sample.py", "gone"):
                "This sentence is long enough to be a sentence, and it ends.",
        }
        value, out = self.quiet(lambda: inventory_check.check(self.root, duplicates=False))
        self.assertEqual(1, value)
        self.assertIn("stale", out)

    def test_a_reason_shorter_than_a_sentence_fails(self):
        self.module("""\
            def nothing():
                pass
            """)
        inventory_check.ACCOUNTED = {
            ("bodies", "pyclassinformer/sample.py", "nothing"): "fine.",
        }
        value, out = self.quiet(lambda: inventory_check.check(self.root, duplicates=False))
        self.assertEqual(1, value)
        self.assertIn("not a sentence", out)

    def test_a_reason_that_does_not_end_a_sentence_fails(self):
        self.module("""\
            def nothing():
                pass
            """)
        inventory_check.ACCOUNTED = {
            ("bodies", "pyclassinformer/sample.py", "nothing"):
                "A sentence long enough, and it never ends",
        }
        value, _out = self.quiet(lambda: inventory_check.check(self.root, duplicates=False))
        self.assertEqual(1, value)

    def test_a_removal_the_document_does_not_name_fails(self):
        inventory_check.FIXED = (
            ("pyclassinformer/sample.py", "run(icon)", "never read"),)
        value, out = self.quiet(lambda: inventory_check.check(self.root, duplicates=False))
        self.assertEqual(1, value)
        self.assertIn("run(icon)", out)

    def test_an_answer_in_place_is_clean(self):
        self.module("""\
            def nothing():
                pass
            """)
        inventory_check.ACCOUNTED = {
            ("bodies", "pyclassinformer/sample.py", "nothing"):
                "The API documents an empty body for it, so nothing is right.",
            ("reach", "pyclassinformer/sample.py", "nothing"):
                "Nothing calls it in this snippet, and that is the whole point "
                "of the example.",
        }
        value, out = self.quiet(lambda: inventory_check.check(self.root, duplicates=False))
        self.assertEqual(0, value, out)


class TestTheBlock(Walked):
    """counts(): the table in §9 is written by the script, and compared."""

    def mark(self, text):
        path = os.path.join(self.root, "docs", "inventory.md")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)

    def quiet(self, call):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            value = call()
        return value, out.getvalue()

    def setUp(self):
        Walked.setUp(self)
        self.saved = inventory_check.ACCOUNTED
        inventory_check.ACCOUNTED = {}

    def tearDown(self):
        inventory_check.ACCOUNTED = self.saved
        Walked.tearDown(self)

    def test_a_document_without_the_block_fails(self):
        value, out = self.quiet(
            lambda: inventory_check.counts(self.root))
        self.assertEqual(1, value)
        self.assertIn("no `inventory_check` block", out)

    def test_an_empty_block_is_stale_until_it_is_written(self):
        self.module("""\
            def nothing():
                pass
            """)
        inventory_check.ACCOUNTED = {
            ("bodies", "pyclassinformer/sample.py", "nothing"):
                "The API documents an empty body for it, so nothing is right.",
        }
        self.mark(inventory_check.BEGIN + inventory_check.END)
        value, out = self.quiet(lambda: inventory_check.counts(self.root))
        self.assertEqual(1, value)
        self.assertIn("stale", out)

    def test_a_finding_with_no_answer_is_a_row_and_not_a_crash(self):
        """`counts` must be able to write the table of an unanswered finding."""
        self.module("""\
            def nothing():
                pass
            """)
        self.mark(inventory_check.BEGIN + inventory_check.END)
        value, _out = self.quiet(
            lambda: inventory_check.counts(self.root, update=True))
        self.assertEqual(0, value)
        with open(os.path.join(self.root, "docs", "inventory.md"),
                  encoding="utf-8") as handle:
            text = handle.read()
        self.assertIn("no answer yet", text)
        self.assertIn("bodies: 1 findings, 0 on the list, 1 unaccounted", text)

    def test_update_writes_the_tables_and_the_counts(self):
        self.module("""\
            def nothing():
                pass
            """)
        inventory_check.ACCOUNTED = {
            ("bodies", "pyclassinformer/sample.py", "nothing"):
                "The API documents an empty body for it, so nothing is right.",
        }
        self.mark(inventory_check.BEGIN + inventory_check.END)
        value, _out = self.quiet(
            lambda: inventory_check.counts(self.root, update=True))
        self.assertEqual(0, value)
        with open(os.path.join(self.root, "docs", "inventory.md"),
                  encoding="utf-8") as handle:
            text = handle.read()
        self.assertIn("### 9.1 The bodies that do nothing", text)
        # the "where" column is a line of the file the tests walked, and a
        # citation of the SDK this test is not making
        self.assertIn("| ``nothing`` |", text)
        self.assertIn("| The API documents an empty body for it, so nothing is "
                      "right. |", text)
        self.assertIn("bodies: 1 findings, 1 on the list, 0 unaccounted", text)
        value, _out = self.quiet(lambda: inventory_check.counts(self.root))
        self.assertEqual(0, value)


class TestTheMissedStatements(Walked):
    """missed(): §12 lists every statement no run executed.

    §7 counted them since round 163 (69 of them) and no list named one: the
    number held a line that was dead and a line that was a test nobody wrote,
    and §10 said the same sentence about both.  The command reads the coverage
    JSON and the syntax tree and names each with its function (round 219).
    """

    def setUp(self):
        """The fixture's line needs a word, or the command refuses the table."""
        super(TestTheMissedStatements, self).setUp()
        self.saved = dict(inventory_check.MISSED_SHAPES)
        inventory_check.MISSED_SHAPES[("sample", "f")] = (
            "input", "the line the fixture of this class does not execute")
        self.addCleanup(self.restore_shapes)

    def restore_shapes(self):
        inventory_check.MISSED_SHAPES.clear()
        inventory_check.MISSED_SHAPES.update(self.saved)

    def quiet(self, call):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            value = call()
        return value, out.getvalue()

    def coverage(self, sample):
        import json
        path = os.path.join(self.root, "cov.json")
        with open(path, "w", encoding="utf-8") as handle:
            json.dump({"files": sample, "totals": {}}, handle)
        return path

    def sample(self, **entry):
        data = {"executed_lines": [], "missing_lines": [], "missing_branches": []}
        data.update(entry)
        return {os.path.join(self.root, "pyclassinformer", "sample.py"): data}

    def test_every_missed_statement_is_named_with_its_function(self):
        self.module("def f(x):\n"
                    "    if x:\n"
                    "        return 1\n"
                    "    return 2\n")
        path = self.coverage(self.sample(executed_lines=[1, 2, 4],
                                         missing_lines=[3]))
        rows = inventory_check.missed_lines(self.root, path)
        self.assertEqual([("pyclassinformer/sample.py", 3, "f", "return 1")], rows)

    def test_the_table_holds_one_row_per_statement(self):
        self.module("def f(x):\n"
                    "    y = 1\n"
                    "    return y\n")
        path = self.coverage(self.sample(missing_lines=[2, 3]))
        table = inventory_check.render_missed(self.root, path)
        # the file name is split so the citation walk does not read a row here
        name = "sample" + ".py"
        self.assertIn("| `" + name + ":2` | `f` | `y = 1` |", table)
        self.assertIn("| `" + name + ":3` | `f` | `return y` |", table)
        self.assertIn("| **2** | | |", table)

    def test_a_pipe_in_the_statement_does_not_break_the_row(self):
        self.module("def f(x):\n"
                    "    return x or 0\n")
        path = self.coverage(self.sample(missing_lines=[2]))
        self.assertIn("return x or 0",
                      inventory_check.render_missed(self.root, path))
        self.module("def g(x):\n"
                    "    y = x if x else 0  # a | b\n"
                    "    return y\n")
        path = self.coverage(self.sample(missing_lines=[2]))
        table = inventory_check.render_missed(self.root, path)
        self.assertIn("a \\| b", table)

    def test_update_writes_the_table_and_then_agrees(self):
        self.module("def f(x):\n"
                    "    return 1\n")
        path = self.coverage(self.sample(missing_lines=[2]))
        self.write("docs/inventory.md",
                   inventory_check.MISSED_BEGIN + inventory_check.MISSED_END)
        value, out = self.quiet(
            lambda: inventory_check.missed(self.root, path, update=True))
        self.assertEqual(0, value)
        self.assertIn("rewrote the block", out)
        value, out = self.quiet(
            lambda: inventory_check.missed(self.root, path))
        self.assertEqual(0, value)
        self.assertIn("is this run", out)

    def test_a_table_that_disagrees_is_stale(self):
        self.module("def f(x):\n"
                    "    return 1\n")
        path = self.coverage(self.sample(missing_lines=[2]))
        self.write("docs/inventory.md",
                   inventory_check.MISSED_BEGIN + "\n| old | | |\n"
                   + inventory_check.MISSED_END)
        value, out = self.quiet(
            lambda: inventory_check.missed(self.root, path))
        self.assertEqual(1, value)
        self.assertIn("stale", out)

    def test_a_covered_statement_leaves_the_table(self):
        """The table moves with the run: 60 lines today, and not 69."""
        self.module("def f(x):\n"
                    "    return 1\n"
                    "def g(x):\n"
                    "    return 2\n")
        path = self.coverage(self.sample(missing_lines=[2, 4]))
        self.assertEqual(2, len(inventory_check.missed_lines(self.root, path)))
        path = self.coverage(self.sample(missing_lines=[4]))
        self.assertEqual(1, len(inventory_check.missed_lines(self.root, path)))

    def test_the_command_needs_a_coverage_file(self):
        errors = io.StringIO()
        with contextlib.redirect_stderr(errors):
            self.assertEqual(2, inventory_check.missed(self.root, None))
            self.assertEqual(2, inventory_check.missed(
                self.root, os.path.join(self.root, "nothing.json")))
        self.assertIn("needs --coverage", errors.getvalue())
        self.assertIn("is not there", errors.getvalue())

    def test_the_command_is_reachable_from_the_workflow_style_call(self):
        self.module("def f(x):\n"
                    "    return 1\n")
        path = self.coverage(self.sample(missing_lines=[2]))
        self.write("docs/inventory.md",
                   inventory_check.MISSED_BEGIN + inventory_check.MISSED_END)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            value = inventory_check.main(["missed", "--root", self.root,
                                          "--coverage", path, "--update"])
        self.assertEqual(0, value)
        self.assertIn("rewrote the block", out.getvalue())


class TestTheShapesOfTheMissedStatements(Walked):
    """``MISSED_SHAPES``: every unexecuted statement says why it is.

    Round 219 named the 60 (then) statements; a name is not a reason.  Round 220
    gives each a word -- a refusal of IDA's the double cannot make, an input the
    corpus does not contain, a guard of a script, or a second look at what the
    caller already checked -- and the command refuses both a line with no word
    and a word with no line.
    """

    def quiet(self, call):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            value = call()
        return value, out.getvalue()

    def coverage(self, sample):
        import json
        path = os.path.join(self.root, "cov.json")
        with open(path, "w", encoding="utf-8") as handle:
            json.dump({"files": sample, "totals": {}}, handle)
        return path

    def sample(self, **entry):
        data = {"executed_lines": [], "missing_lines": [], "missing_branches": []}
        data.update(entry)
        return {os.path.join(self.root, "pyclassinformer", "sample.py"): data}

    def block(self):
        return (inventory_check.MISSED_BEGIN + "\n"
                + inventory_check.render_missed(self.root, self.cover) + "\n"
                + inventory_check.MISSED_END)

    def setUp(self):
        super(TestTheShapesOfTheMissedStatements, self).setUp()
        self.module("def f(x):\n"
                    "    return 1\n")
        self.cover = self.coverage(self.sample(missing_lines=[2]))
        self.saved = dict(inventory_check.MISSED_SHAPES)
        self.addCleanup(self.restore_shapes)

    def restore_shapes(self):
        inventory_check.MISSED_SHAPES.clear()
        inventory_check.MISSED_SHAPES.update(self.saved)

    def test_a_line_with_no_shape_is_refused(self):
        inventory_check.MISSED_SHAPES.clear()
        self.write("docs/inventory.md", self.block())
        value, out = self.quiet(
            lambda: inventory_check.missed(self.root, self.cover))
        self.assertEqual(1, value)
        self.assertIn("1 of them unexplained", out)
        self.assertIn("no shape in MISSED_SHAPES", out)

    def test_a_shape_no_line_needs_is_refused(self):
        """A covered line leaves §12, and its word has to leave the table."""
        inventory_check.MISSED_SHAPES.clear()
        inventory_check.MISSED_SHAPES[("sample", "f")] = ("input", "a corpus thing")
        self.write("docs/inventory.md", self.block())
        value, out = self.quiet(
            lambda: inventory_check.missed(self.root, self.cover))
        self.assertEqual(0, value)
        inventory_check.MISSED_SHAPES[("sample", "gone")] = ("input", "stale")
        inventory_check.MISSED_SHAPES.pop(("sample", "f"))
        inventory_check.MISSED_SHAPES[("sample", "f")] = ("input", "a corpus thing")
        value, out = self.quiet(
            lambda: inventory_check.missed(self.root, self.cover))
        self.assertEqual(1, value)
        self.assertIn("no line needs", out)

    def test_the_table_prints_the_word_of_each_row(self):
        inventory_check.MISSED_SHAPES.clear()
        inventory_check.MISSED_SHAPES[("sample", "f")] = ("guard", "a script guard")
        self.write("docs/inventory.md", self.block())
        value, out = self.quiet(
            lambda: inventory_check.missed(self.root, self.cover))
        self.assertEqual(0, value)
        self.assertIn("1 guard", out)

    def test_the_real_table_answers_the_real_modules(self):
        """Every entry names a module, a shape and a reason, and is reachable.

        The repository's own run is the one that holds the two-way check (see
        `inventory_check missed --coverage`); what a test can hold without a
        coverage run is that the table itself is well formed -- a module of the
        package, a shape of the four, a sentence longer than a word.
        """
        modules = {os.path.splitext(os.path.basename(path))[0]
                   for path in inventory_check.sources(inventory_check.REPO)}
        # Round 224: the table is empty and both dictionaries with it, because
        # every statement of the package now runs.  What a test can still hold
        # is the two-way rule the command enforces: a shape with no line is a
        # stale answer, and (round 220) a line with no shape is unexplained.
        self.assertEqual({}, inventory_check.MISSED_SHAPES)
        self.assertEqual({}, inventory_check.MISSED_SHAPE_TEXT)
        self.assertEqual([], inventory_check.unused_shapes(
            [], modules | {"pyclassinformer", "pyclassinformer_plugin"}))
        # the module names the empty table would have used are still the real
        # ones, so a row added by a later round has somewhere to point
        for name in ("pyclassinformer", "pyclassinformer_plugin"):
            self.assertIn(name, modules)


class TestTheBranchBlock(Walked):
    """branches(): the table in §10 is written by the script, and compared.

    Round 193 measured the half-taken branches by hand and round 197 found the
    table three branches and three modules behind the tree (145 where the run
    printed 142).  It is a command now, and these are its answers.
    """

    def quiet(self, call):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            value = call()
        return value, out.getvalue()

    def coverage(self, sample):
        """A coverage JSON with the shape ``coverage json`` writes."""
        import json
        path = os.path.join(self.root, "cov.json")
        with open(path, "w", encoding="utf-8") as handle:
            json.dump({"files": sample, "totals": {}}, handle)
        return path

    def sample(self, **entry):
        """``{"pyclassinformer/sample.py": ...}`` -- one measured module."""
        data = {"executed_lines": [], "missing_lines": [], "missing_branches": []}
        data.update(entry)
        return {os.path.join(self.root, "pyclassinformer", "sample.py"): data}

    #: the stand-in module of the walks.  Built at run time for the reason
    #: round 263 found: ``sdk_check.citations`` reads the *strings* of this tree
    #: and a name of a file with a line after it is a citation of a file nobody
    #: has.
    SAMPLE = "pyclassinformer/sample" + ".py"

    def blocks(self):
        """The document with both of §10's blocks, empty."""
        return (inventory_check.BRANCHES_BEGIN + inventory_check.BRANCHES_END
                + "\n\n" + inventory_check.BRANCH_ROWS_BEGIN
                + inventory_check.BRANCH_ROWS_END)

    def answer(self, *entries):
        """Set :data:`inventory_check.BRANCH_ANSWERS` for one test, and restore it."""
        saved = dict(inventory_check.BRANCH_ANSWERS)
        inventory_check.BRANCH_ANSWERS.clear()
        inventory_check.BRANCH_ANSWERS.update(entries)
        self.addCleanup(inventory_check.BRANCH_ANSWERS.update, saved)
        self.addCleanup(inventory_check.BRANCH_ANSWERS.clear)

    def test_the_three_columns_are_the_three_sets(self):
        self.module("def f(x):\n    return x\n")
        path = self.coverage(self.sample(
            executed_lines=[1, 2, 3], missing_lines=[5],
            missing_branches=[[3, 5], [4, 2]]))
        rows = inventory_check.branch_rows(self.root, path)
        self.assertEqual([("pyclassinformer/sample.py", 1, 2, 1)], rows)

    def test_a_module_that_was_not_measured_is_not_a_row(self):
        self.module("def f(x):\n    return x\n")
        path = self.coverage({os.path.join(self.root, "elsewhere.py"):
                              {"executed_lines": [], "missing_lines": [1],
                               "missing_branches": []}})
        self.assertEqual([], inventory_check.branch_rows(self.root, path))

    def test_the_total_row_sums_the_table(self):
        self.module("def f(x):\n    return x\n")
        path = self.coverage(self.sample(executed_lines=[1],
                                         missing_lines=[2, 3],
                                         missing_branches=[[1, 2], [1, 3]]))
        table = inventory_check.render_branches(self.root, path)
        self.assertIn("| `sample.py` | 2 | 2 | 2 |", table)
        self.assertIn("| **total** | **2** | **2** | **2** |", table)

    def test_a_document_without_the_markers_is_an_error(self):
        self.module("def f(x):\n    return x\n")
        path = self.coverage(self.sample())
        value, out = self.quiet(
            lambda: inventory_check.branches(self.root, path))
        self.assertEqual(1, value)
        self.assertIn("no `branches` block", out)

    def test_update_writes_the_table_and_then_agrees(self):
        self.module("def f(x):\n    return x\n")
        path = self.coverage(self.sample(executed_lines=[1], missing_lines=[2],
                                         missing_branches=[[1, 2]]))
        self.answer((("pyclassinformer/sample.py", 1, 2),
                     ("guard", "A line above it could not be false.")))
        self.write("docs/inventory.md", self.blocks())
        value, out = self.quiet(
            lambda: inventory_check.branches(self.root, path, update=True))
        self.assertEqual(0, value)
        self.assertIn("rewrote the blocks", out)
        with open(os.path.join(self.root, "docs", "inventory.md"),
                  encoding="utf-8") as handle:
            text = handle.read()
        self.assertIn("| `sample.py` | 1 | 1 | 1 |", text)
        # the second table names the branch, the kind and the sentence
        self.assertIn("| `" + self.SAMPLE + ":1` | `def f(x):` | "
                      "the arc to `:2` | guard | A line above it could not be "
                      "false. |", text)
        self.assertIn("| **1** | | | 1 guard | |", text)
        value, out = self.quiet(
            lambda: inventory_check.branches(self.root, path))
        self.assertEqual(0, value)
        self.assertIn("is this run", out)

    def test_a_table_that_disagrees_is_stale(self):
        self.module("def f(x):\n    return x\n")
        path = self.coverage(self.sample(executed_lines=[1], missing_lines=[2],
                                         missing_branches=[[1, 2]]))
        self.answer((("pyclassinformer/sample.py", 1, 2),
                     ("guard", "A line above it could not be false.")))
        self.write("docs/inventory.md",
                   inventory_check.BRANCHES_BEGIN + "\n| old | 0 | 0 | 0 |\n"
                   + inventory_check.BRANCHES_END + "\n\n"
                   + inventory_check.BRANCH_ROWS_BEGIN + "\n| old |\n"
                   + inventory_check.BRANCH_ROWS_END)
        value, out = self.quiet(
            lambda: inventory_check.branches(self.root, path))
        self.assertEqual(1, value)
        self.assertIn("stale", out)

    def test_a_pipe_in_the_line_does_not_break_the_row(self):
        """The second column holds a line of Python, and Python has ``|``.

        A row that closed early would be a table `tables_check` refuses, and a
        hole in the only place a reader can see which line the arc leaves.
        """
        self.module("def f(x):\n    return x | 1\n")
        path = self.coverage(self.sample(executed_lines=[1], missing_lines=[],
                                         missing_branches=[[2, 1]]))
        self.answer((("pyclassinformer/sample.py", 2, 1),
                     ("guard", "A line above it could not be false.")))
        table = inventory_check.render_branch_answers(self.root, path)
        self.assertIn(r"`return x \| 1`", table)
        for row in table.splitlines()[2:-1]:      # the total row is not a row
            self.assertEqual(5, len(row.split(" | ")), row)

    def test_a_branch_with_no_kind_and_no_sentence_fails(self):
        """Every arc the run did not take needs a row, and the answer comes first.

        Round 265 replaced §10's paragraph -- "the four sites named above are
        what the rest look like" -- with one row per branch, because the
        paragraph had been hiding sixteen branches a test could take in a few
        lines.  A row that is missing is the state the paragraph left the file
        in, and the command refuses it by name.
        """
        self.module("def f(x):\n    return x\n")
        path = self.coverage(self.sample(executed_lines=[1], missing_lines=[],
                                         missing_branches=[[1, 2]]))
        self.write("docs/inventory.md", self.blocks())
        self.answer()
        value, out = self.quiet(
            lambda: inventory_check.branches(self.root, path, update=True))
        self.assertEqual(1, value)
        self.assertIn(self.SAMPLE + ":1 -> 2 -- no kind and no "
                      "sentence in BRANCH_ANSWERS", out)
        self.assertIn("1 half-taken branch(es) with no answer, 0 answer(s) no "
                      "branch needs", out)

    def test_an_answer_no_branch_needs_fails(self):
        """A sentence for a branch that is gone is stale, not harmless.

        A branch that moves takes its row with it; the entry keyed by the old
        line is left naming code that is no longer what the sentence describes,
        so the command fails on it the way `counts` fails on a finding that is
        no longer found.
        """
        self.module("def f(x):\n    return x\n")
        path = self.coverage(self.sample(executed_lines=[1], missing_lines=[],
                                         missing_branches=[]))
        self.write("docs/inventory.md", self.blocks())
        self.answer((("pyclassinformer/sample.py", 1, 2),
                     ("guard", "A line above it could not be false.")))
        value, out = self.quiet(
            lambda: inventory_check.branches(self.root, path, update=True))
        self.assertEqual(1, value)
        self.assertIn(self.SAMPLE + ":1 -> 2 -- BRANCH_ANSWERS has "
                      "an entry no branch needs", out)
        self.assertIn("0 half-taken branch(es) with no answer, 1 answer(s) no "
                      "branch needs", out)

    def test_the_real_table_holds_five_kinds_and_no_other(self):
        """The fourth column is a word from a closed list.

        The list is what the round is about: a branch the suite left is one of
        five things, and naming which is the difference between an inventory and
        a shrug.  A word outside it is a typo a reader cannot tell from a sixth
        kind, so the real table is held to the five.
        """
        kinds = {kind for kind, _why in inventory_check.BRANCH_ANSWERS.values()}
        self.assertTrue(kinds)
        self.assertEqual(set(), kinds - set(inventory_check.BRANCH_KINDS))
        self.assertEqual(5, len(set(inventory_check.BRANCH_KINDS)))

    def test_the_command_needs_a_coverage_file(self):
        errors = io.StringIO()
        with contextlib.redirect_stderr(errors):
            self.assertEqual(2, inventory_check.branches(self.root, None))
            self.assertEqual(2, inventory_check.branches(
                self.root, os.path.join(self.root, "nothing.json")))
        self.assertIn("needs --coverage", errors.getvalue())
        self.assertIn("is not there", errors.getvalue())

    def test_the_command_is_reachable_from_the_workflow_style_call(self):
        self.module("def f(x):\n    return x\n")
        path = self.coverage(self.sample())
        self.write("docs/inventory.md", self.blocks())
        self.answer()
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            value = inventory_check.main(["branches", "--root", self.root,
                                          "--coverage", path, "--update"])
        self.assertEqual(0, value)
        self.assertIn("rewrote the block", out.getvalue())


class TestTheAnswersNoRunHadAskedFor(Walked):
    """Four lines of the tool that no test entered (round 189).

    A default of `None` or of `True` is not a bound (`_nothing()`), a document
    without the two markers has no block to keep (`without_block()`), a file
    that `tokenize` refuses is skipped by the comment walk rather than crashing
    it, and `main(["counts"])` -- the command the workflow runs -- had only ever
    been reached through `counts()` itself.
    """

    def test_a_default_of_none_or_true_is_not_a_bound(self):
        self.module("""\
            def one(x=None):
                return x.go()

            def two(y=True):
                return y.go()

            def three(z=7):
                return z.go()
            """)
        self.assertEqual({("literals", "pyclassinformer/sample.py", "three",
                           "argument z")},
                         self.keys_of("literals"))

    def test_a_document_without_the_markers_is_its_own_words(self):
        text = "no markers here\n"
        self.assertEqual(text, inventory_check.without_block(text))
        marked = "a\n" + inventory_check.BEGIN + "block" + inventory_check.END + "\nb\n"
        self.assertEqual("a\n\nb\n", inventory_check.without_block(marked))

    def test_a_file_that_tokenize_refuses_does_not_stop_the_comment_walk(self):
        """The admission in it is lost, and the walk says nothing about it.

        That is what the tool does -- `ast` reads the file for the other walks
        and fails first on a file that is broken the ordinary way -- and the
        handler is listed as silent in `tests/test_silent_handlers.py` (round
        189: the walk of the package's own handlers stopped at the package).
        """
        self.write("pyclassinformer/broken.py",
                   "x = (1,\n# TODO: nothing closes the bracket\n")
        self.assertEqual({}, inventory_check.walk_comments(self.root))

    def test_the_counts_command_is_the_one_the_workflow_runs(self):
        self.mark = self.write("docs/inventory.md",
                               inventory_check.BEGIN + inventory_check.END)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            value = inventory_check.main(["counts", "--root", self.root,
                                          "--update"])
        self.assertEqual(0, value)
        self.assertIn("rewrote the block", out.getvalue())


class TestTheApiDocumentTable(unittest.TestCase):
    """Item 102 lists the walks and their numbers; the tool is the authority.

    Round 172 found the table still listing five walks two rounds after the
    sixth was added, and a sample output of "48 findings" from the same era.
    Nothing held it, which is why it drifted.
    """

    def item(self):
        import os
        path = os.path.join(os.path.dirname(os.path.dirname(
            os.path.abspath(__file__))), "docs", "ida-9.5-api-check.md")
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
        start = text.index("102. **")
        return text[start:text.index("103. **", start)]

    def rows(self):
        import re
        return [(match.group(1), int(match.group(2))) for match in
                re.finditer(r"^\s+\| `(\w+)` \| (\d+)", self.item(), re.M)]

    def test_every_walk_is_listed_once_in_the_order_of_the_tool(self):
        self.assertEqual(list(inventory_check.KINDS), [kind for kind, _n in self.rows()])

    def test_the_numbers_are_the_numbers_of_this_tree(self):
        import os
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        for kind, number in self.rows():
            self.assertEqual(len(inventory_check.WALKS[kind](root)), number, kind)

    def test_the_sample_output_shows_the_findings_this_tree_has(self):
        import os
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        total = len(inventory_check.findings(root))
        self.assertIn("inventory: {} findings, {} accounted".format(
            total, total - 1), self.item())


class TestARootThatIsNotTheRepository(unittest.TestCase):
    """Round 188: a wrong ``--root`` ended in a traceback, not in a sentence.

    ``check`` listed ``pyclassinformer/`` and ``counts`` opened
    ``docs/inventory.md``, and either let the ``FileNotFoundError`` out: the
    person who typed the command saw a Python stack trace with a line of *this*
    file in it, which says nothing about the folder they named.  It names the
    file it wanted and exits 2, the way ``sdk_check.py`` has always answered a
    folder that is not the SDK.
    """

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_counts_asks_for_the_document(self):
        self.assertEqual(os.path.join("docs", "inventory.md"),
                         inventory_check.missing(self.tmp, "counts"))

    def test_check_asks_for_the_package_when_the_document_is_there(self):
        os.makedirs(os.path.join(self.tmp, "docs"))
        with open(os.path.join(self.tmp, "docs", "inventory.md"), "w",
                  encoding="utf-8") as handle:
            handle.write("")
        self.assertEqual("pyclassinformer",
                         inventory_check.missing(self.tmp, "check"))

    def test_the_command_exits_two_with_a_sentence(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            status = inventory_check.main(["counts", "--root", self.tmp])
        self.assertEqual(2, status)
        self.assertIn("inventory_check.py: error:", err.getvalue())
        self.assertIn("docs/inventory.md", err.getvalue())
        self.assertNotIn("Traceback", err.getvalue())

    def test_the_default_root_is_this_repository(self):
        self.assertIsNone(inventory_check.missing(ROOT, "check"))


class TestTheExecutedCommand(Walked):
    """The one walk that needs a *run* (round 191).

    The six static walks read the source; this one reads what the coverage of a
    real run measured.  It found ten definitions whose body no line of any test
    had ever executed -- one of them dead code (`RTTICompleteObjectLocator.
    get_refeas`) and nine that a test now calls -- and it is a command with a
    coverage file for its input, so it cannot go stale in silence.
    """

    def coverage(self, **files):
        import json
        return self.write("cov.json", json.dumps({"files": files}))

    def test_a_definition_whose_body_never_ran_is_named(self):
        self.module("""\
            def never():
                return 1
            """)
        path = self.coverage(**{"pyclassinformer/sample.py": {
            "executed_lines": [], "missing_lines": [2]}})
        self.assertEqual([("pyclassinformer/sample.py", 1, "never")],
                         inventory_check.executed(self.root, path))

    def test_a_definition_with_one_measured_line_is_not(self):
        self.module("""\
            def partly():
                first = 1
                return first
            """)
        path = self.coverage(**{"pyclassinformer/sample.py": {
            "executed_lines": [2], "missing_lines": [3]}})
        self.assertEqual([], inventory_check.executed(self.root, path))

    def test_a_file_the_coverage_does_not_measure_is_left_alone(self):
        self.module("""\
            def never():
                return 1
            """)
        path = self.coverage(**{"somewhere/else.py": {
            "executed_lines": [], "missing_lines": [1, 2]}})
        self.assertEqual([], inventory_check.executed(self.root, path))

    def test_the_command_says_which_definition_and_exits_1(self):
        self.module("""\
            class chooser(object):
                def never(self):
                    return 1
            """)
        path = self.coverage(**{"pyclassinformer/sample.py": {
            "executed_lines": [], "missing_lines": [3]}})
        stream = io.StringIO()
        with contextlib.redirect_stdout(stream):
            status = inventory_check.main(["executed", "--root", self.root,
                                           "--coverage", path])
        self.assertEqual(1, status)
        self.assertIn("chooser.never", stream.getvalue())

    def test_the_command_without_a_coverage_file_is_an_error(self):
        errors = io.StringIO()
        with contextlib.redirect_stderr(errors):
            status = inventory_check.main(["executed", "--root", self.root])
        self.assertEqual(2, status)
        self.assertIn("needs --coverage", errors.getvalue())

    def test_a_coverage_file_that_is_not_there_is_an_error(self):
        errors = io.StringIO()
        with contextlib.redirect_stderr(errors):
            status = inventory_check.main(["executed", "--root", self.root,
                                           "--coverage",
                                           os.path.join(self.root, "no.json")])
        self.assertEqual(2, status)
        self.assertIn("is not there", errors.getvalue())


class TestTheTestsEachRoundStates(Walked):
    """§7's prose says what each round added, and the table measured it.

    Round 189's paragraph said nineteen where the column grew by 21, and round
    193's said ten where it grew by 11 -- twelve tests added and one removed.
    Both were the author's arithmetic, and nothing read it: the table is written
    from a measured suite, the sentence is a person's account, and the two were
    never put side by side (round 252).  The suite's size at rounds 188, 189,
    190, 192, 193 and 194 was measured at those commits -- 1750, 1771, 1791,
    1825, 1836, 1838 -- and it is the column's numbers that hold.
    """

    #: ten rounds, each adding five tests: enough for FEWEST_CLAIMS
    ROUNDS = 10

    def head(self, rounds=None):
        rounds = rounds or self.ROUNDS
        names = " | ".join("Round {}".format(n) for n in range(1, rounds + 1))
        tests = " | ".join(str(100 + 5 * (n - 1)) for n in range(1, rounds + 1))
        return ("## 7. What this did to the numbers\n\n"
                "| Figure | %s |\n"
                "| --- |%s\n"
                "| tests | %s |\n\n" % (names, " --- |" * rounds, tests))

    #: one paragraph per round, each stating that round's growth
    FILLER = "".join("Round {}'s five are something.\n\n".format(n)
                     for n in range(2, ROUNDS + 1))

    def run_check(self, prose, head=None):
        self.write("docs/inventory.md", (head or self.head()) + prose)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            value = inventory_check.check_round_claims(self.root)
        return value, out.getvalue()

    def test_a_paragraph_that_counts_the_columns_growth_is_quiet(self):
        value, out = self.run_check(self.FILLER)
        self.assertEqual(0, value, out)
        self.assertIn("9 rounds state how many tests they added, 9 with the number", out)

    def test_a_number_that_is_not_the_growth_is_named(self):
        """The shape of round 189: a sentence that counts its own list."""
        value, out = self.run_check(self.FILLER + "Round 4's seven are three in one file.\n\n")
        self.assertEqual(1, value, out)
        self.assertIn("round 4's paragraph says 7 tests, §7's column grew by 5", out)

    def test_the_two_shapes_of_the_sentence_are_both_read(self):
        claims = inventory_check.round_claims(
            "Round 189's twenty-one are six.\n"
            "the eleven tests of round 193 and the two of this one are the 1838\n")
        self.assertEqual([(189, 21, "Round 189's twenty-one"),
                          (193, 11, "the eleven tests of round 193")],
                         claims)

    def test_a_number_as_a_digit_is_read_too(self):
        self.assertEqual([(2, 34, "Round 2's 34")],
                         inventory_check.round_claims("Round 2's 34 are the five"))

    def test_a_word_that_is_not_a_number_is_not_a_claim(self):
        self.assertEqual([], inventory_check.round_claims("Round 2's own are here"))

    def test_a_prose_that_states_too_few_rounds_is_a_complaint(self):
        """A paragraph reworded into a shape this check does not read must say
        so, or the check would pass on a document it no longer understands."""
        value, out = self.run_check("Round the second added some tests.\n")
        self.assertEqual(1, value, out)
        self.assertIn("this check reads the sentence", out)

    def test_the_first_column_has_no_growth_to_compare(self):
        value, out = self.run_check("Round 1's five are the suite as it stood.\n"
                                    + self.FILLER)
        self.assertEqual(0, value, out)
        self.assertIn("9 rounds state", out)

    def test_a_document_without_the_table_has_nothing_to_compare(self):
        """The table is the other half of the claim: a document that has no §7
        section is not a document this check can accuse of anything."""
        value, out = self.run_check(self.FILLER, "## 7. Nothing\n\n")
        self.assertEqual(0, value, out)
        self.assertEqual("", out)

    def test_a_number_quoted_after_the_section_is_not_a_claim(self):
        """§8 describes the rule and quotes a count as an example; an example is
        not a claim about the table, and the section after §7 is not read."""
        self.write("docs/inventory.md",
                   self.head() + self.FILLER
                   + "## 8. What the gate now holds\n\n"
                     "Round 189's twenty-one is the shape, quoted.\n\n")
        with open(os.path.join(self.root, "docs", "inventory.md"),
                  encoding="utf-8") as handle:
            claims = inventory_check.round_claims(handle.read())
        self.assertEqual([], [claim for claim in claims if claim[0] == 189])
        self.assertEqual(9, len(claims), claims)

    def test_the_repositorys_own_prose_agrees_with_its_own_table(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            value = inventory_check.check_round_claims()
        self.assertEqual(0, value, out.getvalue())
        self.assertIn("19 rounds state how many tests they added, 19 with the "
                      "number", out.getvalue())


class TestTheDuplicatesOfSection11(Walked):
    """§11's walk is a heredoc, and nothing ran it after round 194.

    The section names three functions whose body is written in two modules --
    `OnGetEA`, `_count` and `update` -- and says the walk above it finds the
    next one.  A paragraph that says "on this tree it prints three names" is a
    claim about the tree, so it is a function now, and a fourth duplicate is red
    (round 253).
    """

    SAME = "def answer(self):\n    return self.rows\n"
    OTHER = "def answer(self):\n    return self.columns\n"

    def test_a_body_in_two_modules_is_found(self):
        self.module(self.SAME, "pyclassinformer/one.py")
        self.module(self.SAME, "pyclassinformer/two.py")
        same = inventory_check.duplicate_bodies(self.root)
        self.assertEqual({"answer": ["pyclassinformer/one.py",
                                     "pyclassinformer/two.py"]}, same)

    def test_the_docstring_is_not_the_body(self):
        self.module('def answer(self):\n    """one of them"""\n    return self.rows\n',
                    "pyclassinformer/one.py")
        self.module('def answer(self):\n    """the other"""\n    return self.rows\n',
                    "pyclassinformer/two.py")
        self.assertEqual(["answer"], list(inventory_check.duplicate_bodies(self.root)))

    def test_a_body_that_differs_is_not_a_duplicate(self):
        self.module(self.SAME, "pyclassinformer/one.py")
        self.module(self.OTHER, "pyclassinformer/two.py")
        self.assertEqual({}, inventory_check.duplicate_bodies(self.root))

    def test_a_name_section_11_does_not_name_is_a_complaint(self):
        self.module(self.SAME, "pyclassinformer/one.py")
        self.module(self.SAME, "pyclassinformer/two.py")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            value = inventory_check.check_duplicates(self.root)
        self.assertEqual(1, value, out.getvalue())
        self.assertIn("answer is written in 2 modules and §11 does not name it",
                      out.getvalue())

    def test_a_name_section_11_names_that_is_gone_is_a_complaint(self):
        """The paragraph and the code part company in both directions."""
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            value = inventory_check.check_duplicates(self.root)
        self.assertEqual(1, value, out.getvalue())
        self.assertIn("§11 names", out.getvalue())
        self.assertIn("the paragraph and the code have parted", out.getvalue())

    def test_the_four_lists_cite_lines_that_hold_what_they_say(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            value = inventory_check.check_citations(ROOT)
        self.assertEqual(0, value, out.getvalue())
        self.assertIn("102 lines cited by the four lists, 87 of them this "
                      "repository's (15 the SDK's), 0 that do not hold what the row "
                      "says", out.getvalue())

    def test_the_three_names_of_this_tree_are_the_ones_section_11_names(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            value = inventory_check.check_duplicates()
        self.assertEqual(0, value, out.getvalue())
        self.assertIn("3 names are the same body in two modules, 3 of them the ones",
                      out.getvalue())


class TestTheLinesTheFourListsCite(Walked):
    """§1, §5 and §6 cite the lines they are rows about, and round 255 found
    that nothing read most of them.

    `tests/test_docs.py` reads the citations that **name their file** -- the file
    exists, the line exists, the line is not blank -- and skips the shape these
    three lists mostly write: a backticked line number with no file name before
    it, of which §1-§6 hold 133.  The walk was written for the three promises a
    citation makes: the file is this repository's, the line is a line of it, and
    the line is the one the row is talking about.  It found ten stale citations
    -- four of §5's rows still pointed at the lines the code had been on before
    it grew, and six cited the use of a name instead of its definition, or a
    warning instead of the check that produces it.
    """

    #: the module the stand-in document is about.  Written in two pieces on
    #: purpose: a test module is one of the documents `tools/sdk_check.py` reads
    #: citations out of, and the name written as one token in this file would be
    #: read as a citation of the SDK's Python ("no such file in the SDK")
    FILE = "sample" + ".py"

    #: ``{cite}`` is the citation ``§1`` writes, and ``§6`` the same one read
    #: from the other side: a line first, the name after it
    DOC = """\
    ## 1. What has no implementation -- and is right to have none

    | Site | What IDA asks | Why nothing happens |
    | --- | --- | --- |
    | `sample.alpha()` (`{cite}`) | nothing | it answers "not there" |

    ## 5. Hard-coded numbers

    | Literal | Site | Bounds | At the bound | Test |
    | --- | --- | --- | --- | --- |
    | `240` | `sample.LIMIT` (`:1`) | the name of a folder | it is cut (`:6-8`) | `test_one.py` |

    ## 6. Doubtful, and what would settle it

    | Doubt | What the code does | What settles it |
    | --- | --- | --- |
    | a doubt | `{cite}` (`alpha()`) | real IDA |
    """

    MODULE = """\
    LIMIT = 240


    def alpha():
        return "not there"


    def beta():
        return LIMIT
    """

    def setUp(self):
        Walked.setUp(self)
        self.module(self.MODULE, "pyclassinformer/sample.py")

    def doc(self, cite=None):
        """The fixture document; ``cite`` is the citation both rows write."""
        return self.DOC.format(cite=cite or self.FILE + ":4")

    def check(self, doc=None):
        path = os.path.join(self.root, "docs", "inventory.md")
        with open(path, encoding="utf-8") as handle:
            written = handle.read()
        if doc is not None:
            self.write("docs/inventory.md", doc)
        elif not written:
            self.write("docs/inventory.md", self.doc())
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            value = inventory_check.check_citations(self.root)
        return value, out.getvalue()

    def test_the_rows_of_the_stand_in_are_quiet(self):
        value, out = self.check()
        self.assertEqual(0, value, out)
        self.assertIn("citations: 4 lines cited by the four lists, 4 of them this "
                      "repository's (0 the SDK's), 0 that do not hold what the row "
                      "says", out)

    def test_a_row_that_cites_where_the_code_used_to_be_is_red(self):
        """The shape round 255 found: a function a few lines further down."""
        value, out = self.check(self.doc(self.FILE + ":9"))
        self.assertEqual(1, value, out)
        self.assertIn("§1 writes alpha() at " + self.FILE + ":9, and it is at 4-5", out)

    def test_a_constant_cited_at_its_use_is_red(self):
        """§5 said 240 at the line that *compares* with it, not at its value."""
        value, out = self.check(self.doc().replace("`sample.LIMIT` (`:1`)",
                                                   "`sample.LIMIT` (`:8`)"))
        self.assertEqual(1, value, out)
        self.assertIn("§5 writes LIMIT at " + self.FILE + ":8, and it is assigned at 1",
                      out)

    def test_a_number_that_is_not_the_constant_value_is_red(self):
        """The line is the constant's, and it no longer holds the number."""
        value, out = self.check(self.doc().replace("| `240` |", "| `512` |"))
        self.assertEqual(1, value, out)
        self.assertIn("§5's row about 512 cites " + self.FILE + ":1, and the "
                      "number is not on that line", out)

    def test_a_line_past_the_end_is_red(self):
        value, out = self.check(self.doc(self.FILE + ":99"))
        self.assertEqual(1, value, out)
        self.assertIn("§1 writes " + self.FILE + ":99, and the file has 9 lines", out)

    def test_a_blank_line_is_red(self):
        value, out = self.check(self.doc(self.FILE + ":3"))
        self.assertEqual(1, value, out)
        self.assertIn("§1 writes " + self.FILE + ":3, which is blank", out)

    def test_a_range_that_does_not_start_in_the_definition_is_red(self):
        """§1 cites ranges too, and a range is a promise about both ends."""
        value, out = self.check(self.doc(self.FILE + ":8-9"))
        self.assertEqual(1, value, out)
        self.assertIn("§1 writes alpha() at " + self.FILE + ":8-9, and it is at "
                      "4-5", out)

    def test_a_citation_of_the_sdk_is_not_this_walks_question(self):
        """An SDK header is `tools/sdk_check.py`'s line to read."""
        value, out = self.check(self.doc("kernwin.hpp:7462"))
        self.assertEqual(0, value, out)
        self.assertIn("(2 the SDK's)", out)

    def test_a_citation_with_no_module_before_it_is_red(self):
        """A line number with no file and no name before it: nothing to read."""
        cite = ":" + str(4)
        doc = ("## 1. What has no implementation\n\n"
               "| Site | What IDA asks | Why nothing happens |\n"
               "| --- | --- | --- |\n"
               "| the site (`" + cite + "`) | nothing | it answers no |\n")
        value, out = self.check(doc)
        self.assertEqual(1, value, out)
        self.assertIn("§1 cites " + cite + " and names no file before it", out)

    def test_a_document_without_the_lists_is_quiet(self):
        """The other fixtures of this file write an empty ``docs/inventory.md``."""
        value, out = self.check("# nothing here\n")
        self.assertEqual(0, value, out)
        self.assertEqual("", out)

    def test_the_four_lists_are_the_numbers_of_the_rows(self):
        """``lists`` counts what §1, §5 and §6 hold, and reads §13's arithmetic.

        The probes of §6 and the arithmetic of §13 are the real tree's, so this
        one is asked of the repository and not of the stand-in.
        """
        lines = inventory_check.four_lists(ROOT)
        self.assertTrue(lines[0].startswith("§1 not implemented: 8 rows, "), lines[0])
        self.assertTrue(lines[1].startswith("§5 hard-coded: 25 rows, 17 of them a "
                                            "single number, "), lines[1])
        self.assertTrue(lines[2].startswith("§6 doubtful: 9 rows, 8 of them open "),
                        lines[2])
        self.assertIn("§13 unknown: 174 names -- 78 callables, 90 surface names, "
                      "6 constants, and the three add up (yes)", lines[3])
        self.assertIn("citations: 102 lines cited by the three lists", lines[4])

    def test_a_document_without_the_arithmetic_says_so(self):
        """The fourth line is a sentence to read; a missing one is a line that
        says it is missing, not a crash and not a zero."""
        self.write("docs/inventory.md", self.doc())
        lines = inventory_check.four_lists(self.root)
        self.assertTrue(lines[3].startswith("§13 unknown: the sentence with its "
                                            "arithmetic is not in the document"),
                        lines[3])
        self.assertIn("nothing to read", lines[3])

    def test_a_relative_citation_belongs_to_the_module_named_before_it(self):
        """A line number with no file belongs to the file named before it."""
        self.write("docs/inventory.md", self.doc())
        found = inventory_check.listed_citations(self.root)
        self.assertEqual([("§1", "sample.py", 4, None, "sample.alpha", None),
                          ("§5", "sample.py", 1, None, "sample.LIMIT", "240"),
                          ("§5", "sample.py", 6, 8, None, None),
                          ("§6", "sample.py", 4, None, "alpha", None)], found)


class TestThisRepository(unittest.TestCase):
    """The real tree and the real document."""

    def quiet(self, call):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            return call(), out.getvalue()

    def test_every_finding_of_this_tree_is_accounted_for(self):
        value, out = self.quiet(inventory_check.check)
        self.assertEqual(0, value, out)

    def test_the_document_quotes_the_walk(self):
        value, out = self.quiet(inventory_check.counts)
        self.assertEqual(0, value, out)

    def test_the_table_of_branches_names_every_module_of_the_package(self):
        """§10's table is written from the same list the walks read.

        The numbers in it need a coverage run, so they are compared by
        ``branches`` and not here -- but the *rows* come from the source, and a
        module that is not in the table is a module whose lines nobody counted.
        """
        import re
        with open(inventory_check.DOC, encoding="utf-8") as handle:
            text = handle.read()
        block = text[text.index(inventory_check.BRANCHES_BEGIN)
                     + len(inventory_check.BRANCHES_BEGIN):
                     text.index(inventory_check.BRANCHES_END)]
        named = set(re.findall(r"^\| `([a-z_0-9]+\.py)` \|", block, re.M))
        wanted = {os.path.basename(path) for path in inventory_check.sources(ROOT)}
        self.assertEqual(wanted, named)

    def test_each_round_has_one_paragraph_of_the_prose(self):
        """A round writes one paragraph after §7; round 181 wrote two.

        Nothing read that prose, so a copy of a paragraph could sit beside the
        paragraph it copies -- the same shape as the duplicated key of round 82
        and the stale number of round 181, in the one part of the inventory that
        is a person's account rather than a walk's output (round 182).
        """
        import re
        with open(inventory_check.DOC, encoding="utf-8") as handle:
            text = handle.read()
        gate = text[text.index("## 8."):]
        rounds = [int(number) for number in re.findall(r"^Round (\d+) ", gate, re.M)]
        self.assertGreater(len(rounds), 10, "the prose no longer names its rounds")
        # the order is not the point -- a paragraph is inserted where it belongs
        # -- but a round named twice is a paragraph written twice
        self.assertEqual(sorted(set(rounds), reverse=True), sorted(rounds, reverse=True),
                         "a round is named by two paragraphs: %s"
                         % ([n for n in set(rounds) if rounds.count(n) > 1],))

    def test_the_table_of_rounds_has_one_column_per_round(self):
        """The header of §7 had "Round 181" twice, and the stray column held a
        figure from the middle of that round (1688, before its last two tests).

        The count block below the table is a walk's output and is compared;
        the table itself was read by nobody, so a column could be added with the
        wrong label and a value from an afternoon (round 182).
        """
        import re
        with open(inventory_check.DOC, encoding="utf-8") as handle:
            lines = handle.read().splitlines()
        start = next(i for i, line in enumerate(lines) if line.startswith("| Figure |"))
        end = start
        while end < len(lines) and lines[end].startswith("|"):
            end += 1
        table = lines[start:end]
        labels = [cell.strip() for cell in table[0].split("|")[1:-1]]
        rounds = [int(re.search(r"\d+", label).group()) for label in labels[1:]]
        self.assertEqual(rounds, sorted(set(rounds)), "a round has two columns: %s" % (labels,))
        self.assertGreater(rounds[-1], 170, "the table stopped growing")
        widths = {len(line.split("|")) for line in table}
        self.assertEqual(len(widths), 1, "a row of the table has a column fewer: %s" % (widths,))

    def test_every_removal_is_named_in_the_document(self):
        """The four arguments of round 166 are in §3 by name."""
        with open(inventory_check.DOC, encoding="utf-8") as handle:
            text = handle.read()
        for _site, call, _why in inventory_check.FIXED:
            self.assertIn(call, text)

    def test_the_numbers_of_the_walks_are_the_numbers(self):
        """The block has one line per walk, and the walk's own count."""
        lines = inventory_check.summary()
        self.assertEqual(list(inventory_check.KINDS),
                         [line.split(":")[0] for line in lines])
        found = inventory_check.findings()
        for kind, line in zip(inventory_check.KINDS, lines):
            self.assertTrue(line.startswith("%s: %d findings" % (
                kind, len([key for key in found if key[0] == kind]))), line)


if __name__ == "__main__":
    unittest.main()
