"""The suite looking at itself: no test may be a copy, a tautology, or invisible.

Round 176 asked the question the rounds had never asked of `tests/`: *is every
test a test?*  Three ways a test can be there and check nothing, and the walk
that finds each:

* **a copy.** Two tests with the same body are the same test twice, and the one
  whose name promises something else is a test that lies about what it holds.
  Round 176 found exactly one pair, and it was one of this campaign's own:
  `TestTheRows.test_the_last_row_may_stop_where_it_likes` was byte for byte
  `TestTheCitations.test_a_citation_of_a_row_that_exists_is_quiet`.  It now adds
  a row after the last one, which is what its name says.
* **a tautology.** `assertEqual(x, x)` is true whatever the code does; none is
  in the tree, and the walk keeps it that way.
* **an invisible test.** A `test_` method defined twice in one class is the
  *first* one that disappears -- Python keeps the second -- and a `skip` takes a
  test out of the run without changing the count anybody reads.

The bodies are compared as normalised syntax trees, so a renamed variable or a
docstring does not make a copy look different; what is compared is the code.
"""

import ast
import glob
import hashlib
import os
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)


def modules():
    """Every test module, this one included, in a stable order."""
    return sorted(glob.glob(os.path.join(HERE, "test_*.py")))


def read(path):
    with open(path, encoding="utf-8") as handle:
        return handle.read()


def tests_of(path):
    """``[(class name, method node)]`` for the ``test_`` methods of one module."""
    found = []
    for node in ast.walk(ast.parse(read(path), path)):
        if not isinstance(node, ast.ClassDef):
            continue
        for child in node.body:
            if isinstance(child, ast.FunctionDef) and child.name.startswith("test_"):
                found.append((node.name, child))
    return found


def body_of(method):
    """The statements of a test, without its docstring, as one comparable key."""
    statements = [statement for statement in method.body
                  if not (isinstance(statement, ast.Expr)
                          and isinstance(statement.value, ast.Constant))]
    dump = ast.dump(ast.Module(body=statements, type_ignores=[]))
    return hashlib.sha1(dump.encode("utf-8")).hexdigest()


def copies():
    """``[(body key, [test, ...])]`` for the bodies more than one test has."""
    seen = {}
    for path in modules():
        for name, method in tests_of(path):
            seen.setdefault(body_of(method), []).append(
                "%s::%s.%s" % (os.path.basename(path), name, method.name))
    return [(key, where) for key, where in seen.items() if len(where) > 1]


def tautologies():
    """``[test]``: an assertion that compares a constant with itself."""
    found = []
    for path in modules():
        for name, method in tests_of(path):
            for node in ast.walk(method):
                if not (isinstance(node, ast.Call)
                        and isinstance(node.func, ast.Attribute)
                        and node.func.attr.startswith("assert")
                        and len(node.args) >= 2):
                    continue
                left, right = node.args[0], node.args[1]
                if (isinstance(left, ast.Constant) and isinstance(right, ast.Constant)
                        and ast.dump(left) == ast.dump(right)):
                    found.append("%s::%s.%s" % (os.path.basename(path), name,
                                                method.name))
    return found


def shadows():
    """``[test]``: a class that defines the same method name twice."""
    found = []
    for path in modules():
        for node in ast.walk(ast.parse(read(path), path)):
            if not isinstance(node, ast.ClassDef):
                continue
            seen = {}
            for child in node.body:
                if isinstance(child, ast.FunctionDef):
                    seen.setdefault(child.name, []).append(child)
            for name, methods in seen.items():
                if len(methods) > 1:
                    found.append("%s::%s.%s (defined %d times)"
                                 % (os.path.basename(path), node.name, name,
                                    len(methods)))
    return found


#: the decorators and calls that take a test out of a run
SKIP_NAMES = ("skip", "skipIf", "skipUnless", "expectedFailure", "skipTest")


def skips():
    """``[test]``: a test that can be told not to run.

    Read from the syntax tree and not from the text, because this file names the
    markers it looks for: round 176's first version flagged itself.
    """
    found = []
    for path in modules():
        for _name, method in tests_of(path):
            for node in ast.walk(method):
                labels = []
                if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
                    labels = [decorator.attr if isinstance(decorator, ast.Attribute)
                              else getattr(decorator, "id", "")
                              for decorator in node.decorator_list]
                elif isinstance(node, ast.Call):
                    labels = [node.func.attr if isinstance(node.func, ast.Attribute)
                              else getattr(node.func, "id", "")]
                for label in labels:
                    if label in SKIP_NAMES:
                        found.append("%s::%s.%s uses %s" % (
                            os.path.basename(path), _name, method.name, label))
    return found


class TestTheSuiteItself(unittest.TestCase):
    """Every test is a test: it is not a copy, not a tautology, not hidden."""

    def test_no_two_tests_have_the_same_body(self):
        self.assertEqual([], copies())

    def test_no_assertion_compares_a_constant_with_itself(self):
        self.assertEqual([], tautologies())

    def test_no_test_method_is_defined_twice_in_a_class(self):
        self.assertEqual([], shadows())

    def test_no_test_can_be_skipped(self):
        """A skip changes what the suite proves without changing its size."""
        self.assertEqual([], skips())


WRITERS = ("append", "add", "update", "clear", "pop", "extend", "insert",
           "remove", "discard", "setdefault")


def mutated_names(path):
    """The names of a file that something writes to after it is loaded.

    ``X.append(...)``, ``X.update(...)``, ``X[k] = v``, ``del X[:]``: the four
    shapes a record is changed with.  Read-only use of a table is not one, so a
    constant of the model does not have to be reset (or excused).
    """
    names = set()
    for node in ast.walk(ast.parse(read(path), path)):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                and node.func.attr in WRITERS \
                and isinstance(node.func.value, ast.Name):
            names.add(node.func.value.id)
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Subscript) and isinstance(target.value, ast.Name):
                    names.add(target.value.id)
        elif isinstance(node, ast.Delete):
            for target in node.targets:
                if isinstance(target, ast.Subscript) and isinstance(target.value, ast.Name):
                    names.add(target.value.id)
    return names


def records(path):
    """``[(name, line)]``: module- and class-level lists, dicts and sets of a file.

    A record is what a reset has to forget: a ``[]``, ``{}``, ``set()`` or a
    ``list()/dict()/set()/OrderedDict()`` call assigned to a name outside a
    function, module level or class body -- ``Choose.REFRESHED`` is one.  What a
    *function* assigns is a local, gone when it returns.  A constant string or an
    integer is not a record (nothing accumulates in it), and a name that starts
    with ``__`` belongs to the module itself.
    """
    found = []

    def look(body):
        for node in body:
            if isinstance(node, ast.ClassDef) or isinstance(node, (ast.If, ast.Try)):
                look(node.body)
                for handler in getattr(node, "handlers", []):
                    look(handler.body)
                look(getattr(node, "orelse", []))
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue                      # a local, not a record
            elif isinstance(node, (ast.Assign, ast.AnnAssign)):
                value = node.value
                call = (value.func.id if isinstance(value, ast.Call)
                        and isinstance(value.func, ast.Name) else "")
                if not (isinstance(value, (ast.List, ast.Dict, ast.Set))
                        or call in ("list", "dict", "set", "OrderedDict")):
                    continue
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                for target in targets:
                    if isinstance(target, ast.Name) and not target.id.startswith("__"):
                        found.append((target.id, node.lineno))
    look(ast.parse(read(path), path).body)
    return found


class TestTheResetForgetsEverything(unittest.TestCase):
    """``reset_modules()`` is a hand-written list, and it has to be the whole list.

    Every piece of state the model and the package keep between two tests is
    cleared there by name, so a record added to one of them and not added there
    is never cleared: a test then passes or fails by the order it runs in, and
    the file order hides that for as long as nobody shuffles the suite (round
    188 found four tests that had been passing that way).  The walk below reads
    every module of the model and of the package, and requires each record to be
    named in ``harness.py`` -- a reset, or a line of ``harness.KEPT`` that says
    why it is not one -- and the second test holds the reasons to the source.
    """

    def setUp(self):
        import harness
        self.harness = harness
        self.harness_text = read(os.path.join(HERE, "harness.py"))

    def wanted(self):
        """``[(module, name, line)]`` for every record of the model and package.

        Only the ones something *writes to*: a table built once at import (the
        bit widths of the members, the column titles) is a constant of the
        module -- nothing accumulates in it, so no reset is missing.
        """
        found, mutated = [], set()
        folders = [(os.path.join(HERE, "mock_ida"), "*.py"),
                   (os.path.join(os.path.dirname(HERE), "pyclassinformer"), "*.py")]
        paths = [path for folder, pattern in folders
                 for path in sorted(glob.glob(os.path.join(folder, pattern)))]
        for path in paths:
            mutated.update(mutated_names(path))
        for path in paths:
            for name, line in records(path):
                if name in mutated:
                    found.append((os.path.basename(path), name, line))
        return found

    def test_every_record_is_reset_or_named_with_a_reason(self):
        missing = ["%s:%d %s" % (module, line, name)
                   for module, name, line in self.wanted()
                   if name not in self.harness_text]
        self.assertEqual([], missing,
                         "a record that no reset and no `KEPT` line mentions: the"
                         " suite can be left depending on it")

    def test_every_kept_record_says_why_in_a_sentence(self):
        for name, reason in self.harness.KEPT.items():
            self.assertTrue(reason.endswith("."), name)
            self.assertGreater(len(reason), 60, name)
            self.assertIn(name, self.harness_text, name)

    def test_a_kept_record_is_one_the_plugin_never_reads(self):
        """The reason every entry gives: the *code* cannot see it.

        A record the plugin read would be state a test could be left depending
        on, whatever the reason said -- so the claim is read out of the source
        instead: no module of the package, and not the plugin entry file, names
        one of them.
        """
        import re
        sources = [os.path.join(ROOT, "pyclassinformer_plugin.py")] + \
            sorted(glob.glob(os.path.join(ROOT, "pyclassinformer", "*.py")))
        reading = []
        for path in sources:
            text = read(path)
            for name in self.harness.KEPT:
                if re.search(r"\b%s\b" % re.escape(name), text):
                    reading.append("%s reads %s" % (os.path.basename(path), name))
        self.assertEqual([], reading)


if __name__ == "__main__":
    unittest.main()
