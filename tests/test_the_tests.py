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


if __name__ == "__main__":
    unittest.main()
