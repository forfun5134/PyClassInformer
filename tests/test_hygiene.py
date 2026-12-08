"""Two rules about the source itself: no import nobody reads, and the Python
the README promises.

The offline suite is the only gate this repository has, so a rule whose tool
nobody runs is a rule that goes stale: three unused imports sat in ``tests/``
until round 157, and the README's "tested on Python 3.8" had nothing behind it
but care.  Both rules below are stdlib-only and read the syntax tree, so an
import wrapped over three lines is seen as well as a one-line one.
"""

import ast
import os
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)

#: what a scope can be: a name imported in one is used if it is loaded in it or
#: in a scope nested inside it (a function body uses the module's imports)
BLOCKS = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)

#: the Python the README promises: `(3, 8)` lets `ast.parse` refuse syntax that
#: only a later interpreter accepts
OLDEST_PYTHON = (3, 8)

#: the standard library names added after 3.8 that this repository could reach
#: for: the syntax rule catches `match`, `except*` and friends, not a *function*
BUILTIN_GENERICS = ("list", "dict", "set", "tuple", "frozenset", "type")
LATE_NAMES = (
    ("removeprefix", "str.removeprefix, 3.9"),
    ("removesuffix", "str.removesuffix, 3.9"),
    ("bit_count", "int.bit_count, 3.10"),
    ("pairwise", "itertools.pairwise, 3.10"),
    ("nextafter", "math.nextafter, 3.9"),
    ("lcm", "math.lcm, 3.9"),
    ("graphlib", "the graphlib module, 3.9"),
    ("zoneinfo", "the zoneinfo module, 3.9"),
    ("ExceptionGroup", "ExceptionGroup, 3.11"),
)


def source_files():
    """Every Python file of the repository, the model and the tools included."""
    for base, dirs, names in os.walk(ROOT):
        dirs[:] = sorted(directory for directory in dirs
                         if directory not in (".git", "__pycache__", "images"))
        for name in sorted(names):
            if name.endswith(".py"):
                yield os.path.join(base, name)


def read(path):
    with open(path, encoding="utf-8", errors="replace") as handle:
        return handle.read()


def nested_scopes(node):
    """Every def/class/lambda inside ``node``, at any depth."""
    found = []
    for child in ast.iter_child_nodes(node):
        if isinstance(child, BLOCKS):
            found.append(child)
        found.extend(nested_scopes(child))
    return found


def imported(node):
    """The import statements of this scope, not those of a nested one."""
    found = []
    for child in ast.iter_child_nodes(node):
        if isinstance(child, (ast.Import, ast.ImportFrom)):
            found.append(child)
        elif isinstance(child, BLOCKS):
            continue
        else:
            found.extend(imported(child))
    return found


def loaded(node):
    return {name.id for name in ast.walk(node)
            if isinstance(name, ast.Name) and isinstance(name.ctx, ast.Load)}


def unused_imports(text):
    """``[(line, name)]`` for every import nobody in its scope reads."""
    tree = ast.parse(text)
    problems = []
    for scope in [tree] + [node for node in ast.walk(tree)
                           if isinstance(node, BLOCKS)]:
        used = loaded(scope)
        for inner in nested_scopes(scope):
            used |= loaded(inner)
        for node in imported(scope):
            for alias in node.names:
                name = alias.asname or alias.name.split(".")[0]
                if name != "*" and name not in used:
                    problems.append((node.lineno, name))
    return problems


class TestTheSourceItself(unittest.TestCase):
    """The two rules, and a check that each rule can still see a problem."""

    def test_no_import_is_unused(self):
        """An import no line reads is a claim about a module nothing needs.

        pyflakes finds these, but pyflakes is not in the suite, so the suite
        did not: three sat in ``tests/`` from the rounds that wrote them
        (round 157).
        """
        problems = []
        for path in source_files():
            for line, name in unused_imports(read(path)):
                problems.append("%s:%d imports %s and never reads it"
                                % (os.path.relpath(path, ROOT), line, name))
        self.assertEqual([], problems)

    def test_the_rule_still_sees_an_unused_import(self):
        """A scanning rule that cannot fail is a rule that proves nothing."""
        text = ("import os\n"
                "import sys\n"
                "print(os.sep)\n")
        self.assertEqual([(2, "sys")], unused_imports(text))
        # ... and a use inside a function is a use of the module's import
        text = ("import os\n"
                "def where():\n"
                "    return os.sep\n")
        self.assertEqual([], unused_imports(text))
        # ... a local import is a scope of its own
        text = ("def where():\n"
                "    import os\n"
                "    return 1\n")
        self.assertEqual([(2, "os")], unused_imports(text))

    def test_every_file_parses_as_python_38(self):
        """The README says "tested on Python 3.8"; this is the syntax half.

        ``feature_version`` refuses what a 3.8 interpreter refuses -- a `match`
        statement, `except*`, a parenthesised context manager -- whatever
        interpreter runs the suite (round 157).
        """
        problems = []
        for path in source_files():
            try:
                ast.parse(read(path), feature_version=OLDEST_PYTHON)
            except SyntaxError as error:
                problems.append("%s:%s: %s"
                                % (os.path.relpath(path, ROOT), error.lineno,
                                   error.msg))
        self.assertEqual([], problems)

    def test_no_builtin_generic_is_subscripted(self):
        """``list[str]`` is a runtime subscript of a builtin: 3.9 and later.

        An annotation is evaluated when the function is defined on 3.8, so this
        is the other half of the promise -- and the repository uses no
        annotations, which is why the list is empty today.
        """
        problems = []
        for path in source_files():
            tree = ast.parse(read(path))
            for node in ast.walk(tree):
                if (isinstance(node, ast.Subscript)
                        and isinstance(node.value, ast.Name)
                        and node.value.id in BUILTIN_GENERICS):
                    problems.append("%s:%d subscripts %s"
                                    % (os.path.relpath(path, ROOT), node.lineno,
                                       node.value.id))
        self.assertEqual([], problems)

    def test_no_stdlib_name_added_after_38_is_used(self):
        """The syntax rule cannot see a *function* that arrived later."""
        problems = []
        for path in source_files():
            tree = ast.parse(read(path))
            for node in ast.walk(tree):
                name = None
                if isinstance(node, ast.Attribute):
                    name = node.attr
                elif isinstance(node, ast.Name):
                    name = node.id
                elif isinstance(node, ast.alias):
                    name = (node.asname or node.name).split(".")[-1]
                for late, what in LATE_NAMES:
                    if name == late:
                        problems.append("%s:%d uses %s (%s)"
                                        % (os.path.relpath(path, ROOT),
                                           node.lineno, late, what))
        self.assertEqual([], problems)


if __name__ == "__main__":
    unittest.main()
