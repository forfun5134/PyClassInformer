"""Three rules about the source itself: no import nobody reads, no module
constant nobody reads, and the Python the README promises.

The offline suite is the only gate this repository has, so a rule whose tool
nobody runs is a rule that goes stale: three unused imports sat in ``tests/``
until round 157, ``ida_compat.IS_IDA_95_OR_LATER`` was defined, documented and
read by nothing but the test that asserted its value until round 163, and the
README's "tested on Python 3.8" had nothing behind it but care.  All three rules
below are stdlib-only and read the syntax tree, so an import wrapped over three
lines is seen as well as a one-line one.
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


def exported(tree):
    """The names an ``__all__`` of this module lists: meant to be read outside."""
    found = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Assign):
            continue
        if not any(isinstance(target, ast.Name) and target.id == "__all__"
                   for target in node.targets):
            continue
        if not isinstance(node.value, (ast.List, ast.Tuple)):
            continue
        for element in node.value.elts:
            if isinstance(element, ast.Constant) and isinstance(element.value, str):
                found.add(element.value)
    return found


def unread_constants(sources):
    """``[(index, name)]`` for every module-level name no source reads.

    ``sources`` is one source text per file of the package, so a constant read
    from another module of it counts as read -- by name (``from x import C``)
    or through the module (``x.C``).  A module-level assignment nobody reads is
    a decision someone wrote down and then did not take; the name alone still
    looks like an answer (``IS_IDA_95_OR_LATER``), which is why it is worth a
    red check rather than a comment.
    """
    trees = [ast.parse(text) for text in sources]
    read = set()
    for tree in trees:
        read |= exported(tree)
        for node in ast.walk(tree):
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                read.add(node.id)
            elif isinstance(node, ast.Attribute):
                read.add(node.attr)
            elif isinstance(node, ast.ImportFrom):
                for alias in node.names:
                    read.add(alias.asname or alias.name)
    problems = []
    for index, tree in enumerate(trees):
        for node in tree.body:
            if isinstance(node, ast.Assign) and len(node.targets) == 1:
                target = node.targets[0]
            elif isinstance(node, ast.AnnAssign):
                target = node.target
            else:
                continue
            if not isinstance(target, ast.Name) or target.id in read:
                continue
            if target.id.startswith("__") and target.id.endswith("__"):
                # ``__all__`` is read by the importer, not by this package
                continue
            problems.append((index, target.id))
    return problems


def plugin_sources():
    """``[(path, text)]`` for the files IDA loads: the package and the plugin."""
    paths = [os.path.join(ROOT, "pyclassinformer_plugin.py")]
    package = os.path.join(ROOT, "pyclassinformer")
    paths += [os.path.join(package, name) for name in sorted(os.listdir(package))
              if name.endswith(".py")]
    return [(os.path.relpath(path, ROOT), read(path)) for path in paths]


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

    def test_no_module_constant_is_written_in_vain(self):
        """A constant nothing reads is a stale answer, not a decision.

        ``ida_compat.IS_IDA_95_OR_LATER`` was documented as "9.5 added
        ``XREF_EXACT``", and the line that uses the flag asks the module for it
        (``XREF_EXACT = getattr(...)``) instead, so the constant answered a
        question nothing asked -- while the test of it asserted the value and
        said the module was right.  Round 163 removed it; the rule is here so
        the next one is a red check.
        """
        sources = plugin_sources()
        problems = ["%s defines %s and nothing reads it" % (sources[index][0], name)
                    for index, name in unread_constants([text for _, text in sources])]
        self.assertEqual([], problems)

    def test_the_rule_still_sees_a_constant_nobody_reads(self):
        """A scanning rule that cannot fail is a rule that proves nothing."""
        # ``TIMEOUT`` is read -- by ``OTHER``, which nothing reads
        self.assertEqual([(0, "OTHER")],
                         unread_constants(["TIMEOUT = 30\nOTHER = TIMEOUT\n"]))
        # a read in another module of the package, by name or through it
        self.assertEqual([], unread_constants(
            ["TIMEOUT = 30\n", "from a import TIMEOUT\nprint(TIMEOUT)\n"]))
        self.assertEqual([], unread_constants(
            ["TIMEOUT = 30\n", "import a\nprint(a.TIMEOUT)\n"]))
        # a name an ``__all__`` lists is meant for a caller outside the package
        self.assertEqual([], unread_constants(
            ['TIMEOUT = 30\n__all__ = ["TIMEOUT"]\n']))
        # ... and an annotated constant is a constant too
        self.assertEqual([(0, "TIMEOUT")], unread_constants(["TIMEOUT: int = 30\n"]))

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
