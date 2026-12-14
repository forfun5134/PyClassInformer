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
import contextlib
import io
import json
import os
import pathlib
import re
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
TOOLS_DIR = os.path.join(ROOT, "tools")

#: what a scope can be: a name imported in one is used if it is loaded in it or
#: in a scope nested inside it (a function body uses the module's imports)
BLOCKS = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)

#: the Python the README promises: `(3, 8)` lets `ast.parse` refuse syntax that
#: only a later interpreter accepts
OLDEST_PYTHON = (3, 8)

#: the standard library names added after 3.8 that this repository could reach
#: for: the syntax rule catches `match`, `except*` and friends, not a *function*
BUILTIN_GENERICS = ("list", "dict", "set", "tuple", "frozenset", "type")

#: ``(module, attribute) -> since``: flagged only when the receiver is the
#: module, because ``os.walk`` and ``ast.walk`` are as old as the walk itself and
#: ``pathlib.Path.walk`` is 3.12 -- a name-only table would refuse both
LATE_ATTRIBUTES = {
    ("math", "lcm"): "3.9", ("math", "nextafter"): "3.9", ("math", "ulp"): "3.9",
    ("math", "exp2"): "3.11", ("math", "sumprod"): "3.12",
    ("functools", "cache"): "3.9",
    ("itertools", "pairwise"): "3.10", ("itertools", "batched"): "3.12",
    ("ast", "unparse"): "3.9", ("random", "randbytes"): "3.9",
    ("asyncio", "to_thread"): "3.9", ("hashlib", "file_digest"): "3.11",
    ("os", "waitstatus_to_exitcode"): "3.9", ("sys", "monitoring"): "3.12",
    ("datetime", "UTC"): "3.11", ("enum", "StrEnum"): "3.11",
    ("typing", "Self"): "3.11", ("typing", "Annotated"): "3.9",
    ("typing", "TypeVarTuple"): "3.11", ("typing", "override"): "3.12",
    ("importlib.resources", "files"): "3.9",
}

#: a module that arrived after 3.8, by any of the names it can be imported under
LATE_MODULES = {"graphlib": "3.9", "zoneinfo": "3.9", "tomllib": "3.11"}

#: names that cannot be anything else in this repository -- no other object it
#: touches has a ``removeprefix`` or an ``is_relative_to``
LATE_NAMES = {
    "removeprefix": "str.removeprefix, 3.9",
    "removesuffix": "str.removesuffix, 3.9",
    "bit_count": "int.bit_count, 3.10",
    "is_relative_to": "Path.is_relative_to, 3.9",
    "readlink": "Path.readlink, 3.9",
    "with_stem": "Path.with_stem, 3.9",
    "add_note": "BaseException.add_note, 3.11",
    "ExceptionGroup": "ExceptionGroup, 3.11",
    "BaseExceptionGroup": "BaseExceptionGroup, 3.11",
}


def module_names(tree):
    """``{local name: dotted module}`` for the imports of one file."""
    found = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                found[alias.asname or alias.name.split(".")[0]] = (
                    alias.asname and alias.name or alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            for alias in node.names:
                found[alias.asname or alias.name] = node.module + "." + alias.name
    return found


def late_uses(source, path):
    """Every way ``source`` reaches past Python 3.8, as lines of text."""
    tree = ast.parse(source, path)
    modules = module_names(tree)
    problems = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                if root in LATE_MODULES:
                    problems.append("%s:%d imports %s (%s)" % (
                        path, node.lineno, root, LATE_MODULES[root]))
        elif isinstance(node, ast.ImportFrom) and node.module:
            root = node.module.split(".")[0]
            if root in LATE_MODULES:
                problems.append("%s:%d imports %s (%s)" % (
                    path, node.lineno, root, LATE_MODULES[root]))
        name = None
        if isinstance(node, ast.Attribute):
            name = node.attr
            # ``math.lcm`` is a receiver of one Name, ``importlib.resources.files``
            # of two: the whole dotted receiver is tried, then its root module
            parts = [node.attr]
            receiver = node.value
            while isinstance(receiver, ast.Attribute):
                parts.insert(0, receiver.attr)
                receiver = receiver.value
            if isinstance(receiver, ast.Name):
                root = modules.get(receiver.id, receiver.id).split(".")[0]
                keys = [(".".join([root] + parts[:-1]), node.attr),
                        (root, node.attr)]
                for key in keys:
                    if key in LATE_ATTRIBUTES:
                        problems.append("%s:%d uses %s.%s (%s)" % (
                            path, node.lineno, key[0], key[1],
                            LATE_ATTRIBUTES[key]))
                        break
        elif isinstance(node, ast.Name):
            name = node.id
        if name in LATE_NAMES:
            problems.append("%s:%d uses %s (%s)" % (
                path, node.lineno, name, LATE_NAMES[name]))
    return problems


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


def unclosed_handles(source):
    """The ``open()`` calls of ``source`` that nothing closes, as line numbers.

    An ``open()`` outside a ``with`` leaves the handle to the garbage collector.
    On Windows -- where IDA runs -- the file stays locked until then, and the
    suite printed seventy-two ``ResourceWarning: unclosed file`` lines before
    round 181 counted them.  ``open(...).close()`` is closed and is allowed.
    """
    tree = ast.parse(source)
    inside = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.With):
            for item in node.items:
                inside.add(id(item.context_expr))
    closed = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and node.attr == "close" \
                and isinstance(node.value, ast.Call):
            closed.add(id(node.value))
    bad = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) \
                and node.func.id == "open" \
                and id(node) not in inside and id(node) not in closed:
            bad.append(node.lineno)
    return sorted(bad)


#: the words the spelling job of the repository is told to ignore, and why each
#: one is not a typo.  A word here that the tree no longer contains is a stale
#: exception, and this list is compared with the workflow and with the tree
#: (round 182: the job had been failing on every push since ``ptd`` and
#: ``referers`` were written, and nothing in the repository ran it)
IGNORED_SPELLINGS = {
    "struc": "IDA's own spelling: idc.add_struc(), del_struc()",
    "ptd": "ptr_type_data_t, the local of _ptr_to()",
    "referers": "the key of report version 1, quoted on purpose",
}


def ignored_words(text):
    """``[word]`` of ``ignore_words_list`` in the workflow ``text``."""
    import re
    match = re.search(r"ignore_words_list:\s*(\S+)", text)
    return match.group(1).split(",") if match else []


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


#: the module-level numbers that are a *reading* of a header and not a choice
#: of this code: the bit flags of MSVC's ``rtti.h`` -- the flags of a
#: class-hierarchy descriptor and of a base-class descriptor.  §5 of the
#: inventory quotes each family once, with the header it comes from.
#: (``ida_compat.MEMBER_*`` is not on this list: those four are the kinds of
#: member this code knows how to describe, so a fifth is a thing to notice.)
FLAG_PREFIXES = ("CHD_", "BCD_")

#: a colour is an `0xAARRGGBB` packing, not a bound: the tool's ``literals``
#: walk already leaves the colour defaults alone for the same reason
FIRST_COLOUR = 0xff000000


def named_numbers(sources):
    """``[(path, name, value)]`` for every module-level integer constant.

    A number written inside a function is either a local step or one of the
    bounds the ``literals`` walk of ``tools/inventory_check.py`` already
    reports (it reads *default arguments*, and since round 196 the integer a
    comparison holds something to).  A number with a name is the other shape: a
    module-level ``NAME = 240`` that a reader will find by grepping and that no
    walk asked about -- until round 195, where five of them (``MAX_ROLES``,
    ``EXPORT_VERSION``, ``ENTRY_COUNT``, ``WATCH_INTERVAL_MS``, ``WATCH_LOOKS``)
    had no sentence in the inventory at all.

    The flag families and the colours are left out: their values are read from
    the headers, not chosen here, and §5 says so in one row each.
    """
    found = []
    for path, text in sources:
        for node in ast.parse(text).body:
            if not isinstance(node, ast.Assign) or len(node.targets) != 1:
                continue
            target = node.targets[0]
            if not isinstance(target, ast.Name):
                continue
            value = node.value
            if not isinstance(value, ast.Constant):
                continue
            number = value.value
            if not isinstance(number, int) or isinstance(number, bool):
                continue
            if number >= FIRST_COLOUR or target.id.startswith(FLAG_PREFIXES):
                continue
            found.append((path, target.id, number))
    return found


def slot_limit_numbers(text):
    """Every ``the N-slot limit`` of one file's text, as integers."""
    import re
    return [int(number) for number in
            re.findall(r"the (\d+)-slot limit", text)]


def slot_limit_complaints(text, limit, name="sample.py"):
    """``[(name, number)]``: the sentences naming a limit other than ``limit``."""
    return [(name, number) for number in slot_limit_numbers(text)
            if number != limit]


#: a §5 row's first cell: ``240``, ``1000``, ``10``, ``0``-``3`` or ``"1.1"``
FIVE_LITERAL = re.compile(r"^`([^`]+)`$")

#: a §5 row's site cell, three shapes: ``module.NAME``, ``module.func(arg=N)``,
#: and a bare ``NAME`` beside the ``module.py:NNN`` citation that resolves it
FIVE_DOTTED = re.compile(r"\b([a-z_][a-z_0-9]*)\.([A-Z][A-Z_0-9]*)\b")
FIVE_BARE = re.compile(r"`([A-Z][A-Z_0-9]*)`")
FIVE_CALL = re.compile(r"\b([a-z_0-9]+(?:\.[A-Za-z_0-9]+)*)\.([a-z_0-9]+)"
                       r"\(([a-z_0-9]+)=([0-9]+)")
FIVE_CITATION = re.compile(r"([a-z_0-9]+)\.py:")


def section_five(text):
    """``[[cell, ...]]``: the rows of the inventory's §5 table."""
    start = text.index("## 5. Hard-coded numbers")
    section = text[start:text.index("## 6. ", start)]
    rows = []
    for line in section.splitlines():
        if not line.startswith("| ") or line.startswith("| ---"):
            continue
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if len(cells) < 2 or cells[0] == "Literal":
            continue
        rows.append(cells)
    return rows


def five_sites(text):
    """``{(module, line)}``: every line of the package §5's table cites.

    A row cites its site three ways -- ``pci_utils.py:588``, the bare ``:1323``
    that continues the file named before it, and the range ``:294-297`` -- and
    all three are read here, because the question a site answers is which line
    the number is on (round 209).
    """
    start = text.index("## 5. Hard-coded numbers")
    section = text[start:text.index("## 6. ", start)]
    sites = set()
    for line in section.split("\n"):
        if not line.startswith("| ") or line.startswith("| ---"):
            continue
        module = None
        for match in re.finditer(
                r"([a-z_0-9]+\.py):(\d+)(?:-(\d+))?|:(\d+)(?:-(\d+))?", line):
            if match.group(1):
                module = match.group(1)
                low, high = int(match.group(2)), match.group(3)
            else:
                if module is None:
                    continue
                low, high = int(match.group(4)), match.group(5)
            high = int(high) if high else low
            if not module.endswith(".py") or module.startswith("test_"):
                continue
            for number in range(low, high + 1):
                sites.add((module, number))
    return sites


def arithmetic_literals(text):
    """``[(line, value)]``: the numbers an operator scales something by.

    The `literals` walk of `tools/inventory_check.py` reads a default argument
    and a comparison; round 192 read every integer literal of the package by
    hand.  A number an operator multiplies, divides, shifts or masks with was
    in neither list: ``udm.offset // 8`` is the type system's bit-to-byte unit,
    ``ver // 100`` the two digits of ``IDA_SDK_VERSION``, ``"=" * 78`` the
    width of a rule -- and §5 is the table that is supposed to hold them
    (round 209).  ``0``/``1``/``2``/``-1`` are indexes and states, and a colour
    is a colour: neither is a bound.
    """
    found = []
    for node in ast.walk(ast.parse(text)):
        if not isinstance(node, (ast.BinOp, ast.AugAssign)):
            continue
        if isinstance(node, ast.BinOp):
            operands = (node.left, node.right)
        else:
            operands = (node.value,)
        for side in operands:
            if (isinstance(side, ast.Constant) and isinstance(side.value, int)
                    and not isinstance(side.value, bool)
                    and side.value not in (-1, 0, 1, 2)
                    and side.value < 0xff000000):
                found.append((node.lineno, side.value))
    return sorted(set(found))


def five_literals(cell):
    """The values a row's first cell names: ints, a range, and quoted strings."""
    found = re.findall(r"`([^`]+)`", cell)
    if len(found) == 2 and cell.strip().startswith("`%s`-`%s`" % tuple(found)):
        low, high = (int(number, 0) for number in found)   # `0`-`3` is four kinds
        return list(range(low, high + 1))
    values = []
    for number in found:
        try:
            values.append(int(number, 0))
        except ValueError:
            values.append(number.strip('"'))
    return values


def five_literal(node):
    """The value of a literal expression, or ``None`` when it is not one.

    ``ast.literal_eval`` raises for the default of a function that is not a
    literal, and a handler around it would be a silent one -- the rule of
    `tests/test_silent_handlers.py` caught this function's first version
    (round 199).  The two shapes a §5 row is written from are a constant and a
    negated constant, and anything else is not a number to compare.
    """
    import ast
    if isinstance(node, ast.Constant):
        return node.value
    if (isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub)
            and isinstance(node.operand, ast.Constant)
            and isinstance(node.operand.value, (int, float))):
        return -node.operand.value
    return None


def five_values(module, text):
    """``({(module, NAME): value}, {(module, function, argument): value})``."""
    import ast
    constants = {}
    defaults = {}
    tree = ast.parse(text)
    for node in tree.body:
        if (isinstance(node, ast.Assign) and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name)):
            value = five_literal(node.value)
            if isinstance(value, (int, str)):
                constants[(module, node.targets[0].id)] = value
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        arguments = node.args.args[-len(node.args.defaults):]
        for name, node_default in zip(arguments, node.args.defaults):
            value = five_literal(node_default)
            if isinstance(value, (int, float)):
                defaults[(module, node.name, name.arg)] = value
    return constants, defaults


def five_site_values(cell, tables):
    """The values a row's site cell names, resolved from the syntax trees."""
    constants, defaults = tables
    values = []
    module = None
    for match in FIVE_DOTTED.finditer(cell):
        module, name = match.group(1), match.group(2)
        if (module, name) in constants:
            values.append(constants[(module, name)])
    for match in FIVE_BARE.finditer(cell):
        name = match.group(1)
        for candidate in (module,) + tuple(FIVE_CITATION.findall(cell)):
            if candidate and (candidate, name) in constants:
                values.append(constants[(candidate, name)])
                break
    for match in FIVE_CALL.finditer(cell):
        # `pci_utils.utils.get_strlit(max_len=8192)`: the module is the first
        # name of the path, the function is the last one before the bracket
        module_name = match.group(1).split(".")[0]
        key = (module_name, match.group(2), match.group(3))
        if key in defaults:
            values.append(defaults[key])
    # `.MEMBER_PTR` and the like: a dotted name whose module is earlier in the cell
    for match in re.finditer(r"`\.([A-Z][A-Z_0-9]*)`", cell):
        if module and (module, match.group(1)) in constants:
            values.append(constants[(module, match.group(1))])
    return values


def python_guesses(text):
    """The lines where a file guesses which Python it is running on.

    A module that wants to run on both Python 2 and 3 cannot write
    ``except ModuleNotFoundError`` -- the name does not exist before 3.6 -- so
    four modules of this package read it and, if it is not there, assigned
    ``ImportError`` to it.  This plugin is Python 3 only (``README``:
    "Python 3.x"), and ``ModuleNotFoundError`` arrived in 3.6, below the 3.8
    floor the syntax is held to, so those four ``try`` blocks were dead code
    that only a Python that cannot run the plugin would ever enter (round 208).
    The line numbers of the two shapes are what a test reports.
    """
    found = []
    for node in ast.walk(ast.parse(text)):
        if isinstance(node, ast.Try) and len(node.body) == 1:
            body = node.body[0]
            if (isinstance(body, ast.Expr) and isinstance(body.value, ast.Name)
                    and body.value.id == "ModuleNotFoundError"):
                found.append(node.lineno)
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if (isinstance(target, ast.Name)
                        and target.id == "ModuleNotFoundError"):
                    found.append(node.lineno)
    return sorted(set(found))


def test_catalogue(tests_dir):
    """``{file: every test name and class the file defines}``."""
    found = {}
    for path in sorted(os.listdir(tests_dir)):
        if not path.endswith(".py"):
            continue
        tree = ast.parse(read(os.path.join(tests_dir, path)))
        found[path] = {node.name for node in ast.walk(tree)
                       if isinstance(node, (ast.FunctionDef, ast.ClassDef))}
    return found


def five_test_complaints(text, tests_dir):
    """``[(row, what)]``: §5's fifth column, read against the tests it names.

    The column was prose for eight rounds: it says *which* test holds each
    bound (`test_ui.py` `test_a_long_name_is_shortened_but_stays_unique`), and
    nothing answered whether that test is still there, or whether
    ``test_rtti.py:531`` is still the line the row means.  A renamed test or a
    shifted file leaves the row claiming a proof it no longer has -- the shape
    of round 209's two rows that described code that was not there (round 218).
    """
    catalogue = test_catalogue(tests_dir)
    stems = {path[:-3] for path in catalogue}
    complaints = []
    for index, cells in enumerate(section_five(text), 1):
        tokens = re.findall(r"`([^`]+)`", cells[4])
        files, pool = set(), set()
        for token in tokens:
            base = token[:-3] + ".py" if token.endswith(".py") else token + ".py"
            if base in catalogue:
                files.add(base)
                pool |= catalogue[base]
        for token in tokens:
            if token.endswith(".py") or token in stems or ":" in token:
                continue
            if token.startswith("test_") and token not in pool:
                complaints.append((index, "no such test: " + token))
            elif token.startswith("Test") and token not in pool:
                complaints.append((index, "no such class: " + token))
        for match in re.finditer(r"`?(test_[a-z_0-9]+)\.py:(\d+)(?:-(\d+))?", cells[4]):
            name = match.group(1) + ".py"
            if name not in catalogue:
                complaints.append((index, "no such file: " + name))
                continue
            lines = read(os.path.join(tests_dir, name)).split("\n")
            low = int(match.group(2))
            high = int(match.group(3) or low)
            if high > len(lines):
                complaints.append((index, "line past the end of %s: %d" % (name, high)))
                continue
            text_of = [lines[number - 1].strip() for number in range(low, high + 1)]
            if not any(line and not line.startswith("#") for line in text_of):
                complaints.append((index, "%s:%d holds no code" % (name, low)))
    return complaints


class TestTheTestsSectionFiveNames(unittest.TestCase):
    """§5's fifth column names the test that holds each bound (round 218).

    The first column was compared with the code in round 199 and the site of
    each row in round 209; the *test* the row offers as its proof was never
    read.  25 rows name the test files, functions, classes and line numbers that
    hold them, and every one of them is asked here for the thing it claims.
    """

    def setUp(self):
        self.text = read(os.path.join(ROOT, "docs", "inventory.md"))
        self.tests = os.path.join(ROOT, "tests")

    def test_every_test_the_table_names_is_there(self):
        complaints = five_test_complaints(self.text, self.tests)
        self.assertEqual([], complaints)

    def test_the_walk_reads_every_row(self):
        rows = section_five(self.text)
        self.assertEqual(25, len(rows))
        named = [cells for cells in rows if "test_" in cells[4] or "Test" in cells[4]]
        self.assertGreaterEqual(len(named), 20)

    def test_a_row_whose_test_is_gone_is_refused(self):
        broken = self.text.replace("`test_the_record_says_what_it_is`",
                                   "`test_the_record_says_what_it_was`", 1)
        self.assertIn("test_the_record_says_what_it_was", broken)
        complaints = five_test_complaints(broken, self.tests)
        self.assertEqual(1, len(complaints), complaints)
        self.assertIn("no such test: test_the_record_says_what_it_was", complaints[0][1])

    def test_a_row_whose_file_is_gone_is_refused(self):
        #: split so that the citation walk of `tools/sdk_check.py` does not read
        #: this doctored name as a citation of a file of the SDK
        missing = "test_notations" + ".py:1102"
        broken = self.text.replace("`test_annotation.py:1300`", "`" + missing + "`", 1)
        complaints = five_test_complaints(broken, self.tests)
        self.assertEqual(1, len(complaints), complaints)
        self.assertIn("no such file: test_notations.py", complaints[0][1])

    def test_a_line_past_the_end_is_refused(self):
        #: split for the same reason as the file name above
        too_far = "`test_rtti.py:" + "999999`"
        broken = self.text.replace("`test_rtti.py:531`", too_far, 1)
        complaints = five_test_complaints(broken, self.tests)
        self.assertEqual(1, len(complaints), complaints)
        self.assertIn("past the end of test_rtti.py", complaints[0][1])


class TestTheMutationsOfSectionFive(unittest.TestCase):
    """Move each number of §5, and the row's own test has to notice (round 225).

    Round 218 asked whether the test each row names is still *there*.  A test
    can be there and not hold the number: the row for the alignment mask named
    a test that wrote a locator pointer whose low bits were ``10``, which ``& 3``
    and ``& 7`` both refuse, so the mask could have been the wrong one and the
    test would have gone on passing.  ``tools/bounds_check.py`` is the table of
    24 mutations that answers it -- 22 rows must go red, and the two whose rows
    say no test reads the number must stay green -- and ``check`` (the table
    against the tree and against §5, no test run) is what these tests call.
    """

    def setUp(self):
        import sys
        sys.path.insert(0, TOOLS_DIR)
        import bounds_check
        self.bounds_check = bounds_check

    def test_the_table_holds_the_tree(self):
        self.assertEqual([], self.bounds_check.problems(ROOT))

    def test_every_row_of_the_table_has_a_mutation(self):
        self.assertEqual(25, len(self.bounds_check.CASES))
        self.assertEqual(25, len(self.bounds_check.rows(ROOT)))

    def test_every_edit_of_a_multi_site_row_is_its_own_mutation(self):
        """A case that moves three lines cannot say which one the test saw.

        Seven rows of §5 name more than one site, and moving them together let
        the first site hide the rest: round 227's `sites` command moves each edit
        alone, and two of the eighteen were held only by a sibling (round 227).
        """
        multi = [case for case in self.bounds_check.CASES if len(case.edits) > 1]
        self.assertEqual(7, len(multi))
        self.assertEqual(18, sum(len(case.edits) for case in multi))

    def test_the_edges_are_all_killed_but_the_one_that_cannot_differ(self):
        """The operators are moved too (round 226).

        A bound has two halves: the value and the comparison.  Nine of the
        thirteen comparisons were already held at the edge by a test that drives
        the value itself; three had no test at the edge and have one now; and
        one -- the folder name's ``>`` -- cannot be told apart, because the cut
        it guards would cut nothing.  That one is allowed to survive, and only
        that one.
        """
        self.assertEqual(13, len(self.bounds_check.EDGES))
        same = [case.title for case in self.bounds_check.EDGES
                if case.expect == "same"]
        self.assertEqual(["a name of exactly 240"], same)
        self.assertEqual(["killed"], sorted({case.expect
                                             for case in self.bounds_check.EDGES
                                             if case.title != same[0]}))

    def test_only_the_two_cosmetic_rows_are_meant_to_survive(self):
        survivors = [case.title for case in self.bounds_check.CASES
                     if case.expect == "survives"]
        self.assertEqual(["a column width", "the 78-column rule"], survivors)

    def test_a_site_line_that_no_longer_holds_its_literal_is_refused(self):
        import shutil
        import tempfile
        folder = tempfile.mkdtemp(prefix="bounds-teeth-")
        try:
            shutil.copytree(ROOT, os.path.join(folder, "tree"),
                            ignore=shutil.ignore_patterns(".git", "__pycache__",
                                                          "*.pyc"))
            dirty = os.path.join(folder, "tree", "pyclassinformer", "pci_utils.py")
            text = read(dirty).replace("return (colptr & 3) == 0",
                                       "return (colptr & 3) == 1", 1)
            with open(dirty, "w", encoding="utf-8") as handle:
                handle.write(text)
            complaints = self.bounds_check.problems(os.path.join(folder, "tree"))
            self.assertEqual(1, len(complaints), complaints)
            self.assertIn("does not say", complaints[0])
            self.assertIn("pci_utils.py:588", complaints[0])
            # and a row taken out of §5 leaves a case with no row
            table = os.path.join(folder, "tree", "docs", "inventory.md")
            doc = read(table)
            start = doc.index("| `128` |")
            end = doc.index("\n", start) + 1
            with open(table, "w", encoding="utf-8") as handle:
                handle.write(doc[:start] + doc[end:])
            complaints = self.bounds_check.problems(os.path.join(folder, "tree"))
            #: the row the dark threshold is cited by is named by a number case
            #: and by an edge case, so both lose their row -- and the site line
            #: that was doctored is the third complaint
            self.assertEqual(3, len(complaints), complaints)
            self.assertEqual(2, len([_ for _ in complaints
                                     if "§5 no longer names" in _]), complaints)
            self.assertTrue(any("does not say" in _ for _ in complaints),
                            complaints)
        finally:
            shutil.rmtree(folder, ignore_errors=True)



class TestTheValuesOfSectionFive(unittest.TestCase):
    """§5 quotes each number twice: once in the code, once in its table.

    Round 195 gave every module constant a sentence, and round 198 gave the
    prose counts a test, but §5's *first column* -- the value -- was a hand
    copy of seventeen numbers, and ``TestTheNamedNumbers`` only asks whether
    the name is somewhere in the document.  The value in the table and the
    value in the code could disagree with the suite green: a round that changed
    ``MAX_ROLES`` or a default argument would leave the table describing a
    bound this code does not have, and the behavioural test around it would
    only say that *something* changed (round 199).
    """

    def setUp(self):
        self.tables = {}
        for path, text in plugin_sources():
            module = os.path.basename(path)[:-3]
            self.tables[module] = five_values(module, text)
        self.inventory = read(os.path.join(ROOT, "docs", "inventory.md"))

    def merged(self):
        constants, defaults = {}, {}
        for pair in self.tables.values():
            constants.update(pair[0])
            defaults.update(pair[1])
        return constants, defaults

    def test_the_cells_are_read_three_ways(self):
        self.assertEqual([240], five_literals("`240`"))
        self.assertEqual([1000, 10], five_literals("`1000`, `10`"))
        self.assertEqual([0, 1, 2, 3], five_literals("`0`-`3`"))
        self.assertEqual(["1.1"], five_literals('`"1.1"`'))

    def test_the_table_and_the_code_agree(self):
        tables = self.merged()
        checked = 0
        for cells in section_five(self.inventory):
            literals = five_literals(cells[0])
            if not literals:
                continue            # "the CHD_* and BCD_* bits": no value to compare
            values = five_site_values(cells[1], tables)
            if not values:
                continue            # a literal inside a function, not a name
            self.assertEqual(sorted(literals, key=str), sorted(values, key=str),
                             "§5 row disagrees with the code: " + cells[0]
                             + " | " + cells[1])
            checked += 1
        self.assertGreaterEqual(checked, 10,
                                "§5's table was not read: %d rows compared" % checked)

    def test_a_row_that_disagrees_is_refused(self):
        """The defect this closes: a table that says a number the code does not."""
        tables = self.merged()
        cells = ["`241`", "`mc_tree.MAX_FOLDER_NAME` (`:63`)"]
        self.assertEqual([240], five_site_values(cells[1], tables))
        self.assertNotEqual(five_literals(cells[0]),
                            five_site_values(cells[1], tables))

    def test_the_cited_line_holds_the_name(self):
        """§5's ``(`:84`)`` is a citation of a line, and a line moves.

        Every row that names a module constant also says where it is, in that
        module: ``mc_tree.MAX_FOLDER_NAME (`:84`)``.  A round that edits the
        file above the constant leaves the citation pointing at whatever is
        there now, and nothing read those 84s -- the header citations have
        `sdk_check citations`, the Python ones had nothing (round 199).
        """
        sources = {}
        for path, text in plugin_sources():
            sources[os.path.basename(path)[:-3]] = text.split("\n")
        checked = 0
        for cells in section_five(self.inventory):
            dotted = FIVE_DOTTED.findall(cells[1])
            lines = re.findall(r":(\d+)", cells[1].replace("`", ""))
            if not dotted or not lines:
                continue
            for module, name in dotted:
                self.assertIn(module, sources, "§5 cites a module that is not here: "
                              + module)
                number = int(lines[0])
                self.assertLessEqual(number, len(sources[module]),
                                     "§5 cites {}.py:{} and the file has {} "
                                     "lines".format(module, number,
                                                    len(sources[module])))
                self.assertIn(name, sources[module][number - 1],
                              "§5 says {}.{} is at {}:{}, and that line "
                              "does not have the name".format(
                                  module, name, module, number))
                checked += 1
        self.assertGreaterEqual(checked, 8,
                                "§5 cites no line: %d checked" % checked)

    def test_every_number_an_operator_scales_is_on_the_table(self):
        """A number inside an expression, which no list had ever held.

        `tools/inventory_check.py` reads two shapes of literal -- a default
        argument and one side of a comparison -- and round 192 read the rest by
        hand.  What neither covered is a number an operator scales by: the
        type system's bit-to-byte ``8``, the ``100``/``10`` of
        ``IDA_SDK_VERSION``'s two digits, the ``3`` an address is masked with,
        the ``78``-column rule.  They are §5's business, and §5 did not have
        rows for two of them and cited one site of another (round 209).
        """
        sites = five_sites(self.inventory)
        problems = []
        for path, text in plugin_sources():
            module = os.path.basename(path)
            for line, value in arithmetic_literals(text):
                if (module, line) not in sites:
                    problems.append("%s:%d scales by %d and §5 cites no such line"
                                    % (module, line, value))
        self.assertEqual([], problems)

    def test_the_rule_still_sees_a_number_a_shift_scales(self):
        """A scanning rule that cannot fail is a rule that proves nothing."""
        self.assertEqual([(1, 8)], arithmetic_literals("x = y // 8\n"))
        self.assertEqual([(1, 255)], arithmetic_literals("x = y & 0xff\n"))
        # a state, an index and a colour are not bounds
        self.assertEqual([], arithmetic_literals("x = y + 1\n"))
        self.assertEqual([], arithmetic_literals("x = y * 2\n"))
        self.assertEqual([], arithmetic_literals("x = y | 0xff000000\n"))

    def test_every_site_cell_names_something_that_exists(self):
        """A row may quote a constant or a default; the name has to be there.

        The other direction of the same rule: a renamed constant would leave
        §5's site cell pointing at nothing, and the table would read as if this
        code had a bound it does not (round 199).
        """
        constants, defaults = self.merged()
        for cells in section_five(self.inventory):
            for module, name in FIVE_DOTTED.findall(cells[1]):
                self.assertIn((module, name), constants,
                              "§5 names {}.{} and there is no such number".format(
                                  module, name))
            for path, function, argument, _value in FIVE_CALL.findall(cells[1]):
                module = path.split(".")[0]
                self.assertIn((module, function, argument), defaults,
                              "§5 names {}({}={}) and there is no such "
                              "default".format(function, argument, _value))


class TestTheNumberInTheSentence(unittest.TestCase):
    """A sentence that spells a number the code chooses.

    ``pci_port.py`` and ``pci_report.py`` both describe the walk's stop with
    "the 8192-slot limit", which is the default of
    ``pci_utils.get_vtbl_methods(max_entries=8192)``: two documents naming a
    number the code owns, and nothing comparing them.  A round that changed the
    default would leave both sentences describing a limit the walk no longer
    has, in prose a user reads, with no walk or test to say so (round 197).
    """

    #: the two files whose prose spells the limit out
    PROSE = ("pyclassinformer/pci_port.py", "pyclassinformer/pci_report.py")

    def limit(self):
        """The ``max_entries`` default of ``get_vtbl_methods``, from its source."""
        tree = ast.parse(read(os.path.join(ROOT, "pyclassinformer", "pci_utils.py")))
        for node in ast.walk(tree):
            if (isinstance(node, ast.FunctionDef)
                    and node.name == "get_vtbl_methods"):
                defaults = node.args.defaults
                for name, default in zip(node.args.args[-len(defaults):], defaults):
                    if name.arg == "max_entries":
                        return ast.literal_eval(default)
        self.fail("get_vtbl_methods has no max_entries default to compare with")

    def test_the_sentences_that_name_the_slot_limit_print_the_limit(self):
        limit = self.limit()
        self.assertIsInstance(limit, int)
        for name in self.PROSE:
            text = read(os.path.join(ROOT, name))
            self.assertTrue(slot_limit_numbers(text),
                            "{} no longer names the limit".format(name))
            self.assertEqual([], slot_limit_complaints(text, limit, name))

    def test_a_sentence_that_names_another_number_is_a_complaint(self):
        """The defect this closes: prose naming a limit the code does not have."""
        self.assertEqual([("sample.py", 4096)],
                         slot_limit_complaints("the 4096-slot limit", 8192))
        self.assertEqual([], slot_limit_complaints("the 8192-slot limit", 8192))
        self.assertEqual([], slot_limit_complaints("no limit named here", 8192))


class TestTheNamedNumbers(unittest.TestCase):
    """Every number with a name is in the inventory's §5, or the rule is thin.

    §5 was written by hand and the walk behind it reads default arguments only,
    so a module constant could be added and documented nowhere: the five
    ``MAX_ROLES``-class names above were.  This is the rule that closes it --
    the same shape as ``TestTheManifest``, which holds the manifest's version to
    the constant the plugin prints.
    """

    def setUp(self):
        self.sources = plugin_sources()
        self.inventory = read(os.path.join(ROOT, "docs", "inventory.md"))
        self.numbers = named_numbers(self.sources)

    def test_the_walk_finds_the_numbers_with_names(self):
        names = [name for _path, name, _value in self.numbers]
        for name in ("MAX_FOLDER_NAME", "MAX_BASE_CLASSES", "MAX_NAME_LENGTH",
                     "MAX_WARNINGS", "MAX_ROLES", "ENTRY_COUNT",
                     "WATCH_INTERVAL_MS", "WATCH_LOOKS", "FORMAT_VERSION",
                     "EXPORT_VERSION"):
            self.assertIn(name, names)

    def test_a_flag_and_a_colour_are_not_named_numbers(self):
        source = [("sample.py", "MEMBER_PTR = 1\nCHD_MULTINH = 2\n"
                                "DEFAULT_GEN_COLOR = 4294967295\n"
                                "MAX_ROLES = 3\n")]
        self.assertEqual([("sample.py", "MEMBER_PTR", 1),
                          ("sample.py", "MAX_ROLES", 3)],
                         named_numbers(source))

    def test_every_named_number_is_in_the_inventory(self):
        missing = ["%s (%s = %d)" % (name, path, value)
                   for path, name, value in self.numbers
                   if name not in self.inventory]
        self.assertEqual([], missing,
                         "these numbers have no sentence in docs/inventory.md")


#: the file whose class holds the default of every option
OPTION_FILE = "pyclassinformer/pci_config.py"


def option_defaults(sources):
    """``{name: value}`` from the ``pci_config`` class: what an option is when
    nobody says otherwise."""
    import ast
    for path, text in sources:
        if not path.endswith(OPTION_FILE.replace("/", os.sep)) \
                and not path.endswith("pci_config.py"):
            continue
        for node in ast.parse(text).body:
            if not isinstance(node, ast.ClassDef) or node.name != "pci_config":
                continue
            defaults = {}
            for child in node.body:
                if not isinstance(child, ast.Assign) or len(child.targets) != 1:
                    continue
                target = child.targets[0]
                if not isinstance(target, ast.Name):
                    continue
                if isinstance(child.value, ast.Constant) and isinstance(
                        child.value.value, bool):
                    defaults[target.id] = child.value.value
            return defaults
    raise AssertionError("%s has no pci_config class" % OPTION_FILE)


def option_fallbacks(sources):
    """``[(path, line, name, value)]`` for every ``getattr(config, "x", <literal>)``.

    A caller that hands ``run_pci()`` a config object without an option gets the
    fallback, and the fallback is a *second* answer to "what is the default".
    Nine of them are written in the package; the tenth read of an option
    (``pci_config.save()``) takes the name from the loop, so it is not a
    literal and not one of these -- it is the loop over ``OPTIONS``, which the
    options tests already hold to the class.
    """
    import ast
    found = []
    for path, text in sources:
        for node in ast.walk(ast.parse(text)):
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                    and node.func.id == "getattr" and len(node.args) == 3):
                continue
            subject, name, fallback = node.args
            if not (isinstance(subject, ast.Name) and subject.id == "config"):
                continue
            if not isinstance(name, ast.Constant) or not isinstance(name.value, str):
                continue
            if not isinstance(fallback, ast.Constant):
                continue
            found.append((path, node.lineno, name.value, fallback.value))
    return found


def disagreeing_fallbacks(sources, defaults):
    """``[(path, line, name, value, default)]`` where the two answers differ."""
    return [(path, line, name, value, defaults[name])
            for path, line, name, value in option_fallbacks(sources)
            if name in defaults and value != defaults[name]]


class TestTheOptionFallbacks(unittest.TestCase):
    """A fallback that disagrees with the option it is a fallback for.

    ``getattr(config, "annotate", False)`` ran the annotations only when the
    config said so, while ``pci_config.annotate`` is ``True``: a caller passing
    a plain object lost the comments and nothing said so (round 196 -- the one
    fallback of the nine that did not match its class).  The rule is the one
    ``TestTheManifest`` uses for a version: one answer, written once, compared
    with the other copy.
    """

    def setUp(self):
        self.sources = plugin_sources()
        self.defaults = option_defaults(self.sources)

    def test_the_walk_finds_the_fallbacks(self):
        found = option_fallbacks(self.sources)
        names = [name for _path, _line, name, _value in found]
        self.assertGreaterEqual(len(found), 9)
        for name in ("annotate", "rtti", "summary", "verbose", "pdbsyms",
                     "report_only", "export_report", "remember"):
            self.assertIn(name, names)

    def test_a_fallback_that_disagrees_is_flagged(self):
        source = [("sample.py", "value = getattr(config, \"annotate\", False)\n")]
        found = disagreeing_fallbacks(source, {"annotate": True})
        self.assertEqual([("sample.py", 1, "annotate", False, True)], found)

    def test_a_plain_value_is_not_a_fallback(self):
        """``getattr(x, "y")`` and a computed default answer nothing to this."""
        source = [("sample.py", "getattr(config, \"rtti\")\n"
                                "getattr(config, name, False)\n"
                                "getattr(config, \"rtti\", other)\n")]
        self.assertEqual([], option_fallbacks(source))

    def test_every_fallback_is_the_default_of_its_option(self):
        missing = sorted(name for _path, _line, name, _value
                         in option_fallbacks(self.sources)
                         if name not in self.defaults)
        self.assertEqual([], missing, "these are not options of pci_config")
        disagreements = disagreeing_fallbacks(self.sources, self.defaults)
        self.assertEqual([], ["%s:%d %s is %r here and %r in %s"
                              % (path, line, name, value, default, OPTION_FILE)
                              for path, line, name, value, default in disagreements])


class TestTheManifest(unittest.TestCase):
    """``ida-plugin.json``: the file that says how IDA 8.5+ should load this.

    The README's installation section tells a user to copy it beside the plugin,
    and nothing in the repository read it: not its syntax, not the name it
    gives, not the file it points at, not the version it declares -- a version
    the plugin already prints and writes into every report (round 183).
    """

    def setUp(self):
        self.root = ROOT
        self.manifest = json.loads(read(os.path.join(ROOT, "ida-plugin.json")))

    @staticmethod
    def _module_constant(name, path):
        """The value of a module-level ``name = "..."`` without importing it."""
        import ast
        for node in ast.parse(read(path)).body:
            if isinstance(node, ast.Assign) and len(node.targets) == 1:
                target = node.targets[0]
                if isinstance(target, ast.Name) and target.id == name:
                    return ast.literal_eval(node.value)
        raise AssertionError("%s is not in %s" % (name, path))

    def test_it_is_a_descriptor_of_version_one(self):
        self.assertEqual(1, self.manifest["IDAMetadataDescriptorVersion"])
        self.assertEqual(sorted(self.manifest), ["IDAMetadataDescriptorVersion", "plugin"])
        self.assertEqual(sorted(self.manifest["plugin"]),
                         ["entryPoint", "name", "version"])

    def test_the_name_is_the_one_the_plugin_prints(self):
        """``wanted_name`` is what every menu entry and every report says."""
        import ast
        plugin = os.path.join(ROOT, "pyclassinformer_plugin.py")
        wanted = None
        for node in ast.walk(ast.parse(read(plugin))):
            if isinstance(node, ast.Assign) and len(node.targets) == 1:
                target = node.targets[0]
                if isinstance(target, ast.Name) and target.id == "wanted_name":
                    wanted = ast.literal_eval(node.value)
        self.assertIsNotNone(wanted, "the plugin no longer names itself")
        self.assertEqual(wanted, self.manifest["plugin"]["name"])

    def test_the_entry_point_is_a_file_that_defines_the_entry(self):
        """A name with the wrong case is no file at all on Linux."""
        entry = self.manifest["plugin"]["entryPoint"]
        self.assertIn(entry, os.listdir(ROOT))
        text = read(os.path.join(ROOT, entry))
        self.assertIn("def PLUGIN_ENTRY(", text)
        self.assertNotIn(os.sep, entry, "a nested entry point is not what IDA copies")

    def test_the_version_is_the_one_the_reports_carry(self):
        """Two numbers for one plugin: the manifest must not invent its own."""
        version = self._module_constant(
            "PLUGIN_VERSION", os.path.join(ROOT, "pyclassinformer", "pci_report.py"))
        self.assertEqual(version, self.manifest["plugin"]["version"])
        # and the installation section names both files, so a reader can find them
        readme = read(os.path.join(ROOT, "README.md"))
        section = readme[readme.index("## Installation"):readme.index("**Updating an old copy.**")]
        self.assertIn("ida-plugin.json", section)
        self.assertIn(self.manifest["plugin"]["entryPoint"], section)


def leak_a_handle():
    """Open this file and drop the handle: the one shape the watch must catch.

    ``pathlib.Path.open()`` rather than ``open()`` because the rule above reads
    ``open()``: a deliberate leak has to be invisible to the rule, and the pair
    of gates is the point -- the rule reads the text, the watch reads the
    warnings, and neither of them sees a handle a *library* leaks.
    """
    pathlib.Path(__file__).open(encoding="utf-8")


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

    def test_every_open_is_closed(self):
        """A handle nobody closes is a file that stays locked on Windows.

        Round 181 found seventy-two `ResourceWarning: unclosed file` lines in a
        run of the suite -- seventeen in `tools/sdk_check.py` and eight more in
        the tests -- and no rule against them.  This is the rule.
        """
        problems = []
        for path in source_files():
            for line in unclosed_handles(read(path)):
                problems.append("%s:%d" % (os.path.relpath(path, ROOT), line))
        self.assertEqual([], problems)

    def test_the_rule_still_sees_an_unclosed_handle(self):
        """A scanning rule that cannot fail is a rule that proves nothing."""
        self.assertEqual([1], unclosed_handles("text = open('a').read()\n"))
        self.assertEqual([], unclosed_handles("with open('a') as h:\n    t = h.read()\n"))
        self.assertEqual([], unclosed_handles("open('a', 'w').close()\n"))

    def test_the_runner_is_what_fails_a_leaked_handle(self):
        """``-W error::ResourceWarning`` cannot fail it, and never could (r245).

        A file nobody closed is collected in a ``__del__``; a warning raised
        there is reported through ``sys.unraisablehook``, so Python prints the
        traceback and exits **0**.  The workflow's "no unclosed file" step has
        run that command since round 181, so it could not have failed for any of
        the seventy-two handles that round fixed -- and the run that was recorded
        as failing there was one of the two *suite* steps (the repository's
        workflow history: three red runs, none of them that step).  What fails
        now is ``run_tests.py``, which records the warnings and returns 1.
        """
        import run_tests
        leaked = run_tests.watch_resource_warnings(leak_a_handle)
        self.assertEqual(1, len(leaked), [str(w.message) for w in leaked])
        self.assertIn("unclosed file", str(leaked[0].message))
        self.assertIn("test_hygiene.py", str(leaked[0].message))

    def test_a_handle_that_is_closed_is_not_a_leak(self):
        import run_tests

        def read():
            with open(__file__, encoding="utf-8") as handle:
                handle.read()

        self.assertEqual([], run_tests.watch_resource_warnings(read))

    def test_the_run_that_leaks_says_which_file_it_was(self):
        """The test that leaks *passes*; the run is what fails.

        The case is written here rather than at module level: a ``TestCase`` in
        this file is *discovered* by the loader, and a deliberate leak in the
        discovered suite would make the real run fail -- which is the gate
        working, twice.

        ``pathlib.Path.open()`` is used because the rule above is about
        ``open()``: a rule that reads the source sees that call and not this one,
        and nothing in either of them sees a handle a *library* leaks.  The
        watch sees all three, because it reads the warnings rather than the text.
        """
        import run_tests

        class Leaks(unittest.TestCase):
            def test_one(self):
                leak_a_handle()

            def test_two(self):
                leak_a_handle()
                leak_a_handle()

        result, leaked = run_tests.run_suite(
            unittest.TestSuite([Leaks("test_one")]), verbosity=0)
        self.assertTrue(result.wasSuccessful(), "the leak is not a test failure")
        self.assertEqual(1, len(leaked))
        # the report is read here, not printed: a run of this file that leaked
        # would otherwise leave a line that looks exactly like a real one
        said = io.StringIO()
        with contextlib.redirect_stdout(said):
            self.assertTrue(run_tests.report_leaks(leaked))
        self.assertIn("1 handle nobody closed in this run", said.getvalue())
        self.assertIn("test_hygiene.py", said.getvalue())
        # two of them, and the sentence says "handles"
        result, leaked = run_tests.run_suite(
            unittest.TestSuite([Leaks("test_two")]), verbosity=0)
        self.assertEqual(2, len(leaked))
        said = io.StringIO()
        with contextlib.redirect_stdout(said):
            self.assertTrue(run_tests.report_leaks(leaked))
        self.assertIn("2 handles nobody closed in this run", said.getvalue())

    def test_a_run_that_leaked_nothing_says_nothing(self):
        import run_tests
        self.assertFalse(run_tests.report_leaks([]))

    def test_the_step_that_was_meant_to_catch_it_cannot(self):
        """Run the step's own command on a leaking line and read its exit code."""
        done = subprocess.run(
            [sys.executable, "-W", "error::ResourceWarning", "-c",
             "open(" + repr(os.path.join(HERE, "run_tests.py")) + ").read()"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            universal_newlines=True, timeout=300)
        self.assertEqual(0, done.returncode, done.stderr[-300:])
        self.assertIn("Exception ignored", done.stderr)
        self.assertIn("ResourceWarning", done.stderr)

    def test_no_module_guesses_the_python_it_runs_on(self):
        """The Python-2 shim four modules carried, and the rule against it.

        ``try: ModuleNotFoundError / except NameError: ... = ImportError`` was
        in ``method_classifier``, ``pci_config``, ``pci_utils`` and
        ``qtutils``.  ``pci_utils`` and ``qtutils`` did not even read the name
        they defined.  Round 208 deleted all four: ``ModuleNotFoundError`` is
        a builtin on every Python this plugin can run on, and the coverage walk
        said so -- those ``except`` bodies were the last four of the run's
        never-entered handlers.
        """
        problems = []
        for path in plugin_sources():
            for line in python_guesses(path[1]):
                problems.append("%s:%d" % (os.path.basename(path[0]), line))
        self.assertEqual([], problems)

    def test_the_rule_still_sees_a_python_guess(self):
        """A scanning rule that cannot fail is a rule that proves nothing."""
        shim = ("try:\n"
                "    ModuleNotFoundError\n"
                "except NameError:\n"
                "    ModuleNotFoundError = ImportError\n")
        # the probe and the assignment it guards, in that order
        self.assertEqual([1, 4], python_guesses(shim))
        # ``except ModuleNotFoundError`` is the builtin and is allowed
        self.assertEqual([], python_guesses(
            "try:\n    import ida_dirtree\nexcept ModuleNotFoundError:\n    pass\n"))

    def test_the_spelling_job_can_pass(self):
        """The workflow is a claim about this tree, and nothing had checked it.

        `.github/workflows/codespell.yml` runs codespell on every push.  The
        ignore list it carries did not name ``ptd`` (``ptr_type_data_t`` in
        `ida_compat.py`) or ``referers`` (the key the documentation quotes as
        the old spelling), so every push of this repository failed the job --
        for as long as those words have been written.  The list is a contract
        with prose that a person printed once, so it is held here:
        every word it ignores must still be in the tree, and every word of the
        list must be one of the three this repository documents.
        """
        workflow = read(os.path.join(ROOT, ".github", "workflows",
                                     "codespell.yml"))
        words = ignored_words(workflow)
        self.assertEqual(sorted(IGNORED_SPELLINGS), sorted(words))
        self.assertIn("codespell", workflow)
        for on in ("pull_request", "push"):
            self.assertIn(on, workflow)
        # an exception for a word the tree no longer has is a stale exception
        sources = [os.path.join(ROOT, "README.md"), os.path.join(ROOT, "docs"),
                   os.path.join(ROOT, "pyclassinformer"),
                   os.path.join(ROOT, "tests"), os.path.join(ROOT, "tools")]
        text = []
        for path in sources:
            if os.path.isfile(path):
                text.append(read(path))
                continue
            for base, dirs, names in os.walk(path):
                dirs[:] = [d for d in dirs if d not in (".git", "__pycache__")]
                for name in names:
                    if name.endswith((".py", ".md", ".json", ".yml")):
                        text.append(read(os.path.join(base, name)))
        everything = "\n".join(text)
        for word, reason in IGNORED_SPELLINGS.items():
            self.assertIn(word, everything, "%s: %s" % (word, reason))

    def test_the_rule_still_sees_a_word_that_is_gone(self):
        """The comparison above fails on a word the tree does not have."""
        self.assertEqual(["struc"], ignored_words("with:\n  ignore_words_list: struc\n"))
        self.assertEqual([], ignored_words("no list here\n"))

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
            problems.extend(late_uses(read(path),
                                      os.path.relpath(path, ROOT)))
        self.assertEqual([], problems)

    def test_a_late_name_on_another_module_is_not_flagged(self):
        """``os.walk`` and ``ast.walk`` are older than 3.8; ``Path.walk`` is 3.12."""
        self.assertEqual([], late_uses("import os, ast\n"
                                       "os.walk('.')\n"
                                       "ast.walk(None)\n", "sample.py"))

    def test_a_late_name_on_a_dotted_module_is_flagged(self):
        found = late_uses("import importlib.resources\n"
                          "importlib.resources.files('x')\n", "sample")
        self.assertEqual(1, len(found), found)
        self.assertIn("uses importlib.resources.files (3.9)", found[0])

    def test_a_late_name_on_its_module_is_flagged(self):
        found = late_uses("import itertools\n"
                          "itertools.pairwise([])\n", "sample")
        self.assertEqual(1, len(found), found)
        self.assertIn("uses itertools.pairwise (3.10)", found[0])

    def test_a_late_module_is_flagged_however_it_is_imported(self):
        found = late_uses("import tomllib\n", "sample")
        self.assertEqual(1, len(found), found)
        self.assertIn("imports tomllib (3.11)", found[0])
        found = late_uses("from zoneinfo import ZoneInfo\n", "sample")
        self.assertEqual(1, len(found), found)
        self.assertIn("imports zoneinfo (3.9)", found[0])


if __name__ == "__main__":
    unittest.main()
