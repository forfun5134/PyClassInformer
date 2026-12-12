#!/usr/bin/env python3
"""Every integer literal in the package, and what accounts for it (round 228).

§5 is the table of *bounds* and §9.4 the table of literals that bound a run
without being one, and both were written by hand: nothing had ever asked the
code whether those two tables cover the integers it contains.  A round can add a
literal and no table hears about it -- that is the one thing a table of
hard-coded numbers cannot check about itself.

This census walks the package and gives every integer literal a *role*, read off
its syntax, and each role either decides something (and then the line must be
cited by §5, §9 or one of the other buckets) or is structural (and then the role
says in words what it is).  ``check`` fails when a literal has neither.

Usage::

    python3 tools/census.py check     # the literals against the tables
    python3 tools/census.py walk      # the table, value by value and role by role
"""

import argparse
import ast
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
PACKAGE = "pyclassinformer"
INVENTORY = os.path.join(ROOT, "docs", "inventory.md")

#: 0 and 1 are Python's own: ``range(n)``, ``x[0]``, ``n + 1``, a boolean answer
#: written as a number.  They carry no decision a table could state, and a table
#: of them would be a list of every index in the package (round 228).
TRIVIAL = (0, 1)

#: A role that decides something has to be cited by a table.  The others are
#: read off the syntax and say in words what the number is; the census is the
#: only place they are written down.
STRUCTURAL = {
    "subscript": "an index or a slice bound -- which item, not how many",
    "shift": "a bit shift: the byte a word is cut into, not a limit",
    "mask": "a bit mask: which bits survive, not a count",
    "width": "a column width in a chooser's own description; nothing reads it",
    "mapping": "a value in a table of the model: a member's size, a flag's bit",
    "format": "the indent of a written file or a printf field width",
    "flag": "a named bit of the model, defined once and compared by name",
    "enumeration": "a value of a version tuple or a Qt enum fallback",
    "fallback": "the SDK constant as this IDA version spells it, passed to getattr()",
    "radix": "the base of a number read out of a text field",
}

#: Roles a table has to account for: the number decides what happens.
DECIDING = ("default", "compare", "call", "arith", "assign", "return", "other")

#: The two tables that account for deciding literals: §5 (the bounds) and §9.4
#: (the literals that bound a run without being one).  A citation is a module
#: name and a line -- ``qtutils.get_widget(max_try=100)`` (``:85``) in §5,
#: ``pci_utils.py:182`` in §9.4 -- so the reader accepts both spellings.
BUCKETS = (("## 5.", "## 6."), ("### 9.4", "### 9.5"))


# --------------------------------------------------------------------------
def read(path):
    """The file's text, read inside a ``with`` (the suite checks every open)."""
    with open(path, encoding="utf-8") as handle:
        return handle.read()


def sources(root):
    pkg = os.path.join(root, PACKAGE)
    return [(name, os.path.join(pkg, name))
            for name in sorted(os.listdir(pkg)) if name.endswith(".py")]


def _parents(tree):
    for node in ast.walk(tree):
        for child in ast.iter_child_nodes(node):
            child._parent = node


def _role(node):
    """The role of an int literal, from the syntax around it."""
    parent = getattr(node, "_parent", None)
    grand = getattr(parent, "_parent", None)
    if parent is None:
        return "other"
    if isinstance(parent, (ast.Subscript, ast.Slice)):
        return "subscript"
    if isinstance(parent, ast.UnaryOp) and isinstance(parent.op, ast.USub):
        outer = getattr(parent, "_parent", None)
        if isinstance(outer, (ast.Subscript, ast.Slice)):
            return "subscript"
        return "arith"
    if isinstance(parent, ast.BinOp):
        if isinstance(parent.op, (ast.LShift, ast.RShift)):
            return "shift"
        if isinstance(parent.op, ast.BitAnd):
            return "mask"
        if isinstance(parent.op, ast.BitOr):
            # a chooser column: the width of the column or-ed with IDA's flags
            return "width"
        return "arith"
    if isinstance(parent, ast.Dict):
        key = None
        for k, v in zip(parent.keys, parent.values):
            if v is node:
                key = k
        if isinstance(key, ast.Constant) and key.value == "width":
            return "width"
        return "mapping"
    if isinstance(parent, ast.Compare):
        return "compare"
    if isinstance(parent, ast.arguments):
        return "default"
    if isinstance(parent, ast.keyword):
        return "format" if parent.arg in ("indent", "width") else "call"
    if isinstance(parent, ast.Call):
        func = parent.func
        name = getattr(func, "id", None) or getattr(func, "attr", None)
        if name == "getattr" and len(parent.args) >= 3 and parent.args[2] is node:
            return "fallback"
        if name == "int" and len(parent.args) >= 2 and parent.args[1] is node:
            return "radix"
        if name in ("dump", "dumps") and any(
                kw.arg in ("indent", "width") and kw.value is node
                for kw in parent.keywords):
            return "format"
        return "call"
    if isinstance(parent, ast.Assign):
        target = parent.targets[0] if len(parent.targets) == 1 else None
        name = getattr(target, "id", None)
        if name and name.isupper():
            return "flag"
        return "assign"
    if isinstance(parent, ast.Return):
        return "return"
    if isinstance(parent, ast.Tuple):
        if isinstance(grand, (ast.Compare, ast.Assign)):
            return "enumeration"
        return "mapping"
    return "other"


def _scope(node):
    """``module.function.inner`` of the literal: the name a note can hold on to."""
    names = []
    current = getattr(node, "_parent", None)
    while current is not None:
        if isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.append(current.name)
        current = getattr(current, "_parent", None)
    return ".".join(reversed(names)) or "<module>"


def literals(root):
    """(file, line, value, role, scope) for every integer literal in the package."""
    found = []
    for name, path in sources(root):
        tree = ast.parse(read(path))
        _parents(tree)
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and type(node.value) is int:
                if node.value in TRIVIAL:
                    continue
                found.append((name, node.lineno, node.value, _role(node), _scope(node)))
    return found


def _every_line(root):
    """{(file, line)} that holds an int literal at all, 0 and 1 included."""
    out = set()
    for name, path in sources(root):
        for node in ast.walk(ast.parse(read(path))):
            if isinstance(node, ast.Constant) and type(node.value) is int:
                out.add((name, node.lineno))
    return out


#: A citation is ``module.py:NNN`` or ``module.function`` followed by ``:NNN``.
#: Anything else -- ``typeinf.hpp:5468``, ``choose.py:105`` -- is somebody
#: else's line, and it must *stop* the tracker: a row of §5 quotes the SDK in
#: the middle of a sentence, and the number after the quote is the SDK's.
TOKEN = re.compile(r"([A-Za-z0-9_]+)\.(py|hpp|h|cpp|hxx)|([a-z0-9_]+)\.[A-Za-z_]|:(\d+)(?:-(\d+))?")


def cited(root):
    """{(file, line)} the two tables cite, in either spelling."""
    text = read(os.path.join(root, "docs", "inventory.md"))
    modules = set(name for name, _path in sources(root))
    sites = set()
    for start_marker, end_marker in BUCKETS:
        section = text[text.index(start_marker):text.index(end_marker)]
        for line in section.split("\n"):
            if not line.startswith("|"):
                continue
            current = None
            for match in TOKEN.finditer(line):
                if match.group(1):
                    name = match.group(1) + "." + match.group(2)
                    current = name if name in modules else None
                elif match.group(3):
                    name = match.group(3) + ".py"
                    current = name if name in modules else None
                elif match.group(4) and current:
                    sites.add((current, int(match.group(4))))
                    if match.group(5):
                        sites.add((current, int(match.group(5))))
    return sites


#: The literals whose role is a plain arithmetic one and which still deserve a
#: sentence: they are the shapes of the things being read (a version number, a
#: bit offset, the two characters of a mangled name's terminator).  A note is
#: keyed by file, enclosing scope and value, so it survives a line moving --
#: which is the one thing a ``file:line`` citation cannot do (round 228).
NATURES = {
    ("ida_compat.py", "get_ida_version", 100):
        "IDA's version is one number: 920 is 9.2, so the hundreds digit is the"
        " version and the tens digit the update",
    ("ida_compat.py", "get_ida_version", 10):
        "the same number's tens digit: `(ver % 100) // 10`",
    ("ida_compat.py", "_create_struct_typeinf", 8):
        "a bit offset is eight times a byte offset -- the SDK's field is in bits",
    ("ida_compat.py", "_existing_struct_matches", 8):
        "the same conversion: the existing structure's offset is in bits",
    ("ida_compat.py", "base_class_names", 8):
        "the same conversion again, for the layout this module reads back",
    ("ida_compat.py", "_create_struct_legacy", 4):
        "the width of the item a dword member or an off32 pointer describes:"
        " four bytes, and the SDK's own constant says so",
    ("msvc_rtti.py", "class_name_from_vftable_symbol", 2):
        "`@@` is two characters, so the mangled name's last character is at"
        " `marker + 2` and the name's end two before the terminator",
    ("msvc_rtti.py", "rtti_parser.render", 2):
        "two spaces of indentation per level of the hierarchy",
}


def problems(root):
    """Everything the census can say is wrong, as sentences."""
    found = literals(root)
    sites = cited(root)
    out = []
    for name, line, value, role, scope in found:
        if role in STRUCTURAL:
            continue
        if (name, line) in sites:
            continue
        if (name, scope, value) in NATURES:
            continue
        out.append("%s:%d holds %d (%s, in %s) and nothing accounts for it"
                   % (name, line, value, role, scope))
    #: A note belongs to a file of *this* tree: a census of some other tree (a
    #: test's sample module) cannot say a note of the package went stale.
    here = set(name for name, _path in sources(root))
    have_note = set((name, scope, value) for name, _l, value, _r, scope in found)
    for key in NATURES:
        if key[0] in here and key not in have_note:
            out.append("a nature is written for %s %s %d and no such literal is"
                       " there" % key)
    # A citation that points past the end of the file is a stale row, even if
    # nothing else about it can be read mechanically.
    lengths = {}
    for name, path in sources(root):
        lengths[name] = len(read(path).split("\n"))
    for name, line in sorted(sites):
        if name in lengths and line > lengths[name]:
            out.append("%s:%d is cited by a table and the file has %d lines"
                       % (name, line, lengths[name]))
    return out, found


def walk(root):
    found = literals(root)
    sites = cited(root)
    by_value = {}
    for name, line, value, role, _scope_ in found:
        by_value.setdefault(value, []).append((name, line, role))
    print("%d integer literals other than 0 and 1, in %d values"
          % (len(found), len(by_value)))
    by_role = {}
    for _name, _line, _value, role, _scope_ in found:
        by_role[role] = by_role.get(role, 0) + 1
    for role in sorted(by_role, key=lambda r: -by_role[r]):
        kind = "structural" if role in STRUCTURAL else "decides"
        print("  %-12s %-11s %3d  %s"
              % (role, kind, by_role[role],
                 STRUCTURAL.get(role, "must be cited by a table")))
    for value in sorted(by_value):
        where = by_value[value]
        cited_ = sum(1 for n, l, _r in where if (n, l) in sites)
        print("  %-12d %2d sites, %2d cited" % (value, len(where), cited_))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("command", choices=("check", "walk"))
    parser.add_argument("--root", default=ROOT)
    args = parser.parse_args(argv)
    if args.command == "walk":
        walk(args.root)
        return 0
    out, found = problems(args.root)
    for sentence in out:
        print(sentence)
    print("census: %d literals, %d values, %d complaints"
          % (len(found), len(set(site[2] for site in found)), len(out)))
    return 1 if out else 0


if __name__ == "__main__":
    sys.exit(main())
