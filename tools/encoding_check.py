"""The encoding nobody chose: a text file is opened with a name for its bytes (round 260).

``open(name)`` in Python 3 decodes with the encoding of the machine it happens to
run on -- cp1252 on a Windows install, UTF-8 on most others -- so a test that
writes a file and reads it back is testing the platform as much as the code.
This repository is a plugin for IDA, which is a Windows program, and its suite
runs wherever a contributor's shell is: a fixture with one non-ASCII character
in it is fine on one machine and a ``UnicodeDecodeError`` on the other, and
nothing here would say which.

Every fixture in this tree is ASCII today, which is why the difference has never
shown.  That is the whole reason for the rule: the day one of them is not, the
failure arrives on somebody else's machine, in somebody else's language, with
nothing to point at.  So a text file is opened with ``encoding=`` named at the
call -- and a binary mode, which is not text at all, is not asked.

Round 260 found **56** text calls that left it to the machine, all of them in
``tests/`` and none in the package or the tools: twenty-eight in
``test_sdk_check``, six each in ``test_port`` and ``test_sentences_tool``, five
in ``test_utils``, four in ``test_silent_handlers``, two each in ``test_apidocs``,
``test_facts`` and ``test_hygiene``, and one in ``test_qtutils``.  All 56 name
``utf-8`` now.
"""

import argparse
import ast
import os
import sys

#: Where this file is, which is the repository when it is run the way CI runs it.
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

#: Folders nobody's code: the checkout's own, and the bytecode of the last run.
SKIP = (".git", "__pycache__", ".arena", ".mypy_cache", ".pytest_cache",
        ".ruff_cache", "build", "dist", "node_modules")

#: ``x.open()`` on one of these is not this built-in's: a file descriptor or a
#: compressed stream, and neither of them has an encoding to name.
NOT_PYTHON = ("os", "gzip", "bz2", "lzma", "tarfile", "zipfile", "socket")

#: The two methods of :class:`pathlib.Path` that are text I/O by definition.
TEXT_METHODS = ("read_text", "write_text")


def python_files(root):
    """Every ``.py`` file under ``root``, in a stable order."""
    for folder, folders, names in os.walk(root):
        folders[:] = sorted(name for name in folders if name not in SKIP)
        for name in sorted(names):
            if name.endswith(".py"):
                path = os.path.join(folder, name)
                yield os.path.relpath(path, root).replace(os.sep, "/"), path


def _mode_of(node):
    """The mode an ``open()`` call writes, or None when it does not say."""
    mode = None
    if len(node.args) > 1:
        if isinstance(node.args[1], ast.Constant) and isinstance(node.args[1].value,
                                                                str):
            mode = node.args[1].value
    for keyword in node.keywords:
        if keyword.arg == "mode" and isinstance(keyword.value, ast.Constant):
            mode = keyword.value.value
    return mode


def _kind_of(node):
    """``(kind, spelled)`` for one call: ``"text"``, ``"binary"``, or ``""``.

    A call this walk has nothing to say about answers ``""``: it is not a file
    at all, or it is a compressed stream or a file descriptor rather than text.
    """
    if not isinstance(node, ast.Call):
        return "", ""
    function = node.func
    if isinstance(function, ast.Name) and function.id == "open":
        spelled = "open()"
    elif isinstance(function, ast.Attribute) and function.attr in TEXT_METHODS:
        #: ``Path(...).read_text()`` is text I/O; ``module.read_text(path)`` is
        #: that module's own function, and it names its encoding inside its own
        #: body -- this repository has one, in `tools/sdk_check.py` (round 260).
        if isinstance(function.value, ast.Name):
            return "", ""
        return "text", function.attr + "()"
    elif isinstance(function, ast.Attribute) and function.attr == "open":
        owner = function.value
        if isinstance(owner, ast.Name) and owner.id in NOT_PYTHON:
            return "", ""
        spelled = ".open()"
    else:
        return "", ""
    mode = _mode_of(node)
    if isinstance(mode, str) and "b" in mode:
        return "binary", spelled
    return "text", spelled


def problems(root=None):
    """``(complaints, facts)``: every text call that does not name its encoding."""
    out = []
    facts = {"files": 0, "calls": 0, "binary": 0, "named": 0}
    for name, path in python_files(root or ROOT):
        with open(path, encoding="utf-8") as handle:
            source = handle.read()
        facts["files"] += 1
        for node in ast.walk(ast.parse(source, filename=name)):
            kind, spelled = _kind_of(node)
            if kind == "binary":
                facts["binary"] += 1
            if kind != "text":
                continue
            facts["calls"] += 1
            if "encoding" in {keyword.arg for keyword in node.keywords}:
                facts["named"] += 1
                continue
            out.append("%s:%d opens a text file and leaves the encoding to the "
                       "machine: %s" % (name, node.lineno, spelled))
    return out, facts


def check(root=None, verbose=False):
    """Say what is opened without a name for its bytes, and answer red or green."""
    out, facts = problems(root)
    for complaint in out:
        print("  ! " + complaint)
    print("encoding: %d python files, %d text calls, %d of them naming their "
          "encoding, %d leaving it to the machine, %d binary calls not asked"
          % (facts["files"], facts["calls"], facts["named"],
             facts["calls"] - facts["named"], facts["binary"]))
    return 1 if out else 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("command", nargs="?", choices=("check",), default="check")
    parser.add_argument("--root", default=ROOT)
    parser.add_argument("--verbose", action="store_true")
    arguments = parser.parse_args(argv)
    return check(arguments.root, arguments.verbose)


if __name__ == "__main__":
    sys.exit(main())
