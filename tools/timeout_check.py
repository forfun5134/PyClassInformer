"""A child process nobody waits for: every spawn is bounded (round 261).

The suite runs in CI and takes about three minutes; the mutation walk spawns the
suite once per case and takes most of an hour.  Both have one failure mode that
looks like nothing at all from the outside: a child process that never ends.  CI
sits there with no output until its own limit, and the walk sits there with no
output until somebody notices -- and the answer it would have printed is the one
thing a gate may never guess, because "the test did not notice the mutation" and
"the test is still running" are opposite facts.

So the rules, which are three ways of saying the same thing:

  * every ``subprocess.run``/``call``/``check_output``/``check_call``/``Popen``
    names ``timeout=`` -- a bound that is written down, not assumed;
  * ``os.system()`` and ``os.popen()`` are refused outright, because neither has
    a way to be bounded at all: they hand the command to a shell and return
    whatever comes;
  * nothing in this tree waits for a person: no ``input()`` in the package, the
    tools or the tests, where CI's stdin is not a terminal and would fail or
    hang rather than read.

Round 261 found the walk's own spawn unbounded -- ``tools/bounds_check.py`` ran
a mutated copy of the suite with no ``timeout`` at all, so a mutant that made a
test loop hung the walk silently -- and one git call in ``tests/test_hygiene.py``
in the same shape.  Both name a bound now, and the walk answers ``hung`` for a
case whose tests do not finish instead of calling it killed or survived.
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

#: The ways this tree is allowed to spawn a process at all.
SPAWN = ("run", "call", "check_output", "check_call", "Popen")

#: The two that cannot be bounded: they hand the command to a shell.
SHELL = ("system", "popen")

#: What waits for a person, and CI has none.
WAITING = ("input", "raw_input")


def python_files(root):
    """Every ``.py`` file under ``root``, in a stable order."""
    for folder, folders, names in os.walk(root):
        folders[:] = sorted(name for name in folders if name not in SKIP)
        for name in sorted(names):
            if name.endswith(".py"):
                path = os.path.join(folder, name)
                yield os.path.relpath(path, root).replace(os.sep, "/"), path


def problems(root=None):
    """``(complaints, facts)``: every spawn without a bound, and what was counted."""
    out = []
    facts = {"files": 0, "spawns": 0, "bounded": 0, "shell": 0, "waiting": 0}
    for name, path in python_files(root or ROOT):
        with open(path, encoding="utf-8") as handle:
            source = handle.read()
        facts["files"] += 1
        for node in ast.walk(ast.parse(source, filename=name)):
            if not isinstance(node, ast.Call):
                continue
            function = node.func
            if not isinstance(function, ast.Attribute):
                if not (isinstance(function, ast.Name)
                        and function.id in WAITING + SHELL):
                    continue
                if function.id in WAITING:
                    facts["waiting"] += 1
                    out.append("%s:%d waits for a person: %s() has no answer in "
                               "a build" % (name, node.lineno, function.id))
                continue
            owner = function.value
            module = owner.id if isinstance(owner, ast.Name) else ""
            if function.attr in SHELL and module in ("os", "subprocess"):
                facts["shell"] += 1
                out.append("%s:%d calls %s.%s(), which no timeout can bound"
                           % (name, node.lineno, module, function.attr))
                continue
            if function.attr not in SPAWN or module != "subprocess":
                continue
            facts["spawns"] += 1
            if "timeout" in {keyword.arg for keyword in node.keywords}:
                facts["bounded"] += 1
                continue
            out.append("%s:%d spawns a process with no timeout: subprocess.%s()"
                       % (name, node.lineno, function.attr))
    return out, facts


def check(root=None, verbose=False):
    """Say what can wait forever, and answer red or green."""
    out, facts = problems(root)
    for complaint in out:
        print("  ! " + complaint)
    print("timeout: %d python files, %d subprocess calls, %d of them bounded, "
          "%d shell calls no bound can reach, %d calls that would wait for a "
          "person"
          % (facts["files"], facts["spawns"], facts["bounded"], facts["shell"],
             facts["waiting"]))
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
