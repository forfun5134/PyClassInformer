#!/usr/bin/env python3
"""Ask, of every sentence the plugin prints, which test reads it.

Round 119 walked this by hand and wrote the numbers down; round 123 makes the
walk a script, because a hand count cannot be re-run and cannot be wrong out
loud.  The rule is the one the documentation states, and it is the whole of the
script:

**what a sentence is**
    Every ``print()``/``msg()`` call in ``pyclassinformer_plugin.py`` and under
    ``pyclassinformer/`` whose text is a constant -- directly, through ``%``,
    through ``.format()``, or as an f-string whose fields are the only values.
    A call whose text is assembled elsewhere (``print(PREFIX + text)``) is not
    one: the text is the other function's, and the walk has no way to see it
    (that is why ``refusal_sentence()``'s three sentences are quoted by a test
    of their own -- ``tests/test_the_sentences.py``).

**what "a test reads it" means**
    The text is split at the values it fills in, and each value-free run is
    reduced to its letters.  Then, against every string constant of every file
    in ``tests/`` -- as the *parser* sees them, so a sentence wrapped over three
    lines is still one constant, and two unrelated constants are still two:

    * **whole** -- a run of at least twelve letters appears, entire, inside one
      constant: a test quotes a whole clause of the sentence;
    * **partly** -- only a window of twelve letters of a run appears: a test
      mentions the sentence, with a value in it or as a fragment, and the window
      is printed so a reader can judge it.  Twelve letters is a weak test on
      purpose: ``"Names of 2 vftables saved to"`` is a real assertion of the
      sentence ``"Names of {} saved to {} (from {})."`` and a longer window
      would call it unquoted;
    * **not at all** -- no twelve letters of it are anywhere in the tests.

**what the numbers mean**
    ``whole`` is evidence.  ``partly`` is a pointer.  ``not at all`` is a gap,
    and every such sentence has to be listed in ``NOT_SENTENCES`` below with the
    reason it has no words of its own -- a format skeleton is not a sentence.
    ``--check`` fails when a sentence joins that list without a reason, or when
    a reason outlives the sentence it was written for.

Run it from anywhere::

    python3 tools/sentences.py            # the numbers, and what is not quoted
    python3 tools/sentences.py --check     # exit 1 unless every gap is explained
"""

import argparse
import ast
import os
import re
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

#: a ``%`` conversion, a ``{}`` field; ``%%`` is a literal and stays
PLACEHOLDER = re.compile(r"%(?:[-+ #0]*\d*(?:\.\d+)?[sdrfixXeEgGc%])(?!%)|\{[^{}]*\}")
#: the letters a run has to have before a window of it means anything
WINDOW = 12

#: The sentences no twelve letters of which are in the tests, and the reason
#: each one has none: ``(the text, the kind, the reason)``.  ``kind`` is
#: ``skeleton`` for a line that is nothing but values (there is nothing to
#: quote), ``short`` for a sentence whose shared words are shorter than the
#: twelve the walk needs.  Every entry is checked both ways: a sentence that
#: joins this list without a reason fails ``--check``, and so does a reason
#: whose sentence is gone.  The reasons name the test that quotes the line,
#: because "short" means *the words are there, the window is too coarse* and not
#: "nobody read it".
NOT_SENTENCES = (
    ("[PyClassInformer] %s", "skeleton",
     "one value and the plugin's prefix: the report's own line"),
    ("[PyClassInformer] %s%s", "skeleton",
     "a message and its suffix, both values (the load's answer)"),
    ("  %s: %s", "skeleton",
     "two values and a colon: the report's line format"),
    ("  %-14s %-62s %s", "skeleton",
     "the width of the function list: three values, no words"),
    ("############### %s (%s) ###############%s", "skeleton",
     "the banner's rule of hashes around the file name and the date"),
    ("%s%s", "skeleton",
     "two values glued together (a message and its suffix)"),
    ("[PyClassInformer] Warning: {}", "skeleton",
     "a word and a value: the outermost handler of a run"),
    ("[PyClassInformer]          {}: {}",
     "skeleton", "a value and its reason, indented under the error above"),
    ("[PyClassInformer]          at {}",
     "skeleton", "one value, indented under the error above"),
    ("[PyClassInformer]%s, loaded from %s", "short",
     "the only words are 'loaded from' (eleven letters), and "
     "test_ui.py asserts the whole line -- '1.1, loaded from '"),
    ("[PyClassInformer] Starting", "short",
     "one word (eight letters); test_ui.py asserts the line"),
    ("[PyClassInformer] Done", "short",
     "one word; test_ui.py asserts the line"),
    ("[PyClassInformer] Canceled", "short",
     "one word; test_ui.py and test_port.py assert the line -- the words are "
     "there, the window is too coarse"),
    ("[PyClassInformer] Names of {} saved to {} (from {}).", "short",
     "'Names of' and 'saved to' are seven and eight letters, and "
     "test_port.py asserts 'Names of 2 vftables saved to', a value between "
     "them"),
)


def sources(root):
    """The files the walk reads: the plugin, and every module under it."""
    paths = [os.path.join(root, "pyclassinformer_plugin.py")]
    package = os.path.join(root, "pyclassinformer")
    for name in sorted(os.listdir(package)):
        if name.endswith(".py"):
            paths.append(os.path.join(package, name))
    return paths


def constant_text(node):
    """The text of a printed argument, or ``None`` when it is not a constant."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        return "".join(str(part.value) if isinstance(part, ast.Constant) else "{}"
                       for part in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
        # "text %s" % value -- only the left side is the sentence
        return constant_text(node.left)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
            and node.func.attr == "format":
        return constant_text(node.func.value)
    return None


def sentences(root):
    """``[(relative path, line, text)]``, in file order, one per print call."""
    found = []
    for path in sources(root):
        with open(path, encoding="utf-8") as handle:
            tree = ast.parse(handle.read())
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            name = func.id if isinstance(func, ast.Name) else (
                func.attr if isinstance(func, ast.Attribute) else "")
            if name in ("print", "msg") and node.args:
                text = constant_text(node.args[0])
                if text is not None:
                    found.append((os.path.relpath(path, root),
                                  node.args[0].lineno, text))
    return found


def docstrings(tree):
    """``{id of the constant}`` for every docstring in this module.

    A docstring is prose *about* the code, not a test of it: it does not run and
    it asserts nothing.  Counting one as evidence meant a sentence could be
    "read" by a paragraph describing the bug that used to print it -- which is
    how `report_menu_entries()`' header line passed the walk for twenty rounds
    while no assertion contained it (round 181).
    """
    found = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef,
                             ast.AsyncFunctionDef)):
            body = getattr(node, "body", [])
            if body and isinstance(body[0], ast.Expr) \
                    and isinstance(body[0].value, ast.Constant) \
                    and isinstance(body[0].value.value, str):
                found.add(id(body[0].value))
    return found


def test_strings(root):
    """Every string constant in ``tests/``: ``[(relative path, value)]``.

    The values, not the source lines: the parser has already joined implicit
    concatenations, so a test that wraps a sentence still holds it in one piece,
    and a test that writes two unrelated strings still has two.  Docstrings are
    not values: see :func:`docstrings`.
    """
    found = []
    directory = os.path.join(root, "tests")
    for name in sorted(os.listdir(directory)):
        if not name.endswith(".py"):
            continue
        path = os.path.join(directory, name)
        with open(path, encoding="utf-8", errors="replace") as handle:
            tree = ast.parse(handle.read())
        prose = docstrings(tree)
        for node in ast.walk(tree):
            if id(node) in prose:
                continue
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                value = node.value
            elif isinstance(node, ast.JoinedStr):
                value = "".join(
                    str(part.value) if isinstance(part, ast.Constant) else "\0"
                    for part in node.values)
            else:
                continue
            # letters only, on both sides: a sentence is compared by its words,
            # and the tests' spacing, punctuation and quotes are not words
            # a value is a boundary, not glue: without this, "at 3 was" would
            # read as "atwas" and join two runs that a value separated
            value = re.sub(r"\d+", "\x00", value)
            value = re.sub(r"[^A-Za-z\x00]", "", value)
            # the plugin's own name is not evidence: it is in hundreds of
            # assertions that have nothing to do with the sentence being read
            value = value.replace(NAME, "")
            if len(value) >= WINDOW:
                found.append((name, value))
    return found


#: the prefix every message of this plugin carries, and the shorter form the
#: load's own lines use.  It is not part of the sentence: a test asserts the
#: words after it (``assertIn("Names of 2 vftables saved to", out)``), and
#: counting it as evidence would make every sentence "quoted" by the thousands
#: of assertions that only name the prefix.
PREFIX = re.compile(r"^(?:\[PyClassInformer\]|PyClassInformer:)\s*")

#: the plugin's own name, which is not a word of any sentence (see ``runs_of``)
NAME = "PyClassInformer"


def body(text):
    """The sentence without the prefix the plugin puts in front of it."""
    return PREFIX.sub("", text)


def runs_of(text):
    """The value-free runs of a sentence, reduced to their letters."""
    return [re.sub(r"[^A-Za-z]", "", piece).replace(NAME, "")
            for piece in PLACEHOLDER.split(body(text))]


def evidence(text, strings):
    """``("whole", "")``, ``("partly", window)`` or ``("not at all", "")``."""
    runs = [run for run in runs_of(text) if len(run) >= WINDOW]
    for run in runs:
        if any(run in value for _name, value in strings):
            return "whole", ""
    for run in runs:
        for start in range(len(run) - WINDOW + 1):
            window = run[start:start + WINDOW]
            if any(window in value for _name, value in strings):
                return "partly", window
    return "not at all", ""


def walk(root=REPO):
    """``[(path, line, text, bucket, window)]`` for every sentence."""
    strings = test_strings(root)
    found = []
    for path, line, text in sentences(root):
        bucket, window = evidence(text, strings)
        found.append((path, line, text, bucket, window))
    return found


def report(root=REPO, verbose=False):
    """The lines to print; also the numbers, so a test can compare them."""
    rows = walk(root)
    whole = [row for row in rows if row[3] == "whole"]
    partly = [row for row in rows if row[3] == "partly"]
    silent = [row for row in rows if row[3] == "not at all"]
    reasons = {text: kind for text, kind, _why in NOT_SENTENCES}
    lines = ["sentences: %d in %d files: %d quoted whole, %d partly, %d with no "
             "twelve letters in a test (%d of them skeletons)"
             % (len(rows), len({row[0] for row in rows}), len(whole),
                len(partly), len(silent),
                len([r for r in silent if reasons.get(r[2]) == "skeleton"]))]
    for path, line, text, _bucket, window in partly:
        lines.append("  partly %-32s:%-5d %-14r %s"
                     % (path, line, window, text.replace("\n", " ")[:70]))
    reasons = {text: (kind, why) for text, kind, why in NOT_SENTENCES}
    for path, line, text, _bucket, _window in silent:
        kind, why = reasons.get(text, ("", ""))
        lines.append("  %-8s %-32s:%-5d %s"
                     % (kind or "silent", path, line,
                        (why or text.replace("\n", " ")[:70])))
    if verbose:
        for row in whole:
            lines.append("  whole  %-32s:%-5d %s" % (row[0], row[1],
                                                     row[2].replace("\n", " ")[:70]))
    return lines, {"all": len(rows), "whole": len(whole),
                   "partly": len(partly), "silent": len(silent)}


def check(root=REPO):
    """``0`` when every unquoted sentence has a written reason."""
    rows = walk(root)
    silent = {row[2] for row in rows if row[3] == "not at all"}
    known = {text: reason for text, _kind, reason in NOT_SENTENCES}
    status = 0
    for path, line, text, bucket, _window in rows:
        if bucket == "not at all" and text not in known:
            print("! %s:%d has no words in any test and no reason: %r"
                  % (path, line, text))
            status = 1
    for text, _kind, reason in NOT_SENTENCES:
        if text not in silent:
            print("! a reason outlived its sentence: %r (%s)" % (text, reason))
            status = 1
    print("check: %d sentences, %d quoted whole, %d partly, %d explained"
          % (len(rows), len([r for r in rows if r[3] == "whole"]),
             len([r for r in rows if r[3] == "partly"]),
             len([r for r in rows if r[3] == "not at all" and r[2] in known])))
    # The numbers the front page states are the same walk's: a README that says
    # 89 of 112 while the tool says 107 of 151 is the round-119 snapshot, and
    # nothing would have said so (round 254).
    if check_readme(root):
        status = 1
    return status


#: README states this walk's numbers, and states them as a fact about today:
#: "the **112** print()/msg() sentences ... 78 before, **89 now** ... twelve of
#: them are format skeletons ... two need a crafted binary".  Round 119 wrote
#: them; round 254 found them still there 39 sentences later, because a front
#: page is read more often than a tool is run and nothing compared the two.  The
#: sentence below is the one this check reads, and a reworded one is a refusal
#: rather than a silence.
README_NUMBERS = re.compile(
    r"it states the numbers: \*\*(\d+)\*\* sentences in \*\*(\d+)\*\* files, "
    r"\*\*(\d+)\*\* quoted whole, \*\*(\d+)\*\* partly, and \*\*(\d+)\*\* with no "
    r"twelve letters in a test \(\*\*(\d+)\*\* of them format skeletons")


#: ``readme_stated()``'s answer for a root whose front page is not there at all.
#: The fixtures here are stand-ins -- a package, a ``tests/`` folder -- and a
#: stand-in without a README has no sentence to compare, which is not a fault;
#: a README that *is* there and no longer says it is (round 254).
NO_FRONT_PAGE = ("",)


def readme_stated(root=REPO):
    """The six numbers README states.

    ``None`` when the front page is there and its sentence is not, and
    ``NO_FRONT_PAGE`` when there is no front page to read -- a stand-in
    repository has none, and that is not a fault.
    """
    path = os.path.join(root, "README.md")
    if not os.path.exists(path):
        return NO_FRONT_PAGE
    with open(path, encoding="utf-8") as handle:
        text = re.sub(r"\s+", " ", handle.read())
    match = README_NUMBERS.search(text)
    return tuple(int(number) for number in match.groups()) if match else None


def numbers(root=REPO):
    """``(sentences, files, whole, partly, silent, skeletons)`` -- the walk's own."""
    rows = walk(root)
    reasons = {text: kind for text, kind, _why in NOT_SENTENCES}
    silent = [row for row in rows if row[3] == "not at all"]
    return (len(rows), len({row[0] for row in rows}),
            len([row for row in rows if row[3] == "whole"]),
            len([row for row in rows if row[3] == "partly"]),
            len(silent),
            len([row for row in silent if reasons.get(row[2]) == "skeleton"]))


def check_readme(root=REPO):
    """Does README's sentence state the six numbers the walk prints?  0 or 1."""
    wanted = numbers(root)
    stated = readme_stated(root)
    if stated is NO_FRONT_PAGE:
        return 0
    if stated is None:
        print("readme: no sentence of the shape this check reads -- the paragraph "
              "about the walk was reworded, so its numbers are compared with "
              "nothing")
        return 1
    if stated != wanted:
        print("readme: it says {} sentences in {} files, {} whole, {} partly, "
              "{} explained ({} skeletons); the walk says {} {} {} {} {} {}"
              .format(*(stated + wanted)))
        return 1
    print("readme: the six numbers of its sentence are the walk's: {} sentences "
          "in {} files, {} whole, {} partly, {} explained ({} skeletons)"
          .format(*wanted))
    return 0


def missing(root):
    """The first place this walk reads that is not there, or ``None``.

    Pointed at a folder that is not the repository -- the wrong ``--root``, or
    a checkout that is not complete -- the walk used to end in the
    ``FileNotFoundError`` of the first ``open()`` or ``listdir()``: a traceback
    with a line number in this file, which says nothing about what is wrong.
    It names what it wanted instead (round 188).
    """
    for name in ("pyclassinformer_plugin.py", "pyclassinformer", "tests"):
        if not os.path.exists(os.path.join(root, name)):
            return name
    return None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--root", default=REPO,
                        help="the repository to read (default: this one)")
    parser.add_argument("--check", action="store_true",
                        help="exit 1 unless every unquoted sentence is explained "
                             "and README states the walk's numbers")
    parser.add_argument("--verbose", action="store_true",
                        help="also list the sentences quoted whole")
    args = parser.parse_args(argv)
    absent = missing(args.root)
    if absent is not None:
        print("sentences.py: error: {} does not look like the repository root:"
              " {} is not there".format(args.root, absent), file=sys.stderr)
        return 2
    if args.check:
        return check(args.root)
    lines, _numbers = report(args.root, args.verbose)
    for line in lines:
        print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main())
