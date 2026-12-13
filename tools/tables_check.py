"""The tables the documents write are tables, or they render as text with pipes.

A markdown table is three things at once: a header row, the ``| --- | --- |``
line under it, and rows that are as wide as that header.  Take one away and what
is left is not a table that looks wrong -- it is not a table at all.  GitHub ends
the table at the first line that is not a row, so every ``| a | b |`` after it is
printed as a paragraph, backticks and pipes where the numbers were.

Round 256 read the five documents for exactly that, and found six places where a
reader sees something the author did not write: a blank line left inside the
table of §5's numbers (twice), the same inside the table of the API checks
(twice), the ``literals`` row of §9 wrapped by a later edit so that three of its
four lines were no longer rows, two rows of the checklist cut mid-sentence
(9.85 and 9.86, which had lost the rest of their answer), a paragraph appended
to the last cell of a row of §9.3, and two rows of ``tests/README.md`` wrapped
over four lines.  Every one of them is a defect a reader sees and no test could:
the suite reads the *words* of these documents, and a word is the same word
whether or not the line it is on renders.

The four rules, and what each one is for:

* every row begins and ends with a pipe -- a row that does not close is a row an
  edit was still holding when it stopped, and that is how the two cut rows of the
  checklist and the appended paragraph were found;
* every table begins with a header row and the ``| --- |`` line under it, and the
  two are as wide as each other -- a blank line inside a table ends it, and the
  rows after it are text (the four blank lines of §2, §5 and the API checks);
* every row is as wide as its header -- a cell an edit forgot, or a ``|`` written
  inside a backtick span without its backslash, moves every column after it;
* every ``` fence is closed, and none is opened inside a table -- an unclosed
  fence swallows the rest of the document, and the rows the tools read with it.

Usage::

    python3 tools/tables_check.py check          # exit code 1 on any complaint
"""

import argparse
import os
import pathlib
import re
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

#: the five documents a reader is meant to read as tables
DOCUMENTS = ("README.md", os.path.join("docs", "inventory.md"),
             os.path.join("docs", "ida-9.5-api-check.md"),
             os.path.join("docs", "real-ida-checks.md"),
             os.path.join("tests", "README.md"))

#: a line that begins a row of a table.  The indent is allowed to be anything:
#: half the tables here are inside a numbered item, where four or five spaces is
#: the item's own margin and not a code block -- and a table written at no indent
#: under a header written at five is what round 256 found once already
ROW = re.compile(r"^\s*\|")

#: the line under a header: ``| --- | --- |``, with the colons alignment allows
DELIMITER = re.compile(r"^\s*\|(\s*:?-{3,}:?\s*\|)+\s*$")

#: a fence, opening or closing: the rest of the document is not markdown
FENCE = re.compile(r"^\s*```")


def read(path):
    """One document, as text."""
    with open(path, encoding="utf-8") as handle:
        return handle.read()


def relative(root, path):
    """A path the way the documents write it: from the repository root."""
    return os.path.relpath(path, root or REPO).replace(os.sep, "/")


def cells(line):
    """How many cells a row has; ``\\|`` is a pipe *inside* a cell, not between."""
    return len(line.replace("\\|", "\x00").strip().strip("|").split("|"))


def fenced(lines):
    """``(the line numbers a fence wraps, [the fences left open])``.

    A fence wraps what markdown prints as code, and a ``|`` inside one is a
    character: the tables of this repository's documents are written with sample
    tables in their fences (item 102's block is one), and they are nothing to do
    with this walk.
    """
    inside, opened, numbers = False, 0, set()
    for number, line in enumerate(lines, 1):
        if FENCE.match(line):
            numbers.add(number)
            inside = not inside
            opened = number if inside else opened
        elif inside:
            numbers.add(number)
    return numbers, ([opened] if inside else [])


def walk(text):
    """``([the tables], [what is wrong with them])`` of one document.

    A table is ``(the line its header is on, how many cells the header has, how
    many rows it has)``: the three numbers the summary prints.
    """
    lines = text.split("\n")
    wrapped, unclosed = fenced(lines)
    problems = ["the fence opened on line {} is never closed".format(opened)
                for opened in unclosed]
    #: first every row, header or not: a row that does not close is a row an edit
    #: was still holding when it stopped, which is how 9.85 and 9.86 of the
    #: checklist lost the rest of their answer
    for number, line in enumerate(lines, 1):
        if number in wrapped or not ROW.match(line):
            continue
        if not line.rstrip().endswith("|"):
            problems.append("line {} begins a row and does not end with a pipe"
                            .format(number))
    tables, index = [], 0
    while index < len(lines):
        if index + 1 in wrapped or not ROW.match(lines[index]):
            index += 1
            continue
        if index + 1 >= len(lines) or not DELIMITER.match(lines[index + 1]):
            #: a blank line, or a wrapped cell, ended the table above and this is
            #: what is left of it: one complaint for the table, not per row
            problems.append("line {} begins a table with no header: the line "
                            "under it is not | --- |".format(index + 1))
            index += 1
            while index < len(lines) and index + 1 not in wrapped \
                    and ROW.match(lines[index]) \
                    and not DELIMITER.match(lines[index]):
                index += 1
            continue
        width = cells(lines[index])
        if cells(lines[index + 1]) != width:
            problems.append("line {} is a header of {} cells and its | --- | "
                            "line has {}".format(index + 1, width,
                                                 cells(lines[index + 1])))
        first = index + 1
        index += 2
        count = 0
        while index < len(lines) and index + 1 not in wrapped \
                and ROW.match(lines[index]):
            if cells(lines[index]) != width:
                problems.append("line {} has {} cells, and the header of its "
                                "table has {}".format(index + 1,
                                                      cells(lines[index]), width))
            count += 1
            index += 1
        tables.append((first, width, count))
    return tables, problems


def documents(root=None):
    """The five documents, in the order a reader meets them."""
    return [os.path.join(root or REPO, name) for name in DOCUMENTS]


def check(root=None, verbose=False):
    """Every table a table, every fence closed.  0 or 1, and what it found."""
    tables = rows = 0
    problems = []
    for path in documents(root):
        found, wrong = walk(read(path))
        tables += len(found)
        rows += sum(count for _start, _width, count in found)
        problems.extend("{}: {}".format(relative(root, path), problem)
                        for problem in wrong)
    for problem in problems:
        print("  ? " + problem)
    print("tables: %d tables in %d documents, %d rows, %d rows that are not the "
          "width of their header, %d tables with no header, %d rows that do not "
          "close, %d fences left open"
          % (tables, len(DOCUMENTS), rows,
             len([p for p in problems if " cells, and the header" in p]),
             len([p for p in problems if "no header" in p]),
             len([p for p in problems if "does not end with a pipe" in p]),
             len([p for p in problems if "never closed" in p])))
    return 1 if problems else 0


def missing(root):
    """The first document that is not there, or ``None``.

    A ``--root`` that is not this repository used to end in the
    ``FileNotFoundError`` of the first ``open()`` -- a traceback with a line
    number in this file, which says nothing about what is wrong with the folder
    it was pointed at (the rule of round 188, and of every gate since).
    """
    for name in DOCUMENTS:
        if not os.path.exists(os.path.join(root or REPO, name)):
            return name
    return None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("command", choices=("check",), nargs="?", default="check")
    parser.add_argument("--root", default=".")
    arguments = parser.parse_args(argv)
    root = pathlib.Path(arguments.root)
    absent = missing(root)
    if absent is not None:
        print("tables_check.py: error: {} does not look like the repository "
              "root: {} is not there".format(root, absent), file=sys.stderr)
        return 2
    return check(root)


if __name__ == "__main__":
    sys.exit(main())
