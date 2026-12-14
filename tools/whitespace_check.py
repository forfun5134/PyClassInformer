"""The whitespace nobody can see: the end of a line, the end of a file (round 259).

Every other gate in this directory reads what a line *says*.  None of them reads
where the line stops, and the place where it stops is invisible: a line may end
in a space, a tab or a carriage return, and a file may end in no newline at all,
and an editor, a diff and a reader all draw the same thing either way.

Three of those four have a meaning somewhere and none anywhere else:

  * in markdown, exactly two trailing spaces *are* a line break -- the one
    trailing whitespace a format gives a job to;
  * a tab is an indentation, so inside a `.py` file it is a block that somebody
    may have meant and did not write;
  * a carriage return is a line ending somebody's editor chose, and it travels
    with every read, every diff and every hash of the file;
  * and a file ends in one newline, because a line that is there is a line and a
    line that is not is not.

So the rules are: a markdown line ends in two spaces or in nothing, every other
line ends in nothing, no `.py` line holds a tab, no line ends in a carriage
return, and a file ends in exactly one newline.  A file that is not text -- a
picture, an icon: a byte of its own, or not UTF-8 -- is not a line and is not
asked; the walk says how many of each it saw.

Round 259 found what nothing had: seven lines that ended in whitespace no format
gives a meaning to (four in the README, two in the API document, one in a test),
a JSON file written throughout with carriage returns, and the licence, which
stopped without a newline.
"""

import argparse
import os
import sys

#: Where this file is, which is the repository when it is run the way CI runs it.
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

#: The language whose trailing whitespace means something.
MARKDOWN = (".md",)
#: The language in which a tab is not a tab but a block.
INDENTED = (".py",)
#: Folders nobody's lines: the checkout's own, and the bytecode of the last run.
SKIP = (".git", "__pycache__", ".arena", ".mypy_cache", ".pytest_cache",
        ".ruff_cache", ".coverage", "build", "dist", "node_modules")


def text_files(root):
    """``(name, bytes)`` for every file under ``root`` that is text.

    Text is UTF-8 and has no NUL byte in it: that is what makes a file a thing
    of lines, and it is why the pictures are skipped without being named.
    """
    for folder, folders, names in os.walk(root):
        folders[:] = sorted(name for name in folders if name not in SKIP)
        for name in sorted(names):
            path = os.path.join(folder, name)
            with open(path, "rb") as handle:
                data = handle.read()
            if b"\x00" in data:
                continue
            try:
                data.decode("utf-8")
            except UnicodeDecodeError:
                continue
            yield os.path.relpath(path, root).replace(os.sep, "/"), data


def say(tail):
    """What a line ends in, in the words a complaint uses."""
    spaces = len(tail) - len(tail.rstrip(b" "))
    tabs = len(tail) - len(tail.rstrip(b"\t"))
    parts = []
    if spaces:
        parts.append("%d space%s" % (spaces, "" if spaces == 1 else "s"))
    if tabs:
        parts.append("%d tab%s" % (tabs, "" if tabs == 1 else "s"))
    return " and ".join(parts)


def problems(root=None):
    """``(complaints, facts)``: every line and every file whose end is not the one
    its format allows, and what the walk counted on the way."""
    out = []
    facts = {"files": 0, "lines": 0, "breaks": 0, "spaces": 0, "returns": 0,
             "ends": 0}
    for name, data in text_files(root or ROOT):
        facts["files"] += 1
        if b"\r" in data:
            facts["returns"] += 1
            out.append("%s:%d has a carriage return: a line ends in a newline "
                       "and nothing else"
                       % (name, data[:data.index(b"\r")].count(b"\n") + 1))
        if not data:
            continue
        if not data.endswith(b"\n"):
            facts["ends"] += 1
            out.append("%s does not end with a newline" % (name,))
        elif data.endswith(b"\n\n"):
            facts["ends"] += 1
            out.append("%s ends with a blank line: a file ends in one newline"
                       % (name,))
        markdown = name.endswith(MARKDOWN)
        lines = data.split(b"\n")
        if lines and lines[-1] == b"":          # the newline ends a line, it is
            lines.pop()                         # not one of its own
        for number, line in enumerate(lines, 1):
            facts["lines"] += 1
            tail = line[len(line.rstrip(b" \t")):]
            if tail == b"  " and markdown:
                facts["breaks"] += 1
                continue
            if tail:
                facts["spaces"] += 1
                out.append("%s:%d ends in %s%s"
                           % (name, number, say(tail),
                              "" if markdown else ", and this file is not "
                              "markdown, where two spaces would be a line break"))
            if name.endswith(INDENTED) and b"\t" in line:
                out.append("%s:%d holds a tab, and a .py file is indented with "
                           "spaces" % (name, number))
    return out, facts


def check(root=None, verbose=False):
    """Say what is wrong with the ends of the lines, and answer red or green."""
    out, facts = problems(root)
    for complaint in out:
        print("  ! " + complaint)
    print("whitespace: %d text files, %d lines, %d lines that end in whitespace "
          "no format gives, %d markdown line breaks, %d files with a carriage "
          "return, %d files that do not end with one newline"
          % (facts["files"], facts["lines"], facts["spaces"], facts["breaks"],
             facts["returns"], facts["ends"]))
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
