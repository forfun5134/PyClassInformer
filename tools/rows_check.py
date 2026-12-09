"""Hold the two files of open questions in agreement.

``docs/real-ida-checks.md`` is the checklist: numbered rows, ``9.89`` and the
like, each saying what to look at and what to write down.  ``§6`` of
``docs/inventory.md`` is the shorter table of the same questions, each row's
third column naming *what settles it* -- a row of the checklist, or the word
``nothing`` when the code is the answer.

The two drifted apart in round 167: one of the six rows said "the dock rows of
real-ida-checks.md", which is a pointer to a file and not to a row, and another
said "a real binary where two prefixes fit", which was not a row at all.  A
question that no row asks is a question nobody will check, and the citation is
the only link a reader has.

The three invariants, and the reason for each:

* the ids of the checklist are contiguous per section and appear once -- a row
  renumbered by hand changes the meaning of every citation of it;
* every ``row N.M`` a document, a test or a tool names exists in the checklist
  -- a citation of a row that is not there is a promise to the reader that
  nothing keeps;
* every row of §6 names a row, or says ``nothing`` -- the rule that would have
  caught both of the round 167 slips.

Usage::

    python3 tools/rows_check.py check        # exit code 1 on any of the three
"""

import argparse
import pathlib
import re
import sys

#: The file the rows live in, and the section of the inventory that mirrors it.
CHECKLIST = "docs/real-ida-checks.md"
INVENTORY = "docs/inventory.md"

#: ``| 9.89 |`` -- the first cell of a row of the checklist.
ROW = re.compile(r"^\| (\d+)\.(\d+) \|")

#: ``row 9.89``, ``rows 9.89``, ``rows 9.37-9.39``, ``rows 9.3 and 9.5``?  No:
#: ``9.3`` is "IDA 9.3" as often as it is a row, so only a dotted pair of a
#: *row* -- ``N.M`` -- that follows the word counts, and the sentence is asked
#: to write ``row`` in front of what it means.  Ranges are spelled out.
CITATION = re.compile(r"\brows?\s+((?:\d+\.\d+)(?:\s*(?:-|to|and|,)\s*\d+\.\d+)*)")

#: The files whose citations are checked: the documents, the README and the
#: code.  ``docs/real-ida-checks.md`` cites no row but its own headings.
SOURCES = ("docs/*.md", "tests/*.py", "tools/*.py", "README.md")


def checklist(root):
    """``{row id: line}`` for every row of the checklist, in file order."""
    rows = {}
    text = (pathlib.Path(root) / CHECKLIST).read_text(encoding="utf-8")
    for number, line in enumerate(text.splitlines(), 1):
        match = ROW.match(line)
        if match:
            rows["%s.%s" % match.groups()] = number
    return rows


def citations(root, rows):
    """``{row id: [file it is named in]}`` for every cited row."""
    found = {}
    for pattern in SOURCES:
        for path in sorted(pathlib.Path(root).glob(pattern)):
            if str(path).replace(str(root) + "/", "") == CHECKLIST:
                continue
            text = path.read_text(encoding="utf-8")
            for match in CITATION.finditer(text):
                for number in re.findall(r"\d+\.\d+", match.group(1)):
                    found.setdefault(number, []).append(path.name)
    return found


def gaps(rows):
    """``["9.37"]``: an id missing between the first and the last of a section."""
    numbers = {}
    for number in rows:
        section, row = (int(part) for part in number.split("."))
        numbers.setdefault(section, []).append(row)
    missing = []
    for section, present in sorted(numbers.items()):
        for row in range(1, max(present) + 1):
            if row not in present:
                missing.append("%d.%d" % (section, row))
    return missing


def unsettled(root):
    """``[doubt]``: a row of the inventory's §6 that names no row and no ``nothing``."""
    text = (pathlib.Path(root) / INVENTORY).read_text(encoding="utf-8")
    if "## 6. Doubtful" not in text:
        return []
    section = text.split("## 6. Doubtful")[1].split("\n## ")[0]
    loose = []
    for line in section.splitlines():
        if not line.startswith("|") or line.startswith("| ---"):
            continue
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if len(cells) < 3 or cells[0] == "Doubt":
            continue
        settles = cells[-1]
        if re.search(r"\brows?\s+\d+\.\d+", settles) or settles.startswith(
                "nothing"):
            continue
        loose.append(cells[0])
    return loose


def check(root):
    """Every complaint the three invariants have, as lines of text."""
    rows = checklist(root)
    problems = ["no row in the checklist"] if not rows else []
    for number in gaps(rows):
        problems.append("%s is missing between rows" % number)
    for number, places in sorted(citations(root, rows).items()):
        if number not in rows:
            problems.append("row %s is cited by %s and is not in the checklist"
                            % (number, ", ".join(sorted(set(places)))))
    for doubt in unsettled(root):
        problems.append("§6 names no row that settles it: %s" % doubt)
    return problems


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("command", choices=("check",), nargs="?", default="check")
    parser.add_argument("--root", default=".")
    arguments = parser.parse_args(argv)
    root = pathlib.Path(arguments.root)
    rows = checklist(root)
    problems = check(root)
    for problem in problems:
        print("  ! " + problem)
    print("rows: %d in %s, %d of them cited, %d complaints"
          % (len(rows), CHECKLIST, len(citations(root, rows)), len(problems)))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
