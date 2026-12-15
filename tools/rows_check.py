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

The invariants, and the reason for each:

* the ids of the checklist are contiguous per section and appear once -- a row
  renumbered by hand changes the meaning of every citation of it;
* every ``row N.M`` a document, a test or a tool names exists in the checklist
  -- a citation of a row that is not there is a promise to the reader that
  nothing keeps;
* every row of §6 names a row, or says ``nothing`` -- the rule that would have
  caught both of the round 167 slips;
* every row §6 names has a probe in ``tools/ida_probe.py``, and every probe there
  is a row of the checklist -- a doubt is evidence somebody can collect, and the
  probe is the script that collects it;
* every ``@probe`` function is in the script's ``PROBES`` tuple, and ``PROBES``
  names nothing else -- round 190: the decorator is what the first four rules
  read, and ``PROBES`` is what ``main()`` runs, so a probe could be written,
  counted by this file and never executed by anything;
* every ``module.py:NNN`` the table cites is in ``PINS``, and the line says the
  fragment the pin quotes -- round 235: four of the eight rows pointed at lines
  that had moved, and the citations still resolved, so nothing said a word.

Usage::

    python3 tools/rows_check.py check        # exit code 1 on any complaint
"""

import argparse
import ast
import pathlib
import re
import sys

#: The file the rows live in, and the section of the inventory that mirrors it.
CHECKLIST = "docs/real-ida-checks.md"
INVENTORY = "docs/inventory.md"
#: The script that turns a row into evidence, run inside a real IDA.
PROBES = "tools/ida_probe.py"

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


#: Every code line §6 points at, and what that line says.  A citation in that
#: table is a promise to the reader -- "this is where the code does it" -- and a
#: round that moves the code leaves the promise standing while the line under it
#: says something else: four of the eight rows had, and the citation check of the
#: documents let them through, because a line that says the wrong thing is still
#: a line (round 235).  ``PINS[(module, line)]`` is a fragment that line must
#: contain, and both directions are checked: a citation with no pin, and a pin no
#: row cites.
PINS = {
    ("pyclassinformer/get_func_colors.py", 38):
        'def get_chooser_data(chooser="Functions")',
    ("pyclassinformer/get_func_colors.py", 50):
        "get_chooser_rows(cri, chooser, 0)",
    ("pyclassinformer/get_func_colors.py", 55): "The version might have a bug",
    ("pyclassinformer/get_func_colors.py", 59):
        "get_chooser_rows(cri, chooser, ida_kernwin.GCRF_ALL)",
    ("pyclassinformer/pyclassinformer.py", 148):
        "On IDA 9.0, if the tree widget is directly docked",
    ("pyclassinformer/method_classifier.py", 275): "a name prefix is a guess",
    ("pyclassinformer/method_classifier.py", 364):
        "setdefault(col.name, entry)",
    ("pyclassinformer/method_classifier.py", 386):
        "def class_prefix(class_name, contested):",
    ("pyclassinformer/method_classifier.py", 474): "class_name = col.name",
    ("pyclassinformer/msvc_rtti.py", 1698):
        "self.sig = ida_bytes.get_32bit",
    ("pyclassinformer/msvc_rtti.py", 2160): "may be this is a bug on IDA",
    ("pyclassinformer/msvc_rtti.py", 2191): "may be this is a bug on IDA",
}

#: One backticked span of §6, and what a citation inside it looks like:
#: ``method_classifier.py:478`` names a file and a line; ``:373`` names the line
#: of the file the row named last.  Ranges (``:1486-1494``) pin their first line --
#: the sentence that says what happens starts where the range does.
SPAN = re.compile(r"`([^`]+)`")
ANY_IN_SPAN = re.compile(r"^([a-z_]+(?:/[a-z_]+)?\.[a-z]+):(\d+)")
SHORT_IN_SPAN = re.compile(r"^:(\d+)$")


def code_citations(root):
    """``{(module, line): doubt}``: every code line §6 cites, with the row."""
    text = (pathlib.Path(root) / INVENTORY).read_text(encoding="utf-8")
    if "## 6. Doubtful" not in text:
        return {}
    section = text.split("## 6. Doubtful")[1].split("\n## ")[0]
    found = {}
    for line in section.splitlines():
        if not line.startswith("|") or line.startswith("| ---"):
            continue
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if len(cells) < 3 or cells[0] == "Doubt":
            continue
        module = None                      # the module the row named last
        for cell in cells:
            for span in SPAN.finditer(cell):
                match = ANY_IN_SPAN.match(span.group(1))
                if match:
                    # a header is named so the ``:NNN`` after it is not read as
                    # the .py module's line -- ``kernwin.hpp:7462`` then ``:7438``
                    module = match.group(1)
                    if module.endswith(".py"):
                        module = "pyclassinformer/" + module
                        found.setdefault((module, int(match.group(2))),
                                         cells[0])
                    continue
                match = SHORT_IN_SPAN.match(span.group(1))
                if match and module and module.endswith(".py"):
                    found.setdefault((module, int(match.group(1))), cells[0])
    return found


def unpinned(root, pins=None):
    """``[problem]``: a citation nothing pins, a pin that does not hold, an unused pin.

    ``pins`` is for the tests: they walk a throwaway tree, and the repository's
    twelve pins would all be "no longer cited" there (``None`` is ``PINS``).
    """
    pins = PINS if pins is None else pins
    problems = []
    cited = code_citations(root)
    for (module, number), doubt in sorted(cited.items()):
        pin = pins.get((module, number))
        if pin is None:
            problems.append("§6 cites %s:%d and PINS does not say what the line "
                            "holds (\"%s\")" % (module, number, doubt))
            continue
        path = pathlib.Path(root) / module
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except OSError:
            problems.append("§6 cites %s:%d and the file is not there"
                            % (module, number))
            continue
        if number < 1 or number > len(lines):
            problems.append("§6 cites %s:%d, which is past the end of the file"
                            % (module, number))
        elif pin not in lines[number - 1]:
            problems.append("%s:%d does not hold \"%s\" (%s)"
                            % (module, number, pin, doubt))
    for module, number in sorted(pins):
        if (module, number) not in cited:
            problems.append("PINS names %s:%d and §6 no longer cites it"
                            % (module, number))
    return problems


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


def doubts(root):
    """``[(doubt, [row id])]``: the rows of the inventory's §6, and what they name."""
    text = (pathlib.Path(root) / INVENTORY).read_text(encoding="utf-8")
    if "## 6. Doubtful" not in text:
        return []
    section = text.split("## 6. Doubtful")[1].split("\n## ")[0]
    found = []
    for line in section.splitlines():
        if not line.startswith("|") or line.startswith("| ---"):
            continue
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if len(cells) < 3 or cells[0] == "Doubt":
            continue
        settles = cells[-1]
        named = re.findall(r"\brows?\s+(\d+\.\d+)", settles)
        found.append((cells[0], named))
    return found


def probes(root):
    """``{row id: function name}``: every ``@probe("9.39")`` of the IDA script."""
    path = pathlib.Path(root) / PROBES
    if not path.exists():
        return {}
    tree = ast.parse(path.read_text(encoding="utf-8"), PROBES)
    found = {}
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for decorator in node.decorator_list:
            if (isinstance(decorator, ast.Call)
                    and getattr(decorator.func, "id", None) == "probe"
                    and decorator.args
                    and isinstance(decorator.args[0], ast.Constant)):
                found[decorator.args[0].value] = node.name
    return found


def listed(root):
    """``[name]``: the functions the script's ``PROBES`` tuple runs.

    ``None`` when the file has no ``PROBES`` assignment at all -- a script whose
    every probe is decorated and none is run is the case round 190 added.
    """
    path = pathlib.Path(root) / PROBES
    if not path.exists():
        return None
    tree = ast.parse(path.read_text(encoding="utf-8"), PROBES)
    for node in ast.walk(tree):
        if not isinstance(node, ast.Assign):
            continue
        if not any(isinstance(target, ast.Name) and target.id == "PROBES"
                   for target in node.targets):
            continue
        if not isinstance(node.value, (ast.Tuple, ast.List)):
            return []
        return [element.id for element in node.value.elts
                if isinstance(element, ast.Name)]
    return None


def orphans(root):
    """The probes that never run, and the names of ``PROBES`` that are not probes."""
    decorated = probes(root)                     # {row id: function name}
    runs = listed(root)
    if not decorated:
        return []
    if runs is None:
        return ["%s has no PROBES tuple, so none of its @probe functions runs "
                "(%d of them)" % (PROBES, len(decorated))]
    problems = []
    for row, function in sorted(decorated.items()):
        if function not in runs:
            problems.append("%s defines %s() for row %s and PROBES does not run it"
                            % (PROBES, function, row))
    known = set(decorated.values())
    seen = set()
    for function in runs:
        if function not in known:
            problems.append("%s's PROBES names %s(), which is not a @probe function"
                            % (PROBES, function))
        elif function in seen:
            problems.append("%s's PROBES runs %s() twice" % (PROBES, function))
        seen.add(function)
    return problems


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


def check(root, pins=None):
    """Every complaint the four invariants have, as lines of text."""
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
    probed = probes(root)
    for number, places in sorted(probed.items()):
        if number not in rows:
            problems.append("%s probes row %s, which is not in the checklist"
                            % (PROBES, number))
    for doubt, named in doubts(root):
        for number in named:
            if number not in probed:
                problems.append("§6's \"%s\" is row %s, and %s does not probe it"
                                % (doubt, number, PROBES))
    problems.extend(orphans(root))
    problems.extend(unpinned(root, pins))
    return problems


def missing(root):
    """The first of the two documents this reads that is not there, or ``None``.

    Pointed at a folder that is not the repository -- the wrong ``--root``, or a
    checkout where the document was not written yet -- the walk used to end in
    the ``FileNotFoundError`` of the first ``open()``: a traceback with a line
    number in this file, which says nothing about what is wrong.  It says which
    file it wanted instead (round 188).
    """
    for name in (CHECKLIST, INVENTORY):
        if not (root / name).is_file():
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
        print("rows_check.py: error: {} does not look like the repository root:"
              " {} is not there".format(root, absent), file=sys.stderr)
        return 2
    rows = checklist(root)
    problems = check(root)
    for problem in problems:
        print("  ! " + problem)
    print("rows: %d in %s, %d of them cited, %d probed by %s, %d complaints"
          % (len(rows), CHECKLIST, len(citations(root, rows)), len(probes(root)),
             PROBES, len(problems)))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
