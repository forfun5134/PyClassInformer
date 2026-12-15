"""Move every number §5 records, and see whether the row's own test notices.

Round 218 asked whether the test each row of §5 names is still *there*: the
file exists, the function is defined in it, a ``file:line`` citation is inside
the file and holds code.  A test can be there and still not hold the number.
The row for the alignment mask says "``test_utils.py`` ``is_vtable()`` refuses
the COL pointer"; the test writes a pointer whose low bits are ``10``, which
``& 3`` and ``& 7`` both refuse -- so the bound could have been the wrong one
and the test would have gone on passing.  That is what round 225 found by
moving the numbers by hand, and this file is the table it used, kept so the
claim can be re-run rather than believed.

Each case edits one literal at one line of one file, runs the test modules the
§5 row offers as its proof, and compares what happened with what the row says
should happen:

* ``killed`` -- the row names a test, and that test fails once the number
  moves.  Twenty-two of the twenty-four rows are of this kind (three of them
  guard several sites, which are moved together);
* ``survives`` -- the row says in so many words that nothing depends on the
  number ("no test reads a width", "no test reads it"), so the mutation must
  leave the tests green.  That direction is a claim too: a test that started
  reading a cosmetic width would freeze a layout IDA is free to change, and
  the row would be wrong the other way round;
* ``same`` -- only the edge table uses it: the moved operator cannot change
  the answer at all, and the case carries the proof.  A mutant like that is not
  a missing test, and a reader who sees it "survive" is owed the reason.

The numbers are moved by ``run``; ``edges`` moves the other half of each bound,
the comparison itself (``<`` to ``<=``, ``>`` to ``>=``), because a number can
be load-bearing and its edge still wrong by one -- a scan that reads the byte
past the limit, a hierarchy that refuses the largest count it allows.

``check`` holds the table to the tree and to §5 -- every site line must still
hold the literal, every test module must exist, every case must name a row that
is there, and no row may be missing -- and runs no test; the suite runs it.
``run`` does the mutation, in a throwaway copy of the tree, so the working tree
is never touched, and takes a few minutes.

Usage::

    python3 tools/bounds_check.py check      # both tables against the tree
    python3 tools/bounds_check.py run        # the numbers (a copy, minutes)
    python3 tools/bounds_check.py edges      # the comparisons at the edges
    python3 tools/bounds_check.py sites      # one edit at a time, multi-site rows
    python3 tools/bounds_check.py run --only alignment
"""

import argparse
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

SECTION = "## 5. Hard-coded numbers"
NEXT = "## 6. Doubtful, and what would settle it"

#: what a row says when it claims nothing depends on the number
SURVIVES_SAYS = "no test reads"

#: the first cell of each §5 row, as this table finds it; a case names the row
#: by a piece of its *Site* cell, so renaming a constant in the docs is a
#: complaint here rather than a silent orphan


class Case(object):
    """One §5 row: how to find it, what to move, and which tests to ask."""

    def __init__(self, row, title, edits, modules, expect="killed", why=""):
        self.row = row
        self.title = title
        self.edits = edits
        self.modules = modules
        self.expect = expect
        self.why = why

    def __repr__(self):
        return "<Case %s>" % self.title


CASES = (
    # 1 -- the folder name cut
    Case("`mc_tree.MAX_FOLDER_NAME`", "MAX_FOLDER_NAME 240",
         [("pyclassinformer/mc_tree.py", 64, "MAX_FOLDER_NAME = 240",
           "MAX_FOLDER_NAME = 200")],
         ["test_ui"]),
    # 2 -- the slots read from one vftable
    Case("`pci_utils.get_vtbl_methods(max_entries=8192)`", "max_entries 8192",
         [("pyclassinformer/pci_utils.py", 279, "max_entries=8192",
           "max_entries=1")],
         ["test_utils", "test_report"]),
    # 3 -- the bytes of one mangled name
    Case("`pci_utils.utils.get_strlit(max_len=8192)`", "get_strlit 8192",
         [("pyclassinformer/pci_utils.py", 518, "max_len=8192", "max_len=8")],
         ["test_utils"]),
    # 4 -- and the same for the length
    Case("`pci_utils.utils.get_strlen(max_len=8192)`", "get_strlen 8192",
         [("pyclassinformer/pci_utils.py", 558, "max_len=8192", "max_len=8")],
         ["test_utils"]),
    # 5 -- the hierarchy count
    Case("`msvc_rtti.MAX_BASE_CLASSES`", "MAX_BASE_CLASSES 0x4000",
         [("pyclassinformer/msvc_rtti.py", 69, "MAX_BASE_CLASSES = 0x4000",
           "MAX_BASE_CLASSES = 1")],
         ["test_rtti"]),
    # 6 -- the widget walk, both callers
    Case("`qtutils.get_widget(max_try=100)`", "max_try 100",
         [("pyclassinformer/qtutils.py", 85, "max_try=100", "max_try=1"),
          ("pyclassinformer/qtutils.py", 106, "max_try=100", "max_try=1")],
         ["test_qtutils"]),
    # 7 -- the version in every report
    Case("`pci_report.PLUGIN_VERSION`", "PLUGIN_VERSION 1.1",
         [("pyclassinformer/pci_report.py", 71, 'PLUGIN_VERSION = "1.1"',
           'PLUGIN_VERSION = "9.9"')],
         ["test_report", "test_hygiene"]),
    # 8 -- the RVA size: the base-class array's stride, and the COL fallback
    Case("the base-class array's stride", "the RVA is four bytes",
         [("pyclassinformer/msvc_rtti.py", 1224, "self.size = 4 * nb_classes",
           "self.size = 8 * nb_classes"),
          ("pyclassinformer/msvc_rtti.py", 1420, "bcdoff = ea + i * 4",
           "bcdoff = ea + i * 8"),
          ("pyclassinformer/pci_utils.py", 742, "off = 4", "off = 8")],
         ["test_rtti", "test_utils", "test_report"]),
    # 9 -- the two low bits of an address the parser accepts, and its two
    # inlined copies in the parser itself
    Case("`pci_utils.py:588`", "the alignment mask",
         [("pyclassinformer/pci_utils.py", 588, "return (colptr & 3) == 0",
           "return (colptr & 7) == 0"),
          ("pyclassinformer/msvc_rtti.py", 1424, "(bcdea & 3) != 0",
           "(bcdea & 7) != 0"),
          ("pyclassinformer/msvc_rtti.py", 2040, "(colea & 3) == 0",
           "(colea & 7) == 0")],
         ["test_utils", "test_rtti"]),
    # 10 -- the bit-to-byte unit, at all four sites that convert
    Case("the bit-to-byte unit of a member offset", "bits to bytes",
         [("pyclassinformer/ida_compat.py", 342, '"offset", 0) // 8',
           '"offset", 0) // 4'),
          ("pyclassinformer/ida_compat.py", 1056, "* 8", "* 4"),
          ("pyclassinformer/ida_compat.py", 1118, "udm.offset // 8",
           "udm.offset // 4"),
          ("pyclassinformer/pci_utils.py", 629, "member.offset // 8",
           "member.offset // 4")],
         ["test_ida_compat", "test_rtti", "test_utils"]),
    # 11 -- the two decimal digits of the SDK version
    Case("`ida_compat.get_ida_version()`", "the version digits",
         [("pyclassinformer/ida_compat.py", 174,
           "return (ver // 100, (ver % 100) // 10)",
           "return (ver // 1000, (ver % 100) // 100)")],
         ["test_ida_compat"]),
    # 12 -- the nine column widths: presentation, and the row says no test
    # reads one, so the mutation has to leave the suite green
    Case("the tree's column list", "a column width",
         [("pyclassinformer/mc_tree.py", 34, '"EA",         15',
           '"EA",         14')],
         ["test_ui"], expect="survives",
         why="a width is the chooser's layout and no reader depends on it"),
    # 13 -- the signed RVA
    Case("`pci_utils.to_signed32()`", "to_signed32",
         [("pyclassinformer/pci_utils.py", 592, "n = n & 0xffffffff",
           "n = n & 0x7fffffff")],
         ["test_utils"]),
    # 14 -- the printed warnings, in both modules that cap them
    Case("`MAX_WARNINGS` in two modules", "MAX_WARNINGS 5",
         [("pyclassinformer/pci_port.py", 248, "MAX_WARNINGS = 5",
           "MAX_WARNINGS = 2"),
          ("pyclassinformer/method_classifier.py", 214, "MAX_WARNINGS = 5",
           "MAX_WARNINGS = 2")],
         ["test_port", "test_ui"]),
    # 15 -- the cosmetic rule above a class's dump: the row says no test reads
    # it, so this one must survive too
    Case("the rule above a class's dump", "the 78-column rule",
         [("pyclassinformer/msvc_rtti.py", 2405, '"=" * 78', '"=" * 60')],
         ["test_ui", "test_report"], expect="survives",
         why="the width is cosmetic and no reader depends on it"),
    # 16 -- the Qt binding boundary
    Case("`qtutils._import_qt()`", "IDA 9.2 ships PySide6",
         [("pyclassinformer/qtutils.py", 60, "if ida_sdk_version() < 920:",
           "if ida_sdk_version() < 921:")],
         ["test_qtutils"]),
    # 17 -- the luminance threshold
    Case("`qtutils.dark_mode_checker_t._is_dark_mode(threshold=128)`",
         "the dark threshold",
         [("pyclassinformer/qtutils.py", 285, "threshold=128",
           "threshold=200")],
         ["test_qtutils"]),
    # 18 -- the byte order of a QRgb
    Case("`qtutils.py:294-297`", "the QRgb channels",
         [("pyclassinformer/qtutils.py", 294, "bgcolor &= 0xffffff",
           "bgcolor &= 0x00ffff")],
         ["test_qtutils"]),
    # 19 -- the export record's version
    Case("`pci_config.EXPORT_VERSION`", "EXPORT_VERSION 1",
         [("pyclassinformer/pci_config.py", 37, "EXPORT_VERSION = 1",
           "EXPORT_VERSION = 2")],
         ["test_utils"]),
    # 20 -- the roles in one comment
    Case("`pci_annotate.MAX_ROLES`", "MAX_ROLES 3",
         [("pyclassinformer/pci_annotate.py", 52, "MAX_ROLES = 3",
           "MAX_ROLES = 4")],
         ["test_annotation"]),
    # 21 -- the menu entries one load registers
    Case("`pyclassinformer_plugin.ENTRY_COUNT`", "ENTRY_COUNT 7",
         [("pyclassinformer_plugin.py", 120, "ENTRY_COUNT = 7",
           "ENTRY_COUNT = 6")],
         ["test_ui"]),
    # 22 -- the watch: how often and how many times, which are two numbers
    Case("`pyclassinformer_plugin.WATCH_INTERVAL_MS`", "the watch's two numbers",
         [("pyclassinformer_plugin.py", 412, "WATCH_INTERVAL_MS = 1000",
           "WATCH_INTERVAL_MS = 999"),
          ("pyclassinformer_plugin.py", 416, "WATCH_LOOKS = 10",
           "WATCH_LOOKS = 9")],
         ["test_ui"]),
    # 23 -- the four member kinds
    Case("`ida_compat.MEMBER_DWORD`", "the four member kinds",
         [("pyclassinformer/ida_compat.py", 126, "MEMBER_STRLIT = 3",
           "MEMBER_STRLIT = 2")],
         ["test_ida_compat", "test_rtti"]),
    # 24 -- the inheritance bits
    Case("the `CHD_*` and `BCD_*` bits", "the inheritance bits",
         [("pyclassinformer/msvc_rtti.py", 39, "CHD_MULTINH = 0x01",
           "CHD_MULTINH = 0x02"),
          ("pyclassinformer/msvc_rtti.py", 49, "BCD_NOTVISIBLE = 0x00000001",
           "BCD_NOTVISIBLE = 0x00000002")],
         ["test_facts", "test_rtti"]),
    Case("`0x10000`", "the scan block",
         [("pyclassinformer/pci_utils.py", 23, "SCAN_BLOCK = 0x10000",
           "SCAN_BLOCK = 0x10")],
         ["test_rtti"]),
)


#: The same rows again, with the *operator* moved instead of the number.  A
#: bound has two halves: the value (round 225) and the edge (< or <=, > or >=).
#: The value can be load-bearing and the edge still wrong by one -- a name of
#: exactly 240 characters that gets shortened, an 8192nd slot that is read
#: anyway, a parent chain that walks one step too far.  Each case below flips
#: one comparison and names the row it belongs to; unlike the numbers, none of
#: them is allowed to survive, because no row of §5 says its edge is untested.
EDGES = (
    Case("`mc_tree.MAX_FOLDER_NAME`", "a name of exactly 240",
         [("pyclassinformer/mc_tree.py", 85,
           "if len(name) > MAX_FOLDER_NAME:", "if len(name) >= MAX_FOLDER_NAME:")],
         ["test_ui"], expect="same",
         why="`name[:240]` of a 240 character name is that name, so `name !="
             " wanted` is still false and no digest is appended -- the longer"
             " comparison cuts nothing"),
    Case("`pci_utils.get_vtbl_methods(max_entries=8192)`", "the 8193rd slot",
         [("pyclassinformer/pci_utils.py", 303, "and n < max_entries:",
           "and n <= max_entries:")],
         ["test_utils", "test_report"]),
    Case("`pci_utils.get_vtbl_methods(max_entries=8192)`", "the cut at 8192",
         [("pyclassinformer/pci_utils.py", 329, "if n >= max_entries:",
           "if n > max_entries:")],
         ["test_utils", "test_report"]),
    Case("`pci_utils.utils.get_strlit(max_len=8192)`", "8192 bytes of string",
         [("pyclassinformer/pci_utils.py", 532, "if len(b) > max_len:",
           "if len(b) >= max_len:")],
         ["test_utils"]),
    Case("`pci_utils.utils.get_strlen(max_len=8192)`", "the 8193rd byte",
         [("pyclassinformer/pci_utils.py", 541, "while length < max_len:",
           "while length <= max_len:")],
         ["test_utils"]),
    Case("`pci_utils.utils.get_strlen(max_len=8192)`", "the length at 8192",
         [("pyclassinformer/pci_utils.py", 548, "if length >= max_len:",
           "if length > max_len:")],
         ["test_utils"]),
    Case("`msvc_rtti.MAX_BASE_CLASSES`", "0x4000 base classes",
         [("pyclassinformer/msvc_rtti.py", 1149,
           "1 <= self.nb_classes <= MAX_BASE_CLASSES",
           "1 <= self.nb_classes < MAX_BASE_CLASSES")],
         ["test_rtti"]),
    Case("`qtutils.get_widget(max_try=100)`", "the hundredth parent",
         [("pyclassinformer/qtutils.py", 97, "while i < max_try and",
           "while i <= max_try and")],
         ["test_qtutils"]),
    Case("`MAX_WARNINGS` in two modules", "the fifth warning",
         [("pyclassinformer/pci_port.py", 2480,
           'if counters["hierarchy_differs"] <= MAX_WARNINGS:',
           'if counters["hierarchy_differs"] < MAX_WARNINGS:')],
         ["test_port"]),
    Case("`MAX_WARNINGS` in two modules", "the classifier's fifth",
         [("pyclassinformer/method_classifier.py", 230,
           "if count <= MAX_WARNINGS:", "if count < MAX_WARNINGS:")],
         ["test_ui"]),
    Case("`pci_annotate.MAX_ROLES`", "exactly three roles",
         [("pyclassinformer/pci_annotate.py", 600,
           "if len(texts) > MAX_ROLES:", "if len(texts) >= MAX_ROLES:")],
         ["test_annotation"]),
    Case("`qtutils._import_qt()`", "IDA 9.2 exactly",
         [("pyclassinformer/qtutils.py", 60, "if ida_sdk_version() < 920:",
           "if ida_sdk_version() <= 920:")],
         ["test_qtutils"]),
    Case("`qtutils.dark_mode_checker_t._is_dark_mode(threshold=128)`",
         "exactly 0x808080",
         [("pyclassinformer/qtutils.py", 298,
           "if red < threshold and green < threshold and blue < threshold:",
           "if red <= threshold and green <= threshold and blue <= threshold:")],
         ["test_qtutils"]),
)


def rows(root):
    """The 25 table rows of §5, as written."""
    text = (pathlib.Path(root) / "docs" / "inventory.md").read_text(
        encoding="utf-8")
    section = text.split(SECTION)[1].split(NEXT)[0]
    return [line for line in section.splitlines()
            if line.startswith("| `") or line.startswith("| the ")]


def problems(root):
    """Everything that would make the table a lie, as sentences.

    The four questions are the four ways the table can drift: a site line that
    no longer holds the literal (the code moved, or the literal was edited), a
    test module that was renamed, a case whose row is not in §5 (the row was
    re-worded or removed), and a §5 row no case moves -- a number nobody
    asked about again.
    """
    out = []
    root = pathlib.Path(root)
    text = (root / "docs" / "inventory.md").read_text(encoding="utf-8")
    table = rows(root)
    covered = {}
    for case in CASES:
        if case.expect not in ("killed", "survives"):
            out.append("%s: expect must be killed or survives, not %r"
                       % (case.title, case.expect))
        if case.row not in text:
            out.append("%s: §5 no longer names %r" % (case.title, case.row))
            continue
        row = [_ for _ in table if case.row in _]
        if not row:
            out.append("%s: %r is in the file but not in a §5 table row"
                       % (case.title, case.row))
            continue
        covered[row[0]] = covered.get(row[0], 0) + 1
        if case.expect == "survives" and SURVIVES_SAYS not in row[0]:
            out.append("%s: this case expects the tests not to notice, and "
                       "the row does not say %r" % (case.title, SURVIVES_SAYS))
        for path, line, old, new in case.edits:
            full = root / path
            if not full.is_file():
                out.append("%s: there is no %s" % (case.title, path))
                continue
            lines = full.read_text(encoding="utf-8").split("\n")
            if not 1 <= line <= len(lines):
                out.append("%s: %s has no line %d" % (case.title, path, line))
                continue
            if old not in lines[line - 1]:
                out.append("%s: %s:%d does not say %r (%r)"
                           % (case.title, path, line, old,
                              lines[line - 1].strip()))
            elif new == old:
                out.append("%s: %s:%d is moved to itself" % (case.title, path,
                                                             line))
        for module in case.modules:
            if not (root / "tests" / (module + ".py")).is_file():
                out.append("%s: there is no test module %s"
                           % (case.title, module))
    for case in EDGES:
        if case.expect not in ("killed", "same"):
            out.append("%s: an edge is either killed or provably the same, "
                       "not %r" % (case.title, case.expect))
        if case.expect == "same" and not case.why:
            out.append("%s: a mutation that changes nothing has to say why"
                       % case.title)
        if case.row not in text:
            out.append("%s: §5 no longer names %r" % (case.title, case.row))
        for path, line, old, new in case.edits:
            full = root / path
            if not full.is_file():
                out.append("%s: there is no %s" % (case.title, path))
                continue
            lines = full.read_text(encoding="utf-8").split("\n")
            if not 1 <= line <= len(lines):
                out.append("%s: %s has no line %d" % (case.title, path, line))
                continue
            if old not in lines[line - 1]:
                out.append("%s: %s:%d does not say %r (%r)"
                           % (case.title, path, line, old,
                              lines[line - 1].strip()))
        for module in case.modules:
            if not (root / "tests" / (module + ".py")).is_file():
                out.append("%s: there is no test module %s"
                           % (case.title, module))
    for row in table:
        if row not in covered:
            cell = row.split("|")[1].strip()
            out.append("§5 row with no mutation: %s" % (cell,))
    return out


def sites(root):
    """The number table again, one *edit* at a time.

    Three of the 25 rows guard more than one line -- the RVA of row 8, the mask
    of row 9, the bit-to-byte unit of row 10 -- and a case that moves all of them
    together cannot say which one the test saw: the first site to break the test
    hides the rest.  A site nobody's test can see is a site the table does not
    really hold, so this command moves each edit alone and says so.
    """
    answers = []
    for case in CASES:
        if len(case.edits) < 2:
            continue
        for path, line, old, new in case.edits:
            one = Case(case.row, "%s (%s:%d)" % (case.title, os.path.basename(path),
                                                 line),
                       [(path, line, old, new)], case.modules,
                       expect=case.expect, why=case.why)
            actual, failed = _run(str(root), one)
            answers.append((one, actual, failed))
    return answers


#: How long one case may take.  The slowest module of the suite is about three
#: minutes on the machine this file was written on; half an hour is not a limit
#: a real test meets, it is the point at which a mutant that loops forever would
#: otherwise hang the whole walk in silence (round 261).
TIMEOUT = 1800


def _purge(folder):
    """Drop the bytecode, or a same-size edit inside one second is not seen."""
    for name in os.listdir(folder):
        if name == "__pycache__":
            shutil.rmtree(os.path.join(folder, name), ignore_errors=True)
        elif os.path.isdir(os.path.join(folder, name)):
            _purge(os.path.join(folder, name))


def _run(root, case):
    """Mutate a copy of the tree and answer "killed", "survives" or "hung"."""
    with tempfile.TemporaryDirectory(prefix="bounds-") as tmp:
        copy = os.path.join(tmp, "tree")
        shutil.copytree(root, copy, ignore=shutil.ignore_patterns(
            ".git", "__pycache__", "*.pyc", ".mypy_cache", "build", "dist"))
        for path, line, old, new in case.edits:
            full = os.path.join(copy, path)
            with open(full, encoding="utf-8") as handle:
                lines = handle.read().split("\n")
            lines[line - 1] = lines[line - 1].replace(old, new, 1)
            with open(full, "w", encoding="utf-8") as handle:
                handle.write("\n".join(lines))
        _purge(copy)
        environment = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        hung = False
        try:
            done = subprocess.run([sys.executable, "-B", "-m", "unittest"]
                                  + list(case.modules),
                                  cwd=os.path.join(copy, "tests"),
                                  env=environment, stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT, timeout=TIMEOUT)
        except subprocess.TimeoutExpired:
            hung = True
    if hung:
        #: A mutant that makes a test loop is not a test that noticed it: the
        #: suite did not finish, so nothing was proved either way, and saying
        #: "killed" here would be the one answer this file must never invent.
        return "hung", ["the tests did not finish in %d seconds" % TIMEOUT]
    text = done.stdout.decode("utf-8", "replace")
    failed = [line for line in text.splitlines()
              if line.startswith(("FAIL:", "ERROR:"))]
    return ("killed" if done.returncode else "survives"), failed[:1]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("command",
                        choices=("check", "run", "edges", "sites"), nargs="?",
                        default="check")
    parser.add_argument("--root", default=".")
    parser.add_argument("--only", default="",
                        help="run the cases whose title contains this")
    arguments = parser.parse_args(argv)
    root = pathlib.Path(arguments.root)
    if not (root / "docs" / "inventory.md").is_file():
        print("bounds_check.py: error: {} is not the repository root"
              .format(root), file=sys.stderr)
        return 2
    complaints = problems(root)
    for complaint in complaints:
        print("  ! " + complaint)
    if arguments.command == "check":
        print("%d numbers and %d edges moved, %d §5 rows, %d complaints"
              % (len(CASES), len(EDGES), len(rows(root)), len(complaints)))
        return 1 if complaints else 0
    if complaints:
        return 1
    if arguments.command == "sites":
        answers = sites(root)
        missed = [one for one, actual, _ in answers if actual != "killed"]
        for one, actual, failed in answers:
            print("%-52s %s" % (one.title, actual))
            if failed:
                print("    " + failed[0][:100])
        print("%d sites of multi-site rows, %d a test sees"
              % (len(answers), len(answers) - len(missed)))
        return 1 if missed else 0
    cases = EDGES if arguments.command == "edges" else CASES
    wrong = ran = 0
    for case in cases:
        if arguments.only and arguments.only not in case.title:
            continue
        actual, failed = _run(str(root), case)
        wanted = "survives" if case.expect == "same" else case.expect
        agrees = actual == wanted
        wrong += 0 if agrees else 1
        ran += 1
        if case.expect == "same":
            #: An edge is the one row that moves nothing, so its line reads
            #: "-- why" whether or not the copy was the same.  A test that kills
            #: it used to print that same line, and only the count said so.
            note = ("-- " + case.why) if agrees else \
                   "the row says the same -- " + case.why
        else:
            note = "" if agrees else "the row says %s -- %s" % (case.expect,
                                                                case.why)
        print("%-28s %-8s %s" % (case.title, actual, note))
        if failed:
            print("    " + failed[0][:100])
    print("%d of %d agree with their row" % (ran - wrong, ran))
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
