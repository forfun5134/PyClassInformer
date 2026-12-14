"""The words the README quotes are the words the code prints.

A report is only as good as the promise that what it says and what it does are
the same.  Rounds 45-52 added a chain of facts (a short method list, a capped
one, an unchecked end, a refused comment), and each of them is described in the
README with the exact sentence the plugin prints.  A test cannot read prose, but
it can check the two things that go wrong:

- the sentence in the README drifts from the sentence in the code (a rename, a
  re-worded warning), so the documentation teaches words the user will never
  see;
- the sentence is wrapped across two lines inside its backticks, so it cannot
  be copied out of the README and no string check can find it.

The pairs below are the documented sentence and the source fragment that
produces it.  ``%s`` in the source fragment is the value the sentence shows.
"""

import ast
import glob
import os
import re
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
README = os.path.join(ROOT, "README.md")
PLUGIN_DIR = os.path.join(ROOT, "pyclassinformer")
TOOLS_DIR = os.path.join(ROOT, "tools")

#: (the sentence the README quotes, the module, the source fragment)
DOCUMENTED = (
    # a method walk that stopped at a slot IDA has not made code (round 45)
    ("method walk stopped at 0x... (the slot holds 0x..., which IDA has not made code)",
     "msvc_rtti.py", "method walk stopped at {:#x} (the slot holds {:#x}, which IDA has"),
    ("walk stopped at 0x...",
     "msvc_rtti.py", 'return "walk stopped at {:#x}".format(stopped["slot"])'),
    # the 8192-slot cap (rounds 49, 50)
    ("cut at 8192 slots",
     "msvc_rtti.py", 'return "cut at {}".format(plural(stopped["max_entries"], "slot"))'),
    ("method list cut at 8192 slots (the vftable has more)",
     "msvc_rtti.py", 'method list cut at {} (the vftable has more)'),
    ("is longer than the method walk reads (max_entries = 8192)",
     "pci_utils.py", "the method walk reads (max_entries = {})"),
    ("vftables with a short method list",
     "msvc_rtti.py", '"vftables with a short method list"'),
    ("vftables cut at the slot limit",
     "msvc_rtti.py", '"vftables cut at the slot limit"'),
    # the end check that failed (round 51)
    ("end check failed at 0x...",
     "msvc_rtti.py", 'return ("end check failed at {:#x}".format(slot) if slot'),
    ("the end of this vftable was not checked at 0x...",
     "msvc_rtti.py", "the end of this vftable was not checked at {}"),
    ("failed (2 vftables could not be checked: a method list may include slots "
     "that belong to the next structure)",
     "msvc_rtti.py", '"failed ({} could not be checked: {})"'),
    ("vftable symbols not reported",
     "msvc_rtti.py", '"vftable symbols not reported"'),
    ("vftable end check",
     "msvc_rtti.py", '"vftable end check"'),
    # a report read as a source (round 78)
    ("is a report of this plugin, not a port file: its names are used.",
     "pci_port.py", "is a report of this plugin, not a port file: its "),
    ("converted from a report", "pci_port.py", 'text += ", converted from a report"'),
    # a comment IDA refused (round 52)
    ("2 comments could not be written",
     "pci_annotate.py", '"{} could not be written"'),
    ("the comment at 0x",
     "pci_annotate.py", '"comment at {:#x}"'),
    # a name of the port tool that may not be written (rounds 58, 59): the two
    # counters of a refusal, which the README keeps apart, and the singular of a
    # counter that counts a noun
    ("had no name in the port file", "pci_port.py", '"had no name in the port file"'),
    ("could not be named here", "pci_port.py", '"could not be named here"'),
    ("1 pure slot", "pci_port.py", '"pure slot", "pure slots"'),
    # the key names, which are the API of the reports
    ("method_walk_stopped_at", "pci_report.py", '"method_walk_stopped_at"'),
    ("end_check_failed_at", "pci_report.py", '"end_check_failed_at"'),
    ("method_lists_stopped", "msvc_rtti.py", '"method_lists_stopped"'),
    ("method_lists_capped", "msvc_rtti.py", '"method_lists_capped"'),
    ("Walk Stop Reason", "pci_report.py", '"Walk Stop Reason"'),
    ("End Check Problem", "pci_report.py", '"End Check Problem"'),
)

#: the counters of annotate(), which the README lists for the same reason
COUNTERS = ("comments", "func_comments", "type_comments", "skipped",
            "comments_failed", "func_comments_failed", "type_comments_failed")


def read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


class TestTheDocumentedWording(unittest.TestCase):
    """Every quoted sentence is in the README, on one line, and in the code."""

    def setUp(self):
        self.readme = read(README)

    def test_the_sentence_is_in_the_readme_on_one_line(self):
        for sentence, _, _ in DOCUMENTED:
            self.assertTrue(sentence in self.readme,
                            "not in the README (or wrapped across lines): "
                            + sentence)

    def test_the_source_produces_the_sentence(self):
        for sentence, module, fragment in DOCUMENTED:
            source = read(os.path.join(PLUGIN_DIR, module))
            self.assertTrue(fragment in source,
                            "{} no longer produces {!r}".format(module, sentence))

    def test_the_counters_of_annotate_are_documented(self):
        self.assertIn("`pci_annotate.annotate()`", self.readme)
        for key in COUNTERS:
            self.assertIn("`{}`".format(key), self.readme)

    def test_the_counters_are_the_ones_annotate_can_return(self):
        """Nothing is documented that a run cannot put in the counters."""
        import harness
        img, expected = harness.build(harness.SI_CLASSES, x64=True)
        import pyclassinformer.pci_annotate as pci_annotate
        result = harness.quiet(harness.parse, img)
        counters = pci_annotate.annotate(result)
        unknown = set(counters) - set(COUNTERS)
        self.assertEqual(unknown, set(), counters)

    def test_a_quoted_sentence_is_quoted_whole(self):
        """A backtick span that starts on one line and ends on the next cannot
        be copied out of the README, and no test can look for it."""
        fenced = False
        for number, line in enumerate(self.readme.split("\n"), 1):
            if line.strip().startswith("```"):
                fenced = not fenced
                continue
            if fenced:
                continue
            self.assertEqual(line.count("`") % 2, 0,
                             "an unbalanced code span on README line {}: {}"
                             .format(number, line[:80]))


class TestTheDocsAreWellFormed(unittest.TestCase):
    """Numbering, alignment and order: the things a reader notices first."""

    def test_the_checks_of_the_ida_document_are_numbered_in_order(self):
        doc = read(os.path.join(ROOT, "docs", "real-ida-checks.md"))
        sections = [int(n) for n in re.findall(r"^## (\d+)\.", doc, re.M)]
        self.assertEqual(sections, list(range(1, len(sections) + 1)))
        seen = {}
        for section, item in re.findall(r"^\| (\d+)\.(\d+) \|", doc, re.M):
            seen.setdefault(int(section), []).append(int(item))
        for section, items in sorted(seen.items()):
            self.assertEqual(items, list(range(1, len(items) + 1)),
                             "section {} is out of order: {}".format(section, items))

    def test_the_summary_labels_fit_the_column(self):
        """Every label is padded to 42 characters: a longer one moves the
        number of that line, and only that line, out of the block."""
        import harness
        img, expected = harness.build(harness.SI_CLASSES, x64=True)
        import pyclassinformer.msvc_rtti as msvc_rtti
        result = harness.quiet(harness.parse, img)
        text = msvc_rtti.rtti_parser.render_summary(result)
        for line in text.splitlines():
            if not line.startswith("  ") or line.startswith("  ="):
                continue
            label = line[2:].split("  ")[0].rstrip()
            self.assertLessEqual(len(label), 42, line)

    def test_every_local_link_points_at_a_file_that_is_there(self):
        """A document that links to a file nobody has is a broken picture.

        The links are the images, the three documents and the icon -- and the
        case matters: ``/images/Result.png`` is the same file on macOS and no
        file at all on Linux, which is where the plugin is also run (round 183).
        """
        links = 0
        for name in ("README.md", os.path.join("docs", "inventory.md"),
                     os.path.join("docs", "ida-9.5-api-check.md"),
                     os.path.join("docs", "real-ida-checks.md"),
                     os.path.join("tests", "README.md")):
            path = os.path.join(ROOT, name)
            text = read(path)
            for target in re.findall(r"\]\(([^)\s]+)\)", text):
                if target.startswith(("http://", "https://", "mailto:", "#")):
                    continue
                full = os.path.normpath(os.path.join(ROOT, target.lstrip("/")))
                self.assertTrue(os.path.isfile(full), (name, target))
                # the same name, letter for letter, in its folder
                self.assertIn(os.path.basename(full), os.listdir(os.path.dirname(full)),
                              (name, target))
                links += 1
        self.assertGreater(links, 20, "the README links more than this")

    def test_every_call_the_inventory_names_is_a_call_of_this_repository(self):
        """Three names in the inventory were none of its code's (round 184).

        ``get_version()``, ``menu_state()`` and ``_verdict()`` were cited with
        the confidence of a line number beside them: two had been renamed and
        one was never written.  The walk of item 89 checks ``module.name(`` in
        the documents it lists; a bare ``name()`` was nobody's business until
        this test.  Builtins and SDK names are not the question here -- the
        inventory describes *this* code, so a call it writes must be one.
        """
        import ast
        import builtins
        defined = set(dir(builtins))
        for folder in ("pyclassinformer", "tests", "tools"):
            for base, _dirs, names in os.walk(os.path.join(ROOT, folder)):
                for name in names:
                    if not name.endswith(".py"):
                        continue
                    with open(os.path.join(base, name), encoding="utf-8") as handle:
                        tree = ast.parse(handle.read())
                    for node in ast.walk(tree):
                        if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
                            defined.add(node.name)
        with open(os.path.join(ROOT, "pyclassinformer_plugin.py"),
                  encoding="utf-8") as handle:
            for node in ast.walk(ast.parse(handle.read())):
                if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
                    defined.add(node.name)
        text = read(os.path.join(ROOT, "docs", "inventory.md"))
        named = set(re.findall(r"``?([A-Za-z_]\w*)\(\)``?", text))
        self.assertGreater(len(named), 40, "the inventory no longer names calls")
        self.assertEqual([], sorted(name for name in named if name not in defined),
                         "the inventory names a call this repository does not have")

    def test_every_image_is_shown_by_a_document(self):
        """A screenshot nothing links was never corrected, only abandoned.

        ``images/config.png`` was the options form with six of its thirteen
        boxes and the labels of the round that added them; the README stopped
        linking it when the form grew, and the file stayed (round 183).
        """
        shown = set()
        for name in ("README.md", os.path.join("docs", "inventory.md"),
                     os.path.join("docs", "ida-9.5-api-check.md"),
                     os.path.join("docs", "real-ida-checks.md")):
            for target in re.findall(r"\]\(([^)\s]+)\)", read(os.path.join(ROOT, name))):
                shown.add(os.path.basename(target.split("#")[0]))
        images = os.listdir(os.path.join(ROOT, "images"))
        self.assertGreater(len(images), 5, "the README shows its screenshots")
        self.assertEqual([], sorted(name for name in images if name not in shown),
                         "an image no document shows")

    def test_the_columns_of_the_csv_are_the_ones_the_readme_lists(self):
        import harness
        harness.reset_modules()      # also puts the plugin package on sys.path
        doc = read(README)
        block = doc[doc.index("carries ten facts"):]
        block = block[:block.index("`Abstract` is *not* a column")]
        titles = re.findall(r"^\| `([^`]+)`", block, re.M)
        import pyclassinformer.pci_report as pci_report
        self.assertEqual(titles, [c["title"] for c in pci_report.CSV_EXTRA_COLUMNS])


class TestTheNumbersInTheDocs(unittest.TestCase):
    """A count in a document that nobody updates is a lie waiting to happen."""

    def test_no_document_leaves_a_number_as_a_placeholder(self):
        """A number nobody filled in is worse than a stale one, and quieter.

        Round 264's paragraph in [`docs/inventory.md`](/docs/inventory.md) ended
        "the checks now see **NNNN calls, 0 wrong**", and every gate over the
        document was green for a round: the three checks that quote a count only
        ask that *some* paragraph holds the number, and round 263's paragraph
        happened to hold the one round 264's tree still had.  A placeholder is
        not a number, so it has nowhere to hide now: a run of four or more
        ``N``s, or a ``TBD``, is refused in every document (round 265).  The
        conventional ``TODO``/``FIXME`` are not on that list because a document
        legitimately *quotes* them, as the census of the package's comments
        does.
        """
        # four, not three: ``module.py:NNN`` is how the README describes the
        # shape of a citation, and round 264's placeholder was ``**NNNN**``
        placeholders = [r"\bN{4,}\b", r"\bTBD\b"]
        paths = [README] + [os.path.join(ROOT, "docs", name)
                            for name in sorted(os.listdir(os.path.join(ROOT, "docs")))
                            if name.endswith(".md")]
        paths.append(os.path.join(HERE, "README.md"))
        for path in paths:
            text = read(path)
            for shape in placeholders:
                found = re.findall(shape, text)
                self.assertEqual([], found,
                                 "{}: {} placeholder(s) of the shape {}".format(
                                     os.path.basename(path), len(found), shape))

    def test_the_readme_claims_no_test_count(self):
        self.assertNotRegex(read(README), r"\b\d+ tests\b")

    def test_every_test_the_documentation_names_exists(self):
        """A document that cites ``test_something`` keeps it alive.

        Round 122: item 68 cites seven tests by name, and a rename -- or a test
        that was never written -- would leave the document claiming evidence
        that is not there.  A name is either a module of ``tests/`` or a ``def``
        inside one of them.
        """
        sources = ""
        for name in sorted(os.listdir(HERE)):
            if name.endswith(".py"):
                sources += read(os.path.join(HERE, name))
        # only the two documents: the README names a *binary* ``test_x64.exe``,
        # which is not a test, and the walk would read it as one
        for path in sorted(os.listdir(os.path.join(ROOT, "docs"))):
            if not path.endswith(".md"):
                continue
            doc = read(os.path.join(ROOT, "docs", path))
            for name in set(re.findall(r"\b(test_[a-z_0-9]+)\b", doc)):
                module = os.path.join(HERE, name + ".py")
                self.assertTrue(
                    os.path.exists(module) or ("def " + name) in sources,
                    "{} names {}, which no test defines".format(path, name))

    def test_the_feature_table_counts_its_tests(self):
        """Every ``module (N)`` in item 66 is the count of that module.

        The table said ``test_port`` (227) while the module had 233, and then
        238: a number in prose is the kind that goes stale silently (round 122).
        Round 202 found a row the rule had never looked at: the first one writes
        ``(11: the defaults, form vs options, ...)`` -- a count, a colon and the
        list of what it counts -- and the pattern asked for a closing parenthesis
        right after the digits, so that row's number was read by nothing and had
        been 11 while the class had 15.  The group is optional now.
        """
        import unittest as unittest_module
        doc = read(os.path.join(ROOT, "docs", "ida-9.5-api-check.md"))
        pairs = re.findall(
            r"``(test_[a-z_0-9]+(?:\.[A-Za-z_0-9]+)?)``\s*\((\d+)(?::[^)]*)?\)", doc)
        self.assertTrue(pairs, "the table no longer states a count")
        loader = unittest_module.defaultTestLoader
        for name, claimed in pairs:
            if "." in name:
                module_name, class_name = name.split(".")
                module = __import__(module_name)
                suite = loader.loadTestsFromTestCase(getattr(module, class_name))
            else:
                suite = loader.discover(HERE, pattern=name + ".py")
            self.assertEqual(int(claimed), suite.countTestCases(),
                             "{} says {} tests, the module has {}".format(
                                 name, claimed, suite.countTestCases()))

    def test_the_api_check_counts_its_own_tests(self):
        doc = read(os.path.join(ROOT, "docs", "ida-9.5-api-check.md"))
        claimed = re.search(r"test_ida_9_5_api\.py` \((\d+) tests\)", doc)
        self.assertIsNotNone(claimed, "the doc no longer states the number")
        import unittest as unittest_module
        suite = unittest_module.defaultTestLoader.discover(
            HERE, pattern="test_ida_9_5_api.py")
        self.assertEqual(int(claimed.group(1)), suite.countTestCases())


class TestTheFunctionsTheDocsName(unittest.TestCase):
    """A document that writes ``module.function(`` names one that exists.

    Two renames had left their old names in the document (round 144): the
    description of the ``set_dock_pos()`` fix said ``pyclassinformer.run()`` --
    the run is `run_pci()` -- and the description of the folder fix still said
    ``mkdir_answer_name()``, which round 138 replaced with `dterr_name()`.
    Neither can be grepped: a reader who trusts the document goes looking for a
    function that is not there, and the fix it describes reads as if it were in
    another file.

    A name is looked up where the document puts it.  The module list is the
    folder ``pyclassinformer/``, so a module added tomorrow is covered the day it
    is added, and the name is either an attribute of that module or a method of
    a class it defines -- the document writes ``pci_chooser.OnPopup()`` for a
    method, because that is where a reader will find it.
    """

    #: the names a document keeps although the code no longer has them, and the
    #: number of places that may name one.  A name in this list is not free --
    #: one more place is a document that went back to the old name, which is
    #: exactly the failure the walk exists for (line 1610 of the API check did go
    #: back, once, and the item that records it quotes the failure).
    KEPT = {"dirtree_utils.mkdir_answer_name": 1,   # renamed in round 138
            "pyclassinformer.run": 2}               # fixed in round 144, quoted

    #: what replaced each of them, which the documents must name as well, so an
    #: exception cannot outlive the sentence that explains it
    REPLACED = {"dirtree_utils.mkdir_answer_name": "`dterr_name()`",
                "pyclassinformer.run": "`run_pci()`"}

    #: names that no module of the package has at all, with the number of places
    #: that may write them -- counted *wherever* they appear, because the walk
    #: above only sees a name with its module in front of it, and a sentence that
    #: describes a fix writes one alone.  The round found this hole by mutating
    #: the document: putting ``mkdir_answer_name()`` back in the sentence about
    #: the folder fix (line 3299) left the prefixed count at 1.  The three places
    #: are the sentence that records the rename (line 3518) and the two in the
    #: item that explains why it is an exception.
    GONE = {"mkdir_answer_name": 3}

    def documents(self):
        """Every document that talks about the code: the README and ``docs/``."""
        paths = [README]
        directory = os.path.join(ROOT, "docs")
        paths += [os.path.join(directory, name)
                  for name in sorted(os.listdir(directory)) if name.endswith(".md")]
        return [(path, read(path)) for path in paths]

    def test_a_document_names_functions_that_exist(self):
        import harness
        harness.reset_modules()          # the plugin package, with IDA mocked
        import importlib
        modules = sorted(name[:-3] for name in os.listdir(PLUGIN_DIR)
                         if name.endswith(".py"))
        pattern = re.compile(r"\b(" + "|".join(re.escape(name) for name in modules)
                             + r")\.([A-Za-z_]\w*)\(")
        found = 0
        kept = {}
        for path, text in self.documents():
            for index, line in enumerate(text.splitlines(), 1):
                for module_name, name in pattern.findall(line):
                    where = "{}.{}".format(module_name, name)
                    if where in self.KEPT:
                        kept[where] = kept.get(where, 0) + 1
                        continue
                    found += 1
                    module = importlib.import_module("pyclassinformer." + module_name)
                    known = hasattr(module, name) or any(
                        isinstance(value, type) and hasattr(value, name)
                        for value in vars(module).values())
                    self.assertTrue(
                        known,
                        "{}:{} names {}(), which pyclassinformer/{}.py does not "
                        "have".format(os.path.basename(path), index, where,
                                      module_name))
        self.assertGreater(found, 30, "the walk stopped finding the names")
        for where, allowed in self.KEPT.items():
            self.assertEqual(
                allowed, kept.get(where, 0),
                "{} is named {} times, {} is the number of places that may name "
                "an old one".format(where, kept.get(where, 0), allowed))

    def test_a_name_no_module_has_is_counted_wherever_it_is_written(self):
        """A name written without its module is invisible to the walk above."""
        text = "".join(text for _path, text in self.documents())
        for name, allowed in self.GONE.items():
            found = len(re.findall(r"\b{}\(".format(re.escape(name)), text))
            self.assertEqual(
                allowed, found,
                "{} is written {} times, {} is the number of sentences that "
                "mean an old name".format(name, found, allowed))

    def test_the_old_name_the_document_keeps_is_still_explained(self):
        """The exception is a sentence, not a hole in the walk."""
        text = "".join(text for _path, text in self.documents())
        for old, new in self.REPLACED.items():
            self.assertIn(old + "()", text)
            self.assertIn(new, text)

    def test_the_numbers_of_the_walk_are_the_ones_the_document_states(self):
        """Item 89 counts itself, and a count in prose goes stale silently.

        The sentence says how many names the walk reads and where they are; the
        walk is run again here over the same documents, module list and pattern.
        """
        import harness
        harness.reset_modules()
        modules = sorted(name[:-3] for name in os.listdir(PLUGIN_DIR)
                         if name.endswith(".py"))
        pattern = re.compile(r"\b(" + "|".join(re.escape(name) for name in modules)
                             + r")\.([A-Za-z_]\w*)\(")
        counts = {}
        for path, text in self.documents():
            counts[os.path.basename(path)] = len(pattern.findall(text))
        # the sentence is wrapped over two lines in the document, so it is read
        # with its whitespace flattened: a re-wrap must not fail the count
        doc = " ".join(read(os.path.join(ROOT, "docs",
                                         "ida-9.5-api-check.md")).split())
        claimed = re.search(
            r"It is (\d+) names over (\d+) modules today \((\d+) in the README, "
            r"(\d+) in this document, (\d+) in `docs/real-ida-checks\.md`, "
            r"(\d+) in `docs/inventory\.md`\)",
            doc)
        self.assertIsNotNone(claimed, "item 89 no longer states the numbers")
        claimed = [int(number) for number in claimed.groups()]
        self.assertEqual(claimed, [sum(counts.values()), len(modules),
                                   counts["README.md"],
                                   counts["ida-9.5-api-check.md"],
                                   counts["real-ida-checks.md"],
                                   counts["inventory.md"]],
                         "item 89 says {}, the walk counts {}".format(
                             claimed, counts))



class TestTheFourLists(unittest.TestCase):
    """Item 164 counts the four lists, and this recounts three of them.

    A question the API document asks over and over is "what is not known yet",
    and the answer is four lists in two files: what has no implementation (§1 of
    the inventory), what is hard-coded (§5), what is doubtful (§6), and what the
    SDK does not answer for (§1 of this document, counted by the checks that
    print it).  Round 209 wrote them down together -- and a table of counts is
    exactly the kind of sentence nothing recounts (round 198's lesson).
    """

    def inventory(self):
        with open(os.path.join(ROOT, "docs", "inventory.md"),
                  encoding="utf-8") as handle:
            return handle.read()

    def rows_of(self, title, following, header):
        """The data rows of one of the inventory's tables."""
        text = self.inventory()
        start = text.index(title)
        section = text[start:text.index(following, start)]
        return [line for line in section.split("\n")
                if line.startswith("| ") and not line.startswith("| ---")
                and not line.startswith(header)]

    def item(self):
        """``(the whole item as one line, {name: count})`` from its table."""
        with open(os.path.join(ROOT, "docs", "ida-9.5-api-check.md"),
                  encoding="utf-8") as handle:
            text = handle.read()
        start = text.index("164. **The four lists")
        block = text[start:text.index("\n## 5. ", start)]
        table = {}
        for line in block.split("\n"):
            cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
            if len(cells) < 4 or not cells[2].startswith("**"):
                continue
            name = cells[0].strip("* ")
            number = cells[2].strip("* ")
            if number.isdigit():
                table[name] = int(number)
        return " ".join(block.split()), table

    def test_the_counts_are_the_rows_the_inventory_has(self):
        counted = {
            "not implemented": len(self.rows_of("## 1. ", "## 2. ", "| Site")),
            "hard-coded": len(self.rows_of("## 5. ", "## 6. ", "| Literal")),
            "doubtful": len(self.rows_of("## 6. ", "## 7. ", "| Doubt")),
        }
        self.assertEqual(8, counted["not implemented"])
        self.assertEqual(25, counted["hard-coded"])
        self.assertEqual(9, counted["doubtful"])
        text, table = self.item()
        self.assertEqual({"not implemented", "hard-coded", "doubtful", "unknown"},
                         set(table), "item 164's table is another four lists")
        for name, number in counted.items():
            self.assertEqual(number, table[name],
                             "item 164 says %s for %s" % (table[name], name))
        # the fourth list is the one the SDK comparison prints, so it is added
        # up here rather than recounted: 78 callables + 90 names + 6 constants
        # (round 216 took it from 305 -- the C++ declaration is a signature too
        # -- round 217 from 229, reading a method out of its class's body, round
        # 218 from 178 by reading `ea_t(-1)` as the number it is, and round 223
        # from 176 by removing two names the model had invented on SDK types)
        self.assertEqual(174, table["unknown"])
        for number in ("78", "90", "6"):
            self.assertIn("**%s**" % number, text)
        # and the parts of the 78 are on the same line as the 78, so a reader is
        # not left with a lump: 3 the SDK exports, 36 the model's own (35 by
        # rule, 1 named), 36 protocol methods, 3 a name that belongs elsewhere
        for number in ("3", "36", "35", "1"):
            self.assertIn("**" + number + "**", text)

    def section_one(self):
        """§1's table and the two paragraphs under it: the whole answer."""
        text = self.inventory()
        return text[text.index("## 1. "):text.index("## 2. ")]

    def test_every_body_that_does_nothing_is_in_section_one(self):
        """§9.1 is the same question asked of the source, and it found twelve.

        Round 246 read the two lists against each other: §1 had six rows and
        §9.1 twelve, and one of the twelve -- ``pci_chooser_t.OnInit`` -- was in
        neither the table nor its paragraph.  A body the walk counts is a body
        the document has to answer for, so the two lists are compared here.
        """
        text = self.inventory()
        table = text[text.index("### 9.1 "):text.index("### 9.2 ")]
        names = []
        for line in table.split("\n"):
            if line.startswith("| ``"):
                names.append(line.strip("|").split("|")[0].strip().strip("`")
                             .split(".")[-1])
        self.assertGreater(len(names), 8, "the walk of §9.1 found no rows")
        section = self.section_one()
        self.assertEqual([], [name for name in names if name not in section],
                         "§1 does not explain: "
                         + ", ".join(name for name in names if name not in section))

    def test_every_abstract_method_is_in_section_one(self):
        """The package has one ``raise NotImplementedError``; §1 has to say so.

        Round 246: the base class of the RTTI structures answers ``raise
        NotImplementedError`` and no list explained it -- a reader asking what is
        unimplemented found the callbacks and not the method.  The rule is the
        shape, not the name: a function whose body raises ``NotImplementedError``
        is a body with no implementation, and §1 is where that is answered.
        """
        abstract = []
        for path in sorted(glob.glob(os.path.join(PLUGIN_DIR, "*.py"))):
            for node in ast.walk(ast.parse(read(path))):
                if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                for inner in ast.walk(node):
                    if isinstance(inner, ast.Raise) and isinstance(inner.exc, ast.Name) \
                            and inner.exc.id == "NotImplementedError":
                        abstract.append(node.name)
        self.assertTrue(abstract, "the walk stopped finding the abstract method")
        section = self.section_one()
        self.assertEqual([], [name for name in abstract if name not in section],
                         "§1 does not explain: " + ", ".join(abstract))

    def test_the_open_doubts_are_the_probes(self):
        import sys
        sys.path.insert(0, TOOLS_DIR)
        import rows_check
        self.assertEqual(8, len(rows_check.probes(ROOT)))
        self.assertIn("**8** of them are open", self.item()[0])


class TestTheLinesTheDocsCite(unittest.TestCase):
    """A document that writes ``module.py:NNN`` points at a line that is there.

    Round 192 counted the internal citations -- 264 of them over seventeen
    files -- and twelve landed on a blank line: the code had moved under them,
    a line or five at a time, and nothing noticed.  A stale citation is worse
    than no citation: it is precise enough to be trusted, and a reader who goes
    there finds a blank line and concludes that the document is out of date
    about everything.

    The rule is the mechanical half of the question -- the file exists, the line
    exists in it, and the line is not blank.  What the line *says* is the half a
    reader checks; `tools/sentences.py` holds the quoted sentences and
    `tools/sdk_check.py` the ones that point into the SDK.
    """

    #: the pattern the code writes a citation with, and a range's first number
    CITATION = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*\.py):(\d+)(?:-(\d+))?\b")

    def files(self):
        """The documents, and the Python that talks about the code in comments."""
        paths = [README]
        directory = os.path.join(ROOT, "docs")
        paths += [os.path.join(directory, name)
                  for name in sorted(os.listdir(directory)) if name.endswith(".md")]
        for folder in (PLUGIN_DIR, TOOLS_DIR, HERE):
            for name in sorted(os.listdir(folder)):
                if name.endswith(".py"):
                    paths.append(os.path.join(folder, name))
        return paths

    def source(self, name):
        """The file a citation names, or ``None`` when this repository has none.

        The model under ``tests/mock_ida/`` is left out on purpose: its modules
        are *called* ``idc.py``, ``ida_kernwin.py``, ``idautils.py`` -- so a
        citation written ``apidoc/ida_kernwin.py:236`` or ``python/idc.py:4130``
        is a citation of the **SDK's** Python, which is `tools/sdk_check.py`'s
        job, and matching it against the model would report 54 failures that are
        the wrong file.  A file whose name cannot be mistaken for the SDK's is
        the one this walk can be certain about.
        """
        for folder in (PLUGIN_DIR, TOOLS_DIR, HERE, os.path.dirname(HERE)):
            path = os.path.join(folder, name)
            if os.path.isfile(path):
                return path
        return None

    def test_every_citation_of_this_repository_points_at_a_line(self):
        found = 0
        missing = []
        for path in self.files():
            text = read(path)
            lines = text.splitlines()
            for index, line in enumerate(lines, 1):
                for name, first, _last in self.CITATION.findall(line):
                    source = self.source(name)
                    if source is None:       # a file outside the repository
                        continue
                    body = read(source).splitlines()
                    found += 1
                    number = int(first)
                    if number > len(body):
                        missing.append("%s:%d names %s:%d, and that file has %d "
                                       "lines" % (os.path.basename(path), index,
                                                  name, number, len(body)))
                    elif not body[number - 1].strip():
                        missing.append("%s:%d names %s:%d, which is a blank line"
                                       % (os.path.basename(path), index, name,
                                          number))
        self.assertEqual([], missing)
        self.assertGreater(found, 200, "the walk stopped finding the citations")

    #: a name written `like_this()` immediately followed by its own citation
    TIGHT = re.compile(r"`([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*)\(\)`\s*"
                       r"\(`([A-Za-z_][A-Za-z0-9_]*\.py):(\d+)`\)")

    def spans(self, path):
        """``{name: [(first line, last line)]}`` of the definitions of ``path``."""
        tree = ast.parse(read(path))
        table = {}
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                first = min([node.lineno] + [d.lineno for d in node.decorator_list])
                last = max(getattr(n, "lineno", first) for n in ast.walk(node))
                table.setdefault(node.name, []).append((first, last))
        return table

    def test_a_citation_of_a_name_points_inside_that_name(self):
        """The half round 192 left to the reader: *where* in the file (round 246).

        Round 192 gated the mechanical half -- the file exists, the line exists,
        the line is not blank -- and said in its docstring that what the line
        *says* is the half a reader checks.  It is not: round 246 found four
        citations three to five lines above the definition they named -- the
        methods of ``mc_tree.py`` and of ``pci_chooser.py``, and a page of
        ``ida_compat.py`` -- and a reader who went there found a comment or the
        tail of the function before it.  The rule here is the form where the
        citation is unambiguous: a backticked ``name()`` with nothing between it
        and its own ``(`file.py:N`)`` must point at a line the definition of that
        name occupies -- its ``def``, its decorators, or its body.
        """
        problems = []
        found = 0
        for path in self.files():
            text = re.sub(r"\n\s*", " ", read(path))
            for match in self.TIGHT.finditer(text):
                name, written, number = (match.group(1), match.group(2),
                                         int(match.group(3)))
                source = self.source(written)
                if source is None:       # the SDK's Python, or another tree
                    continue
                leaf = name.split(".")[-1]
                spans = self.spans(source).get(leaf)
                if not spans:
                    continue             # a name this file does not define
                found += 1
                if not any(first <= number <= last for first, last in spans):
                    problems.append(
                        "%s names %s() at %s:%d, and %s() is at %d-%d"
                        % (os.path.relpath(path, ROOT), leaf, written, number, leaf,
                           spans[0][0], spans[0][1]))
        self.assertEqual([], problems)
        self.assertGreater(found, 3, "the walk stopped finding the citations")

    def test_a_citation_inside_the_package_is_read_too(self):
        """The three the package writes are the ones a reader greps for."""
        text = read(os.path.join(PLUGIN_DIR, "pyclassinformer.py"))
        self.assertIn("msvc_rtti.py:", text)


class TestTheNumbersThisDocumentQuotes(unittest.TestCase):
    """A number in prose is a number that drifts; this one has no gate of its own.

    Round 174: the API document said "over 1634 tests" three rounds after the
    suite had 1641, and the paragraph beside it still quoted the statement and
    branch totals of round 165.  The coverage figures now live only in §7 of
    `docs/inventory.md`, where every round re-measures them, and the test count
    is held here against a walk of `tests/`.
    """

    def document(self):
        return read(os.path.join(ROOT, "docs", "ida-9.5-api-check.md"))

    def test_the_suite_size_is_not_quoted_in_prose(self):
        self.assertNotIn("tests.  The\nsentences", self.document())
        self.assertIsNone(re.search(r"\bover \d+ tests\b", self.document()))

    def test_the_coverage_figures_are_in_the_inventory(self):
        self.assertIn("docs/inventory.md", self.document())


class TestTheUnresolvableParagraph(unittest.TestCase):
    """The paragraph that says what the unresolvable callables are.

    Round 186: it quoted **214** / **151** / **63** from the round that wrote it
    while the block ten lines above it said 224 / 173 / 39 / 12.  The §1 table
    rows are compared with the block (`counts`'s prose check); this paragraph,
    in §4, was compared with nothing.
    """

    def document(self):
        with open(os.path.join(ROOT, "docs", "ida-9.5-api-check.md"),
                  encoding="utf-8") as handle:
            return handle.read()

    def test_the_figures_are_the_ones_the_block_quotes(self):
        doc = self.document()
        block = re.search(r"^signatures: \d+ callables.*$", doc, re.M)
        self.assertIsNotNone(block, "the block no longer quotes the signatures line")
        figures = set(re.findall(r"\b(\d+)\b", block.group(0)))
        head = doc.split("still unresolvable are not one thing", 1)[0]
        paragraph = head.rsplit("\n\n", 1)[-1]
        bolded = re.findall(r"\*\*(\d+)\*\*", paragraph)
        self.assertTrue(bolded, "the paragraph quotes no figure at all")
        for figure in bolded:
            self.assertIn(figure, figures,
                          "the paragraph says %s, the block says %s"
                          % (figure, ", ".join(sorted(figures))))


#: the words the documents spell a count with, and the tens they are built from
UNITS = {"one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6,
         "seven": 7, "eight": 8, "nine": 9}
TEENS = {"ten": 10, "eleven": 11, "twelve": 12, "thirteen": 13, "fourteen": 14,
         "fifteen": 15, "sixteen": 16, "seventeen": 17, "eighteen": 18,
         "nineteen": 19}
TENS = {"twenty": 20, "thirty": 30, "forty": 40, "fifty": 50, "sixty": 60,
        "seventy": 70, "eighty": 80, "ninety": 90}


def spelled(word):
    """The integer a count is spelled with: ``"fifty-two"`` is 52, ``None`` else."""
    word = word.lower().strip()
    if word in UNITS:
        return UNITS[word]
    if word in TEENS:
        return TEENS[word]
    if word in TENS:
        return TENS[word]
    if "-" in word:
        tens, _, unit = word.partition("-")
        if tens in TENS and unit in UNITS:
            return TENS[tens] + UNITS[unit]
    return None


class TestTheCountsTheToolsState(unittest.TestCase):
    """The tools and the documents agree about how many walks there are.

    Round 201 found the count stale in four places at once: the tool's own
    docstring still called itself "the four walks" (it runs six), §9's heading
    said "The four walks, as a table" (it has six subsections), the sentence
    after the table called the coverage commands "the two walks this file is
    made of", and `tools/ida_probe.py` said §6 "names the six of them" for the
    seven rows it probes.  `internet_check.KINDS` is the number the code has;
    the documents may not disagree with it, and a count in a docstring is the
    hardest kind to notice, because nothing reads a docstring.
    """

    def walks(self):
        """The number of walks the tool runs."""
        import sys
        sys.path.insert(0, TOOLS_DIR)
        import inventory_check
        return len(inventory_check.KINDS)

    def test_the_tools_docstring_counts_the_walks_it_runs(self):
        with open(os.path.join(TOOLS_DIR, "inventory_check.py"),
                  encoding="utf-8") as handle:
            first = handle.readline()
        match = re.search(r"The ([\w-]+) walks", first)
        self.assertIsNotNone(match, "the tool no longer says how many walks it has")
        self.assertEqual(self.walks(), spelled(match.group(1)))

    def test_the_section_that_tabulates_them_counts_them(self):
        text = read(os.path.join("docs", "inventory.md"))
        match = re.search(r"^## 9\. The ([\w-]+) walks, as a table", text, re.M)
        self.assertIsNotNone(match, "§9 no longer says how many walks it has")
        self.assertEqual(self.walks(), spelled(match.group(1)))
        # ... and its sentences, which are the same number written again
        flat = " ".join(text.split())
        for match in re.finditer(r"What the ([\w-]+) walks do \*\*not\*\* cover", flat):
            self.assertEqual(self.walks(), spelled(match.group(1)))

    def test_the_README_and_the_API_document_count_them_too(self):
        flat = " ".join(read("README.md").split())
        match = re.search(r"runs the ([\w-]+) walks of", flat)
        self.assertIsNotNone(match, "the README no longer counts the walks")
        self.assertEqual(self.walks(), spelled(match.group(1)))
        flat = " ".join(read(os.path.join("docs",
                                              "ida-9.5-api-check.md")).split())
        match = re.search(r"inventory_check\.py` runs ([\w-]+) walks", flat)
        self.assertIsNotNone(match, "the API document no longer counts the walks")
        self.assertEqual(self.walks(), spelled(match.group(1)))

    def test_the_probe_script_counts_the_rows_it_probes(self):
        """`tools/ida_probe.py` says how many of §6's rows are open doubts."""
        import sys
        sys.path.insert(0, TOOLS_DIR)
        import rows_check
        with open(os.path.join(TOOLS_DIR, "ida_probe.py"), encoding="utf-8") as handle:
            text = " ".join(handle.read().split())
        match = re.search(r"names the ([\w-]+) of them that are still open", text)
        self.assertIsNotNone(match, "the probe script no longer counts §6's rows")
        self.assertEqual(len(rows_check.probes(ROOT)), spelled(match.group(1)))


class TestTheLoadsOwnLines(unittest.TestCase):
    """Row 9.77 tells a user to paste "four to eight lines"; this counts them.

    ``docs/real-ida-checks.md`` says the load prints four to eight lines -- the
    thing to paste into a record -- and nothing measured it, so a round that
    added one message to the load left the instruction describing a paste that
    cannot happen (round 200).  The mock's session is not a real IDA's (one line
    says the menu cannot be read without Qt), but every message is one line
    either way, which is what the band is about.
    """

    BAND = re.compile(r"it is (\w+) to (\w+) lines")

    def band(self):
        """``(low, high)``: what row 9.77 says the load prints."""
        text = " ".join(read(os.path.join(ROOT, "docs",
                                          "real-ida-checks.md")).split())
        match = self.BAND.search(text)
        self.assertIsNotNone(match, "row 9.77 no longer says how many lines")
        return spelled(match.group(1)), spelled(match.group(2))

    def test_the_band_is_a_range_of_two_numbers(self):
        low, high = self.band()
        self.assertEqual((4, 8), (low, high))

    def test_the_load_prints_inside_the_band(self):
        import harness
        harness.reset_modules()
        plugin = __import__("pyclassinformer_plugin")
        entry = plugin.PLUGIN_ENTRY()
        try:
            _value, out = harness.capture_stdout(entry.init)
        finally:
            entry.term()
            harness.reset_modules()
        printed = len(out.splitlines())
        low, high = self.band()
        self.assertGreaterEqual(printed, low,
                                "the load prints {} lines and the row says at "
                                "least {}".format(printed, low))
        self.assertLessEqual(printed, high,
                             "the load prints {} lines and the row says at most "
                             "{}".format(printed, high))


class TestThePythonCitations(unittest.TestCase):
    """Every ``module.py:NNN`` the documents cite is a line of this tree.

    The header citations have had a check since round 66 (`sdk_check
    citations`: no such file, a line past the end, a blank line).  The
    citations into *this* repository's Python -- 296 of them, in the four
    documents -- had nothing, and a round that deletes lines above one (round
    194 deleted thirteen) leaves it pointing at a line that is no longer the
    one the sentence is about.  The check here is the half a machine can make:
    the file is one of this tree's, and the line is inside it (round 199).
    """

    #: what a citation into this repository looks like
    CITATION = re.compile(r"\b([a-z_0-9]+\.py):(\d+)(?:-(\d+))?")

    def modules(self):
        """``{base name: [line, ...]}``: the Python files a document may cite."""
        found = {}
        paths = [os.path.join(ROOT, "pyclassinformer_plugin.py")]
        for folder in ("pyclassinformer", "tests", "tools"):
            paths += [os.path.join(ROOT, folder, name)
                      for name in sorted(os.listdir(os.path.join(ROOT, folder)))
                      if name.endswith(".py")]
        for path in paths:
            with open(path, encoding="utf-8") as handle:
                found[os.path.basename(path)] = handle.read().split("\n")
        return found

    def documents(self):
        paths = [os.path.join(ROOT, "README.md")]
        docs = os.path.join(ROOT, "docs")
        paths += [os.path.join(docs, name) for name in sorted(os.listdir(docs))
                  if name.endswith(".md")]
        for path in paths:
            with open(path, encoding="utf-8") as handle:
                yield os.path.basename(path), handle.read()

    def test_every_citation_is_a_line_of_this_tree(self):
        modules = self.modules()
        checked = 0
        for name, text in self.documents():
            for stem, first, last in self.CITATION.findall(text):
                if stem not in modules:        # a citation into the SDK, not here
                    continue
                lines = modules[stem]
                for number in filter(None, (first, last)):
                    self.assertTrue(1 <= int(number) <= len(lines),
                                    "{} cites {}:{}, and the file has {} "
                                    "lines".format(name, stem, number, len(lines)))
                    checked += 1
        self.assertGreaterEqual(checked, 250,
                                "the walk stopped seeing the citations: %d" % checked)

    def test_a_citation_past_the_end_is_refused(self):
        """The defect this closes: a line number the file does not have."""
        lines = ["one", "two"]
        self.assertFalse(1 <= 3 <= len(lines))
        self.assertTrue(1 <= 2 <= len(lines))


class TestTheCountsWrittenInWords(unittest.TestCase):
    """A count spelled out in prose is a number nobody recounts.

    Round 197 found §10's hand-measured table three branches behind the tree;
    round 198 asked the same question of the counts the *prose* spells with
    words, because a walk that grows or shrinks leaves them behind in silence.
    Four are written down: item 66's "Sixteen features", §4's "fifty-two"
    definitions the reach walk answers, the README's "seven open doubts of §6",
    and the six of them that docs/real-ida-checks.md calls doubts about this
    code.
    """

    def read(self, name):
        with open(os.path.join(ROOT, name), encoding="utf-8") as handle:
            return handle.read()

    def test_the_helper_reads_the_words_the_documents_use(self):
        self.assertEqual(16, spelled("sixteen"))
        self.assertEqual(52, spelled("fifty-two"))
        self.assertEqual(7, spelled("seven"))
        self.assertEqual(40, spelled("forty"))
        self.assertIsNone(spelled("several"))
        self.assertIsNone(spelled("fifty-three-ish"))

    def test_the_features_are_as_many_as_item_66_says(self):
        text = self.read(os.path.join("docs", "ida-9.5-api-check.md"))
        start = text.index("66. **The features")
        end = text.index("\n67. ", start)
        block = " ".join(text[start:end].split())
        match = re.search(r"\*\*([\w-]+) features, none without evidence", block)
        self.assertIsNotNone(match, "item 66 no longer says how many features")
        claimed = spelled(match.group(1))
        rows = [int(number) for number in
                re.findall(r"^\s+\| (\d+) \|", text[start:end], re.M)]
        self.assertEqual(claimed, len(rows))
        self.assertEqual(list(range(1, claimed + 1)), rows)

    def test_section_4_counts_the_reach_walk_in_words(self):
        import sys
        sys.path.insert(0, TOOLS_DIR)
        import inventory_check
        text = self.read(os.path.join("docs", "inventory.md"))
        match = re.search(r"walk and it has \*\*([\w-]+)\*\*", text)
        self.assertIsNotNone(match, "§4 no longer says how many rows the walk has")
        claimed = spelled(match.group(1))
        reach = [key for key in inventory_check.findings(ROOT)
                 if key[0] == "reach"]
        self.assertEqual(claimed, len(reach))

    def test_the_rules_file_is_counted_right(self):
        """`lib_classes.json` has one exact rule fewer than the round that fixed it.

        Round 182's item said the file "ships 486 exact class names" and deleted
        one of the 486 in the same paragraph, so from the moment the fix landed
        the document was one ahead of the file -- a number in prose that the
        round's own subject had changed.  Nothing recounted it until round 202:
        the digits are read here and compared with the file's own list.
        """
        import json
        with open(os.path.join(ROOT, "pyclassinformer", "lib_classes.json"),
                  encoding="utf-8") as handle:
            rules = json.load(handle)
        text = self.read(os.path.join("docs", "ida-9.5-api-check.md"))
        start = text.index("118. **A rule that could never match")
        block = " ".join(text[start:].split())
        match = re.search(r"ships (\d+) exact class names", block)
        self.assertIsNotNone(match, "item 118 no longer counts the rules file")
        self.assertEqual(len(rules["="]), int(match.group(1)))

    def test_the_breakdown_of_section_4_adds_up_to_the_walk(self):
        """§4 counts its fifty-two in six parts, and the table is where they are.

        ``twenty chooser callbacks, three dirtree callbacks, four activate()
        handlers, updated_actions() and ready_to_run() of the UI hooks, seven
        methods Python calls by protocol, and sixteen seams`` -- six numbers in
        one sentence, and §9.6's third column is the answer each row gives.  The
        first five are counted here by the words that column uses; the sixth is
        what is left, which is the only way it can be counted at all.
        """
        text = self.read(os.path.join("docs", "inventory.md"))
        sentence = " ".join(re.search(
            r"walk and it has \*\*[\w-]+\*\*(.*?)list that stood here", text,
            re.S).group(1).split())
        wants = {}
        for pattern, name in (
                (r"([\w-]+) chooser callbacks", "chooser"),
                (r"([\w-]+) dirtree callbacks", "dirtree"),
                (r"([\w-]+) `activate\(\)` handlers", "activate"),
                (r"([\w-]+) methods Python calls by protocol", "protocol"),
                (r"([\w-]+) seams the tests are the only caller of", "seams")):
            match = re.search(pattern, sentence)
            self.assertIsNotNone(match, "§4 no longer says " + name)
            wants[name] = spelled(match.group(1))
        self.assertIn("`updated_actions()` and `ready_to_run()`", sentence)
        start = text.index("### 9.6 ")
        end = text.index("\n## 10.", start)
        rows = [line for line in text[start:end].split("\n")
                if line.startswith("| ``")]
        counted = {
            "chooser": sum(1 for row in rows if "chooser_t`` callback" in row),
            "dirtree": sum(1 for row in rows if "dirtree_t`` callback" in row),
            "activate": sum(1 for row in rows if "activate" in row),
            "protocol": sum(1 for row in rows if "Python calls it" in row),
        }
        for name in ("chooser", "dirtree", "activate", "protocol"):
            self.assertEqual(wants[name], counted[name], name)
        hooks = sum(1 for row in rows
                    if "updated_actions" in row or "ready_to_run" in row)
        self.assertEqual(2, hooks)
        self.assertEqual(wants["seams"], len(rows) - sum(counted.values()) - hooks)

    def breakdown(self):
        """``(what §9.6 counts, the two UI hooks, every row)`` -- from the table."""
        text = self.read(os.path.join("docs", "inventory.md"))
        start = text.index("### 9.6 ")
        end = text.index("\n## 10.", start)
        rows = [line for line in text[start:end].split("\n")
                if line.startswith("| ``")]
        counted = {
            "chooser": sum(1 for row in rows if "chooser_t`` callback" in row),
            "dirtree": sum(1 for row in rows if "dirtree_t`` callback" in row),
            "activate": sum(1 for row in rows if "activate" in row),
            "protocol": sum(1 for row in rows if "Python calls it" in row),
        }
        hooks = sum(1 for row in rows
                    if "updated_actions" in row or "ready_to_run" in row)
        return counted, hooks, len(rows)

    def test_item_103_counts_the_same_rows_as_section_4(self):
        """The same six numbers twice: §4 spells them, item 103 tabulates them.

        Item 103's table is what §4's sentence was written from, and round 198
        found it compared with nothing -- a seventh category, or a callback the
        walk stopped finding, would leave one of the two documents describing a
        tree the other does not have.
        """
        text = self.read(os.path.join("docs", "ida-9.5-api-check.md"))
        start = text.index("103. **The call graph")
        end = text.index("\n104. ", start)
        block = text[start:end]
        counted, hooks, total = self.breakdown()
        table = {}
        for name, number in re.findall(r"^\s+\| ([^|]+?) \| (\d+) \|", block, re.M):
            table[name.strip()] = int(number)
        self.assertEqual(counted["chooser"], table["`chooser_t`'s callbacks"])
        self.assertEqual(counted["dirtree"], table["`dirtree_t`'s callbacks"])
        self.assertEqual(counted["activate"], table["`action_handler_t.activate()`"])
        self.assertEqual(hooks, table["`ui_hooks_t`"])
        self.assertEqual(counted["protocol"], table["the interpreter"])
        self.assertEqual(total - sum(counted.values()) - hooks,
                         table["a test, through a seam"])
        match = re.search(r"it has \*\*([\w-]+)\*\*", " ".join(block.split()))
        self.assertIsNotNone(match, "item 103 no longer counts the walk")
        self.assertEqual(total, spelled(match.group(1)))

    def duplicates(self):
        """``{name: [path]}``: the functions whose body is written in two modules.

        The census §11 prints, run here: two definitions are the same body when
        their name and the syntax tree of everything but the docstring are the
        same, and they are a duplicate when the two are in different files.
        """
        import ast
        import hashlib
        found = {}
        paths = [os.path.join(PLUGIN_DIR, name)
                 for name in sorted(os.listdir(PLUGIN_DIR)) if name.endswith(".py")]
        paths.append(os.path.join(ROOT, "pyclassinformer_plugin.py"))
        for path in paths:
            with open(path, encoding="utf-8") as handle:
                tree = ast.parse(handle.read())
            for node in ast.walk(tree):
                if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                body = node.body
                if (body and isinstance(body[0], ast.Expr)
                        and isinstance(body[0].value, ast.Constant)):
                    body = body[1:]                 # the docstring is not the body
                digest = hashlib.sha1("".join(ast.dump(item) for item in
                                              body).encode()).hexdigest()
                found.setdefault((node.name, digest), set()).add(
                    os.path.basename(path))
        return {name: sorted(where) for (name, _digest), where in found.items()
                if len(where) > 1}

    def section_six_rows(self):
        """The row numbers §6 of the inventory names as needing a live IDA."""
        text = self.read(os.path.join("docs", "inventory.md"))
        start = text.index("## 6. Doubtful")
        sixth = text[start:text.index("## 7. ", start)]
        return set(re.findall(r"real IDA, row (9\.\d+)", sixth))

    def rows_named(self, text):
        """The row ids of ``9.37, 9.39, 9.68 and 9.89-9.92``, ranges expanded."""
        found = []
        for part in re.split(r",| and ", text):
            part = part.strip()
            match = re.match(r"^(9\.\d+)(?:\s*-\s*9\.(\d+))?$", part)
            if not match:
                continue
            first = match.group(1)
            found.append(first)
            if match.group(2):
                major, minor = first.split(".")
                for number in range(int(minor) + 1, int(match.group(2)) + 1):
                    found.append("%s.%d" % (major, number))
        return found

    def test_every_count_of_section_6_rows_is_the_list_it_names(self):
        """A sentence that says "six rows" and then lists seven is six of nothing.

        Items 151 and 152 both said "the six rows of §6 that need a live IDA
        (9.37, 9.39, 9.68 and 9.89-9.92)" -- seven rows, and §6 has seven since
        round 189 added row 9.92.  The sentence and its own list can be compared,
        which is what this does for every document (round 198).
        """
        expected = self.section_six_rows()
        self.assertEqual(8, len(expected))
        seen = 0
        for name in ("docs/inventory.md", "docs/ida-9.5-api-check.md",
                     "docs/real-ida-checks.md"):
            text = " ".join(self.read(name).split())
            for match in re.finditer(r"([\w-]+) rows? of §6[^()]*?\(([^)]*)\)",
                                     text):
                listed = self.rows_named(match.group(2))
                if not listed:          # prose about the rows, not a list of them
                    continue
                self.assertEqual(spelled(match.group(1)), len(listed),
                                 "{}: {}".format(name, match.group(0)))
                seen += 1
        self.assertGreaterEqual(seen, 2, "no sentence counts the §6 rows any more")

    def test_the_probes_are_the_rows_section_6_names(self):
        """The probe script covers §6's rows, and the document says how many.

        Item 136 said "runs all six probes ... the six rows must be the six §6
        names (seven since round 189)" -- a sentence counting itself two ways at
        once, for seven probes that answer seven rows (round 198).
        """
        import sys
        sys.path.insert(0, TOOLS_DIR)
        import rows_check
        probed = set(rows_check.probes(ROOT))
        self.assertEqual(self.section_six_rows(), probed)
        text = " ".join(self.read(os.path.join("docs", "ida-9.5-api-check.md")).split())
        self.assertNotIn("runs all six probes", text)
        self.assertIn("runs every probe", text)

    def test_section_11_names_the_duplicates_the_census_finds(self):
        """§11's "it prints three names" is a claim about the tree, ungated.

        Round 194's census is printed in the document as a script, and the
        sentence under it lists what the script answers.  A fourth duplicate --
        the shape round 194 merged three of -- would leave the sentence short,
        and nothing would say so (round 198).
        """
        found = self.duplicates()
        self.assertTrue(found, "the census no longer finds a duplicate at all")
        text = " ".join(self.read(os.path.join("docs", "inventory.md")).split())
        match = re.search(r"it prints ([\w-]+) names?: (.+?\)\.)", text)
        self.assertIsNotNone(match, "§11 no longer lists what the census prints")
        claimed = spelled(match.group(1))
        named = [word for word in re.findall(r"`([^`]+)`", match.group(2))
                 if re.match(r"^[A-Za-z_]\w*$", word)]
        self.assertEqual(claimed, len(named))
        self.assertEqual(sorted(found), sorted(named))
        for name, where in found.items():
            group = re.search(r"`%s` \(([^)]*)\)" % re.escape(name),
                              match.group(2))
            self.assertIsNotNone(group, "§11 does not say where {} is".format(name))
            listed = group.group(1).replace("`", "").replace(" and ", ", ")
            listed = ["pyclassinformer_plugin.py" if part.strip() == "the plugin"
                      else part.strip() for part in listed.split(",")]
            listed = [part for part in listed if part.endswith(".py")]
            self.assertEqual(where, sorted(listed),
                             "§11 lists another set of files for " + name)

    def test_a_live_count_of_the_walks_is_the_walks(self):
        """A sentence that says what the tree *is* has to be the tree's number.

        Item 103 said "The whole tree is 108 findings" twenty-odd rounds after
        the walks had stopped answering 108.  What a document may say is a
        *past* measurement ("when the walk landed ... was 108") -- a present-tense
        count belongs to `counts`, which writes it.  This is the rule: no
        sentence of the API document claims a whole-tree finding count in the
        present tense.
        """
        text = " ".join(self.read(os.path.join("docs", "ida-9.5-api-check.md")).split())
        for match in re.finditer(r"the whole tree is \d+ findings", text):
            self.fail("a live count of the walks: " + match.group(0))

    def test_the_readme_counts_the_features_and_the_rows(self):
        """Two more copies of a number the tools own, in the README's words.

        "the sixteen features, the entry point of each" is item 66's table, and
        "of the 140 rows there" is the checklist `tools/rows_check.py` walks --
        both spelled in the README as well as in the document they describe.
        """
        import sys
        sys.path.insert(0, TOOLS_DIR)
        import rows_check
        flat = " ".join(self.read("README.md").split())
        match = re.search(r"the ([\w-]+) features, the entry point of each", flat)
        self.assertIsNotNone(match, "the README no longer counts the features")
        text = self.read(os.path.join("docs", "ida-9.5-api-check.md"))
        start = text.index("66. **The features")
        end = text.index("\n67. ", start)
        rows = re.findall(r"^\s+\| (\d+) \|", text[start:end], re.M)
        self.assertEqual(int(rows[-1]), spelled(match.group(1)))
        match = re.search(r"of the (\d+) rows there", flat)
        self.assertIsNotNone(match, "the README no longer counts the rows")
        self.assertEqual(len(rows_check.checklist(ROOT)), int(match.group(1)))

    def test_the_readme_counts_the_open_doubts_it_points_at(self):
        text = " ".join(line.lstrip("# ") for line in
                        self.read("README.md").split("\n"))
        text = " ".join(text.split())
        match = re.search(r"the (\w[\w-]*) open doubts of §6", text)
        self.assertIsNotNone(match, "the README no longer counts §6's doubts")
        claimed = spelled(match.group(1))
        section = self.read(os.path.join("docs", "inventory.md"))
        start = section.index("## 6. Doubtful")
        end = section.index("## 7. ", start)
        rows = [line for line in section[start:end].split("\n")
                if line.startswith("| ") and "real IDA, row" in line]
        self.assertEqual(claimed, len(rows))

    def test_the_real_ida_file_lists_the_same_rows(self):
        text = self.read(os.path.join("docs", "real-ida-checks.md"))
        flat = " ".join(text.split())
        match = re.search(r"([\w-]+) rows are open \*doubts about this code\* "
                          r"rather than questions about IDA -- ([\w.,\s]+?) -- and",
                          flat)
        self.assertIsNotNone(match, "the file no longer lists the doubts")
        claimed = spelled(match.group(1))
        listed = re.findall(r"9\.\d+", match.group(2))
        self.assertEqual(claimed, len(listed))
        # the same sentence counts them a second time, in §6's name
        second = re.search(r"and they are the ([\w-]+) §6", flat)
        self.assertIsNotNone(second, "the sentence no longer counts §6")
        self.assertEqual(claimed, spelled(second.group(1)))
        rows = set(re.findall(r"^\| (9\.\d+) \|", text, re.M))
        for number in listed:
            self.assertIn(number, rows, "row {} is listed and not there".format(number))
        section = self.read(os.path.join("docs", "inventory.md"))
        start = section.index("## 6. Doubtful")
        sixth = section[start:section.index("## 7. ", start)]
        named = set(re.findall(r"real IDA, row (9\.\d+)", sixth))
        # §6 has one row more than the file calls a doubt about *this code*:
        # the row that is a question about IDAPython itself, and the file's own
        # title for it is where that word is
        self.assertTrue(set(listed) < named)
        titles = dict(re.findall(r"^\| (9\.\d+) \| ([^|]+)\|", text, re.M))
        for number in named - set(listed):
            self.assertIn("IDAPython", titles[number],
                          "row {} is in §6 and not called a doubt about this "
                          "code, and its title does not say why".format(number))


class TestTheTestReadme(unittest.TestCase):
    """``tests/README.md`` describes the suite, so it has to know all of it.

    Three modules had no row in its table (round 157: the sentences round 119
    added, and the tests of the two tools), and its row for
    ``test_silent_handlers`` said 72 handlers in 53 functions where the walk
    finds 93 in 69 -- the same numbers ``README.md`` states and that test
    enforces.  A table nobody checks describes a suite that is no longer there.
    """

    def modules(self):
        return sorted(name for name in os.listdir(HERE)
                      if name.startswith("test_") and name.endswith(".py"))

    def test_every_test_module_has_a_row(self):
        doc = read(os.path.join(HERE, "README.md"))
        rows = set(re.findall(r"^\| `(test_[a-z_0-9]+\.py)` \|", doc, re.M))
        self.assertEqual(sorted(rows), self.modules())

    def test_the_files_that_do_not_import_the_harness_are_the_ones_named(self):
        """The sentence after the table says which files need no bootstrap.

        Round 256 counted them: the sentence said **fourteen** and named twelve,
        and nothing read the word -- the names were compared, the count was not.
        The count is the word before "files", and it is compared here now.
        """
        doc = read(os.path.join(HERE, "README.md"))
        tail = doc.split("do not import it", 1)[1].split(")", 1)[0]
        named = sorted(re.findall(r"`(test_[a-z_0-9]+)`", tail))
        actual = sorted(name[:-3] for name in self.modules()
                        if "import harness" not in read(os.path.join(HERE, name)))
        self.assertEqual(named, actual)
        word = re.search(r"and the ([\w-]+)\s+files that do not import it", doc)
        self.assertIsNotNone(word, "the sentence no longer counts the files")
        self.assertEqual(spelled(word.group(1)), len(named),
                         "the sentence says %s files and names %d"
                         % (word.group(1), len(named)))



if __name__ == "__main__":
    unittest.main()
