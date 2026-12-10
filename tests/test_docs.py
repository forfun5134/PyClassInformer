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
        """
        import unittest as unittest_module
        doc = read(os.path.join(ROOT, "docs", "ida-9.5-api-check.md"))
        pairs = re.findall(r"``(test_[a-z_0-9]+(?:\.[A-Za-z_0-9]+)?)``\s*\((\d+)\)",
                           doc)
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
        """The sentence after the table says which files need no bootstrap."""
        doc = read(os.path.join(HERE, "README.md"))
        tail = doc.split("do not import it", 1)[1].split(")", 1)[0]
        named = sorted(re.findall(r"`(test_[a-z_0-9]+)`", tail))
        actual = sorted(name[:-3] for name in self.modules()
                        if "import harness" not in read(os.path.join(HERE, name)))
        self.assertEqual(named, actual)



if __name__ == "__main__":
    unittest.main()
