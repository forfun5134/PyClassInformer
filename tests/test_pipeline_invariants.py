"""One generated database, four accounts of it, and the sums that tie them.

The tests of ``test_report.py`` ask about one answer at a time on a fixture
somebody wrote: the JSON schema, a column of the CSV, a line of the dump, the
counters of the summary.  A fixture is a list of the cases somebody thought of,
so this module generates the database instead -- twenty-four of them, from four
hierarchies that the parser has different work to do on -- and asks the four
accounts to agree:

* the **three surfaces** (JSON, CSV, the text dump) are the same rows, field by
  field, and every method of a row is in the verbose dump;
* the **summary** is derivable from those rows: `vftables`, `classes`,
  `vfuncs`, `pure_virtual`, `abstract_classes`, `unique_vfuncs`, `ref_funcs`
  and `multiple_inheritance` are each what the rows say they are, so a counter
  that drifts from the list it counts is red;
* the **annotation** describes every class and every slot, and a second run
  writes nothing at all -- not a comment, not a counter;
* the **port file** of the same run is readable, says the class, the offset,
  the slot count and the method names of the report, and its text is the JSON
  that reads back to it.

Every case is built from a seed, so a failure names a number rather than a
fixture, and the last test requires the twenty-four to keep reaching the shapes
they were written for (both widths, a class with two vftables, multiple
inheritance, a name outside ASCII, and a method list a walk stopped in).
"""

import csv
import functools
import io
import json
import os
import random
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import harness

#: the class and method names the generator draws from: four plain classes, a
#: derived one, a name outside ASCII, and two templates -- a class name the port
#: tool composes a name from and a `,`-bearing argument list no CSV cell may be
#: allowed to split
NAMES = ("Animal", "Dog", "Puppy", "Cat", "Base1", "Base2", "Derived",
         "K\u00e4se", "Box<int>", "Vector<std::pair<int,int>>")

#: the method names, including the ones a demangler reads oddly: an operator, a
#: destructor, a method named like a class, and a two-word name
METHODS = ("speak", "eat", "run", "stop", "fetch", "bark", "x", "y",
           "operator=", "~Dog", "Dog", "get_thing")

#: how many generated databases this module asks about
SEEDS = range(24)


def graph(rng):
    """A hierarchy of one to five classes, each with one or two vftables.

    A class derives from an earlier one about half the time (so a two-level
    chain is common and a four-level one is possible), and a class with a base
    gets a second vftable a third of the time -- the shape whose two rows share
    a class name and differ by their offset, which is what the three surfaces
    have to keep apart.
    """
    count = rng.randint(1, 5)
    names = rng.sample(NAMES, count)
    classes = []
    for index, name in enumerate(names):
        bases = []
        if index and rng.random() < 0.6:
            bases = [names[rng.randrange(index)]]
            if index > 1 and rng.random() < 0.3:
                # a second base is what the `M` flag of the summary counts
                bases.append(rng.choice([name for name in names[:index]
                                         if name not in bases]))
        offsets = [0]
        if bases and rng.random() < 0.4:
            offsets.append(rng.choice((8, 16)))
        vftables = []
        for offset in offsets:
            slots = rng.randint(1, 4)
            vftables.append({"offset": offset,
                             "methods": ["{}::{}".format(name, rng.choice(METHODS))
                                         for _ in range(slots)]})
        cls = {"name": name, "bases": bases, "vftables": vftables}
        if len(bases) > 1:
            # the builder writes the flags the fixture names, and multiple
            # inheritance is the `M` bit: a second base alone does not set it.
            # Half of the two-base classes leave it clear, so a summary that
            # counts bases rather than the flag is red on this module
            cls["chd_flags"] = rng.choice((0, 1))
        classes.append(cls)
    return classes


def _rows(result):
    """The three surfaces of one parse: ``(document, csv rows, text, verbose)``."""
    import pyclassinformer.pci_report as pci_report
    import pyclassinformer.msvc_rtti as msvc_rtti
    document = json.loads(pci_report.build_json(result))
    rows = list(csv.reader(io.StringIO(pci_report.build_csv(result))))[1:]
    return (document, rows, pci_report.build_text(result),
            msvc_rtti.rtti_parser.render(result, verbose=True))


@functools.lru_cache(maxsize=None)
def _case(seed):
    """Everything one seed produces, asked once and shared by the tests.

    ``lru_cache`` is not an optimisation here but the reason the tests can be
    eight: a database is built, parsed, annotated twice and exported to a port
    file, and paying that eight times would make this module the slowest in the
    suite.  The answer is a plain tuple, and nothing of the model is kept in it.
    """
    import pyclassinformer.lib_classes_checker as libchk
    import pyclassinformer.pci_annotate as pci_annotate
    import pyclassinformer.pci_port as pci_port
    import image as model
    import test_port

    rng = random.Random(seed)
    classes = graph(rng)
    x64 = rng.random() < 0.5
    img, expected = harness.build(classes, x64=x64)
    result = harness.quiet(harness.parse, img)
    damage = ""
    if rng.random() < 0.25:
        # stop_a_slot() writes into the second slot of the first vftable, which
        # is the *next* table's locator when that table has a single slot: it is
        # a damage of this fixture only when there are two slots to damage
        first = min(result)
        if len(result[first].vfeas) >= 2:
            damage = "no_code"
            test_port.stop_a_slot(img)
            result = harness.quiet(harness.parse, img)
    # the library flag is what the CSV's `lib` cell and the JSON's
    # `library_state` read, and the parse does not set it -- a run of the
    # plugin does, in a pass of its own -- so the case does too
    harness.quiet(libchk.set_libflag, result)
    document, rows, text, verbose = _rows(result)
    summary = document["summary"]

    first_pass, _said = harness.capture_stdout(pci_annotate.annotate, result)
    comments = dict(model.IMAGE.cmts)
    func_comments = dict(model.IMAGE.func_cmts)
    second_pass, _said = harness.capture_stdout(pci_annotate.annotate, result)

    port_file = pci_port.collect(result)
    return {"classes": classes, "x64": x64, "damage": damage,
            "expected": len(expected["vftables"]), "parsed": len(result),
            "document": document, "rows": rows, "text": text, "verbose": verbose,
            "summary": summary, "first": first_pass, "second": second_pass,
            "comments": comments, "func_comments": func_comments,
            "port_file": port_file,
            "port_problem": pci_port.document_problem(port_file),
            "port_text": pci_port.document_text(port_file)}


def _index():
    """``{column key: position}`` of the CSV, from the one list that defines it."""
    import pyclassinformer.pci_report as pci_report
    return {column["key"]: position
            for position, column in enumerate(pci_report.CSV_COLUMNS)}


class TestTheFourAccounts(unittest.TestCase):
    """Twenty-four databases, and the four things that describe each of them."""

    def test_the_three_surfaces_hold_the_same_rows(self):
        """JSON, CSV and the dump are one answer written three ways.

        Eleven fields are compared row by row, the dump's label is compared
        with the class and offset the JSON gives, and every method name of a row
        has to be in the verbose dump.  A cell that a spreadsheet would read as
        a formula is the one place the CSV may differ, and it differs by a
        leading apostrophe this test strips.
        """
        index = _index()
        for seed in SEEDS:
            case = _case(seed)
            document = case["document"]
            rows = case["rows"]
            self.assertEqual(len(document["vftables"]), len(rows),
                             "seed {}: {} rows in the JSON, {} in the CSV"
                             .format(seed, len(document["vftables"]), len(rows)))
            for entry, row in zip(document["vftables"], rows):
                self.assertEqual(len(row), len(index),
                                 "seed {}".format(seed))
                fields = (
                    ("vftable", entry["vftable"], int(row[index["vftable"]], 16)),
                    ("symbol", entry["symbol"] or "", row[index["symbol"]]),
                    ("methods", len(entry["methods"]),
                     int(row[index["methods"]])),
                    ("class", entry["class"], row[index["type"]]),
                    ("flags", entry["flags"], row[index["flags"]]),
                    ("bases", entry["num_base_classes"], int(row[index["bases"]])),
                    ("pure", entry["pure_virtual_methods"], int(row[index["pure"]])),
                    ("refs", len(entry["referrers"]), int(row[index["refs"]])),
                    ("col", entry["col"], int(row[index["col"]], 16)),
                    ("td", entry["type_descriptor"]["ea"],
                     int(row[index["td"]], 16)),
                    ("chd", entry["class_hierarchy_descriptor"]["ea"],
                     int(row[index["chd"]], 16)),
                )
                for what, left, right in fields:
                    self.assertEqual(left, right,
                                     "seed {}: {} of {} is {!r} in the JSON and "
                                     "{!r} in the CSV".format(
                                         seed, what, hex(entry["vftable"]),
                                         left, right))
                label = entry["class"] + (" +{:#x}".format(entry["offset"])
                                          if entry["offset"] else "")
                lines = [line for line in case["text"].splitlines()
                         if line.startswith("vftable {:#x} (".format(
                             entry["vftable"]))]
                self.assertEqual(1, len(lines),
                                 "seed {}: {} lines for {}".format(
                                     seed, len(lines), hex(entry["vftable"])))
                self.assertIn("({}".format(label), lines[0])
                for method in entry["methods"]:
                    self.assertIn(method["name"], case["verbose"],
                                  "seed {}: the dump has no {}".format(
                                      seed, method["name"]))

    def test_the_summary_is_what_the_rows_say(self):
        """Every counter of the summary is derivable from the list it counts.

        The summary is what a reader trusts before reading the rows, and the two
        were written at different times: a counter that counts classes and one
        that counts vftables look alike in the JSON.  Eight of them are compared
        with the rows here, including the two that count *classes* with two
        vftables once (`classes`, `multiple_inheritance`).
        """
        for seed in SEEDS:
            case = _case(seed)
            summary = case["summary"]
            entries = case["document"]["vftables"]
            wanted = {
                "vftables": len(entries),
                "classes": len({entry["class"] for entry in entries}),
                "vfuncs": sum(len(entry["methods"]) for entry in entries),
                "pure_virtual": sum(entry["pure_virtual_methods"]
                                    for entry in entries),
                "abstract_classes": len({entry["class"] for entry in entries
                                         if entry["pure_virtual_methods"]}),
                "unique_vfuncs": len({method["ea"] for entry in entries
                                      for method in entry["methods"]}),
                "ref_funcs": len({ref["ea"] for entry in entries
                                  for ref in entry["referrers"]}),
                "multiple_inheritance": len({entry["class"] for entry in entries
                                             if "M" in (entry["flags"] or "")}),
            }
            for key, value in sorted(wanted.items()):
                self.assertEqual(value, summary[key],
                                 "seed {}: the summary says {} {} and the rows "
                                 "say {}".format(seed, summary[key], key, value))

    def test_the_parse_finds_the_vftables_the_fixture_wrote(self):
        """The generator writes N tables; the parse has to find N.

        Three quarters of the seeds are undamaged and say so: a parse that lost
        a table would be a report that is silently short, which is the one thing
        no counter of it can show.
        """
        for seed in SEEDS:
            case = _case(seed)
            self.assertEqual(case["expected"], case["parsed"],
                             "seed {} ({}): the fixture wrote {} vftables, the "
                             "parse found {}".format(
                                 seed, case["classes"], case["expected"],
                                 case["parsed"]))

    def test_a_list_a_walk_stopped_in_is_said_once(self):
        """A short method list is one row's fact, in the rows and the summary.

        One seed in four damages the first vftable's second slot, so the walk
        stops there: the summary counts it once, exactly one row carries it, and
        the reason is `no_code` -- a slot IDA has not made code, which is a
        different fact from the slot limit (`limit`).
        """
        seen = 0
        for seed in SEEDS:
            case = _case(seed)
            stopped = [entry for entry in case["document"]["vftables"]
                       if entry["method_walk_stopped_at"]]
            if not case["damage"]:
                self.assertEqual(0, case["summary"]["method_lists_stopped"],
                                 "seed {}: nothing was stopped".format(seed))
                continue
            seen += 1
            self.assertEqual(1, case["summary"]["method_lists_stopped"],
                             "seed {}: the summary counts {} stopped lists"
                             .format(seed, case["summary"]["method_lists_stopped"]))
            self.assertEqual(1, len(stopped), "seed {}".format(seed))
            self.assertEqual("no_code",
                             stopped[0]["method_walk_stopped_at"]["reason"],
                             "seed {}".format(seed))
        self.assertTrue(seen, "no seed damages a method list any more")

    def test_every_class_and_every_slot_is_described(self):
        """The annotation covers the result: a class has its comment, a slot too.

        Every row's class has to appear in a comment of the locator, and every
        method address has to carry a function comment with the plugin's prefix.
        A slot with no comment is a method the database says nothing about,
        which is what the annotation exists to prevent.
        """
        for seed in SEEDS:
            case = _case(seed)
            comments = case["comments"]
            carried = [text for text in comments.values()
                       if text.startswith("[PyClassInformer]")]
            self.assertEqual(case["first"].get("comments", 0), len(carried),
                             "seed {}: {} marked comments, the counters say {}"
                             .format(seed, len(carried),
                                     case["first"].get("comments")))
            for entry in case["document"]["vftables"]:
                self.assertTrue([text for text in comments.values()
                                 if entry["class"] in text],
                                "seed {}: nothing describes {}"
                                .format(seed, entry["class"]))
                for method in entry["methods"]:
                    text = case["func_comments"].get((method["ea"], False)) or ""
                    self.assertTrue(text.startswith("[PyClassInformer]"),
                                    "seed {}: the slot {} has no comment ({!r})"
                                    .format(seed, hex(method["ea"]), text))

    def test_a_second_annotation_writes_nothing(self):
        """The run is idempotent: no counter, no comment, no change.

        The annotation is what a user runs twice -- the menu entry is there
        after every parse -- so a second pass that finds something to write is a
        pass that did not write it the first time, or one that overwrites its
        own work.
        """
        for seed in SEEDS:
            case = _case(seed)
            self.assertEqual({}, case["second"],
                             "seed {}: the second annotation counted {}"
                             .format(seed, case["second"]))

    def test_the_port_file_says_what_the_report_says(self):
        """The document of a run is the report, in the shape another run reads.

        The class, the offset, the slot count and the method names are compared
        row by row, the text of the file is compared with the JSON that reads
        back to it, and the file itself has to pass the gate the import puts in
        front of every document.
        """
        for seed in SEEDS:
            case = _case(seed)
            self.assertEqual("", case["port_problem"],
                             "seed {}: the port file is refused: {}"
                             .format(seed, case["port_problem"]))
            self.assertEqual(case["port_file"],
                             json.loads(case["port_text"]),
                             "seed {}: the text of the port file is not it"
                             .format(seed))
            by_vftable = {entry["vftable"]: entry
                          for entry in case["document"]["vftables"]}
            for row in case["port_file"]["vftables"]:
                entry = by_vftable[row["vftable"]]
                self.assertEqual((entry["class"], entry["offset"],
                                  len(entry["methods"])),
                                 (row["class"], row["offset"], row["slots"]),
                                 "seed {}: {} says another row".format(
                                     seed, hex(row["vftable"])))
                self.assertEqual([method["name"] for method in entry["methods"]],
                                 [method["name"] for method in row["methods"]],
                                 "seed {}: {} carries other names".format(
                                     seed, hex(row["vftable"])))

    def test_the_fixture_still_asks_the_questions_it_was_written_for(self):
        """A generator that stopped reaching a shape is a green test of nothing.

        The shapes are the ones the tests above need: both widths (a 32-bit RVA
        is a fourth of a pointer), a class with two vftables (two rows, one
        class name), a class with multiple inheritance (the `M` flag the summary
        counts), a name outside ASCII, a template name with a comma in its
        arguments, a method list a walk stopped in, and a row whose offset is
        not zero.  If a change to ``graph()`` -- or to the parser -- stops one
        of them from happening, this test says so before the others can call
        themselves covered.
        """
        shapes = set()
        for seed in SEEDS:
            case = _case(seed)
            entries = case["document"]["vftables"]
            if case["x64"]:
                shapes.add("x64")
            else:
                shapes.add("x86")
            if len({entry["class"] for entry in entries}) < len(entries):
                shapes.add("two vftables of one class")
            if any("M" in (entry["flags"] or "") for entry in entries):
                shapes.add("multiple inheritance")
            if any(not entry["class"].isascii() for entry in entries):
                shapes.add("a name outside ASCII")
            if any("<" in entry["class"] and "," in entry["class"]
                   for entry in entries):
                shapes.add("a template with a comma")
            if case["damage"]:
                shapes.add("a stopped walk")
            if any(entry["offset"] for entry in entries):
                shapes.add("a row at an offset")
        wanted = {"x64", "x86", "two vftables of one class",
                  "multiple inheritance", "a name outside ASCII",
                  "a template with a comma", "a stopped walk",
                  "a row at an offset"}
        self.assertEqual(set(), wanted - shapes,
                         "these shapes stopped happening: {}"
                         .format(", ".join(sorted(wanted - shapes))))


if __name__ == "__main__":
    unittest.main()
