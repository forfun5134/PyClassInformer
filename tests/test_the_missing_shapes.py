"""Five databases the corpus did not have, and what the plugin says about them.

Section 10 of `docs/inventory.md` is a table of the branches no run of the suite
had taken, one row per arc, and its ``database`` rows are the ones a fixture a
later round could build: a file whose *shape* the corpus does not contain.  Five
of those shapes are built here -- a database whose first segment is not the code
one, a base class descriptor with no hierarchy descriptor pointer, a class type
that lists one base name twice, a vftable IDA only names ``off_...`` with no
locator pointer in front of it, and (round 273) a class with *two* vftables and a
hierarchy the parser had to ignore -- and each test says what the plugin answers.

The third is where the round found something.  `base_names_from_types()` answers
the base class *names* of a type, and a type can hold one name twice (a
flattened or a hand-written structure, two subobjects of one base).  The note of
the parse, the dump and the JSON printed the list as it came --
``Dog -> Animal -> Animal -> Beast``, a chain that visits one class twice -- while
the port file had dropped the repeat since the names it composed were matched
against a vftable, and the tree agreed only because a folder refuses a second
entry of one name.  One run, four accounts, two answers.  The names now pass
through :func:`pyclassinformer.msvc_rtti.base_names_once` wherever they are
shown, and ``col.type_bases`` keeps what the type holds, so the record is not
edited to make the sentence agree with it.

The fifth was added in round 273, and the Method Classifier tree is where it
bites.  A class with several vftables is given one row per subobject, named after
the base class the subobject belongs to (``vtable__Derived for Base2 (+0x8)``),
and that name is what makes the rows distinct -- the *third* case, a class whose
hierarchy could not be read, has no base class to name, so both rows were called
``vtable__Derived``: the folder holds one entry of a name, ``add_entry()``
answered -1 for the second and ``add_item()`` dropped the row from the folder
*and* from the list, without a word.  The tree said one vftable where the dump,
the JSON, the CSV and the list said two.  Round 272 had already built this
database to ask the port file what it does with an unmapped base class array and
found it right; the tree was not part of that question.  The offset now names the
subobject when no base class can.
"""

import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import harness


def _rows(result):
    """``(document, text, port row)``: what the run says about itself."""
    import pyclassinformer.pci_port as pci_port
    import pyclassinformer.pci_report as pci_report
    return (json.loads(pci_report.build_json(result)),
            pci_report.build_text(result),
            pci_port.collect(result))


class TestTheFirstSegmentIsNotCode(unittest.TestCase):
    """`pci_utils.py:453`: the loop looks for the code segment, it does not take
    the first one.

    Every fixture this repository builds starts with ``.text``, so the answer
    "the first segment that says CODE" and the answer "the first segment" are
    the same answer and no test could tell them apart.  A database with a
    read-only data segment *below* the code is what tells them apart -- and a
    plugin that read RTTI out of the data segment, or found no code at all,
    would be a run that reports nothing on a perfectly ordinary binary (a
    ``.rdata`` merged below ``.text`` is how some linkers lay a PE out).
    """

    def _build(self, extra_segment):
        img, expected = harness.build(harness.SI_CLASSES, x64=True)
        if extra_segment:
            img.img.add_segment(img.imagebase + 0x200, 0x100, ".rdata0", "DATA")
            img.use()
        result = harness.quiet(harness.parse, img)
        return img, expected, result

    def test_the_code_segment_is_the_one_that_says_code(self):
        import pyclassinformer.pci_utils as pci_utils
        img, _expected, _result = self._build(extra_segment=True)
        u = pci_utils.utils.get(refresh=True)
        self.assertEqual(".text", u._get_code_segment().name)
        self.assertEqual(img.text.start_ea, u.text.start_ea)
        # the data segment below it is a data segment, not a header
        self.assertEqual([".rdata0", ".rdata", ".data"],
                         [seg.name for seg in u.get_data_segments()])
        # and a slot of a vftable is inside the code the parser reads
        self.assertTrue(u.in_text(img.func_eas["Animal::speak"]))

    def test_the_report_does_not_notice_the_extra_segment(self):
        """A segment that holds nothing changes no row of any surface."""
        _img, expected, result = self._build(extra_segment=True)
        _plain_img, _plain_expected, plain = self._build(extra_segment=False)
        self.assertEqual(len(expected["vftables"]), len(result))
        self.assertEqual(sorted(result), sorted(plain))
        import pyclassinformer.pci_report as pci_report
        self.assertEqual(pci_report.build_json(plain),
                         pci_report.build_json(result))
        self.assertEqual(pci_report.build_text(plain),
                         pci_report.build_text(result))


class TestABaseClassDescriptorWithoutItsHierarchy(unittest.TestCase):
    """`msvc_rtti.py:1417`: a base class descriptor with no CHD pointer.

    The pointer is what says how many classes the base *contains*; the base's
    own type descriptor names it.  A damaged array can lose the pointer and keep
    the name, and the report has to say the class rather than drop the entry:
    the hierarchy line, the base class count and the class itself are all still
    there, with the one field that is missing, missing.
    """

    def setUp(self):
        img, expected = harness.build(harness.SI_CLASSES, x64=True)
        # Dog's own descriptor is the last of its class: zero the pointer and
        # the HASPCHD attribute that promises it
        bcd = expected["classes"]["Dog"]["bcds"][-1]
        img.img.write_uint(bcd + 24, 0, 4)
        img.img.write_uint(bcd + 20, 0, 4)
        self.img = img
        self.bcd = bcd
        self.result = harness.quiet(harness.parse, img)

    def test_the_base_class_is_still_named(self):
        document, text, _port = _rows(self.result)
        dog = [row for row in document["vftables"] if row["class"] == "Dog"][0]
        self.assertEqual(2, dog["num_base_classes"])
        path = dog["hierarchy"][0]
        self.assertEqual(["Dog", "Animal"], [entry["class"] for entry in path])
        # the class itself still has its descriptor, and the pointer that
        # counts what it contains
        self.assertIsNotNone(path[0]["chd"])
        self.assertEqual(1, path[0]["contained"])
        # the base is the one that lost its pointer: named, with the field that
        # is missing, missing
        self.assertIsNone(path[1]["chd"])
        self.assertEqual(0, path[1]["contained"])

    def test_the_dump_prints_the_hierarchy_it_has(self):
        _document, text, _port = _rows(self.result)
        lines = [line for line in text.splitlines() if "hierarchy:" in line]
        self.assertEqual(1, len(lines), lines)
        self.assertIn("Dog", lines[0])
        self.assertIn("Animal", lines[0])

    def test_the_vftable_is_annotated_anyway(self):
        """The comment of the locator does not need the pointer either."""
        import pyclassinformer.pci_annotate as pci_annotate
        counters, _said = harness.capture_stdout(pci_annotate.annotate, self.result)
        self.assertTrue(counters.get("comments"))
        self.assertEqual(0, counters.get("comments_failed", 0))


class TestARepeatedBaseName(unittest.TestCase):
    """`pci_port.py:878`: a type whose base list holds one name twice.

    ``type_bases`` is the record of what the class type holds, and the round
    that added this test changed nothing about it: the repeat stays in the
    record and is shown once by every surface that shows it.  Before the change
    the note, the dump, the JSON and the tree said ``Dog -> Animal -> Animal ->
    Beast`` while the port file said ``Dog -> Animal -> Beast`` -- one run, two
    answers, and the sentence claimed a hierarchy that visits one class twice.
    """

    def setUp(self):
        img, _expected = harness.build([], x64=True)
        self.vtable = img.add_symbol_vftable("Dog", ["Dog::speak"])
        harness.define_class_type("Dog", ["Animal", "Animal", "Beast"])
        self.result, self.note = harness.capture_stdout(harness.parse, img)

    def test_the_record_keeps_what_the_type_holds(self):
        self.assertEqual(["Animal", "Animal", "Beast"],
                         self.result[self.vtable].type_bases)
        import pyclassinformer.msvc_rtti as msvc_rtti
        self.assertEqual(["Animal", "Beast"],
                         msvc_rtti.type_base_names(self.result[self.vtable]))

    def test_the_note_names_each_base_once(self):
        self.assertEqual(
            ["[PyClassInformer] Note: the base classes of Dog are taken from "
             "the type information: Dog -> Animal -> Beast."],
            [line for line in self.note.splitlines() if "base classes" in line])

    def test_the_dump_names_each_base_once(self):
        import pyclassinformer.msvc_rtti as msvc_rtti
        _document, text, _port = _rows(self.result)
        self.assertEqual("Dog -> Animal -> Beast",
                         msvc_rtti.hierarchy_from_types(
                             self.result[self.vtable]))
        self.assertIn("hierarchy from types: Dog -> Animal -> Beast", text)
        self.assertNotIn("Animal -> Animal", text)

    def test_the_json_names_each_base_once(self):
        document, _text, _port = _rows(self.result)
        self.assertEqual(["Animal", "Beast"],
                         document["vftables"][0]["hierarchy_from_types"])
        # the summary counts the class, not the entries of its type
        self.assertEqual(1, document["summary"]["hierarchy_from_types"])

    def test_the_port_file_names_each_base_once(self):
        _document, _text, port = _rows(self.result)
        self.assertEqual(["Animal", "Beast"], port["vftables"][0]["bases"])

    def test_the_tree_has_one_row_for_each_base(self):
        import pyclassinformer.method_classifier as mc
        import pyclassinformer.pci_config as pci_config
        tree = harness.quiet(mc.method_classifier, self.result,
                             config=pci_config.pci_config())
        names = [row[1] for row in tree.items
                 if str(row[1]).startswith("base class from types: ")]
        self.assertEqual(["base class from types: Animal",
                          "base class from types: Beast"], names)


class TestAVftableNamedAutoWithoutAColPointer(unittest.TestCase):
    """`mc_tree.py:309`: a vftable IDA calls ``off_...`` and no locator in front.

    The tree shows the demangled name of the vftable, and falls back to the name
    of the locator pointer beside it -- which a vftable that only a symbol names
    does not have.  It then uses the name the plugin gives such a vftable
    (``vtable__Class``) rather than the ``off_`` name, which says nothing about
    the class the row is filed under.
    """

    def setUp(self):
        img, _expected = harness.build([], x64=True)
        self.vtable = img.add_symbol_vftable("Dog", ["Dog::speak"])
        self.result = harness.quiet(harness.parse, img)
        # after the parse: the symbol is what found the vftable, the name IDA
        # has for it now is the one the tree reads
        img.img.set_name(self.vtable, "off_140003000")

    def test_no_locator_pointer_and_an_auto_name(self):
        import ida_idaapi
        col = self.result[self.vtable]
        self.assertEqual(ida_idaapi.BADADDR,
                         getattr(col, "col_ptr_ea", ida_idaapi.BADADDR))

    def test_the_tree_names_it_after_the_class(self):
        import pyclassinformer.method_classifier as mc
        import pyclassinformer.pci_config as pci_config
        tree = harness.quiet(mc.method_classifier, self.result,
                             config=pci_config.pci_config())
        names = dict((row[0], row[1]) for row in tree.items
                     if str(row[0]).startswith("0x"))
        self.assertEqual("vtable__Dog", names[hex(self.vtable)])
        self.assertNotIn("off_140003000", names.values())


class TestAClassWithTwoVftablesAndNoHierarchy(unittest.TestCase):
    """`mc_tree.py:336`: the row of a subobject carries the offset in its name.

    A class with several vftables gets one row per vftable, and the name of the
    row comes from the *base class* the subobject belongs to.  When the parser
    had to ignore the hierarchy (a base class array that is not mapped) there is
    no base class to name, and the two rows were called the same thing: the
    folder answered -1 for the second entry and the row went missing -- from
    ``items`` (the list the chooser shows) as well as from the folder -- while
    every other surface of the run had two rows for the class (round 273).
    """

    #: the offset of ``pBaseClassArray`` in a class hierarchy descriptor, x64
    BCA_FIELD = 12

    def setUp(self):
        import pyclassinformer.method_classifier as mc
        import pyclassinformer.pci_config as pci_config
        img, _expected = harness.build(harness.MI_CLASSES, x64=True,
                                       extra_setup=self._unmapped_base_array)
        self.result = harness.quiet(harness.parse, img)
        self.tree = harness.quiet(mc.method_classifier, self.result,
                                  config=pci_config.pci_config())

    def _unmapped_base_array(self, img):
        """Write 0 into the ``pBaseClassArray`` of the class with two vftables."""
        chd = img.expected["vftables"][max(img.expected["vftables"])]["chd"]
        img.img.write_uint(chd + self.BCA_FIELD, 0, 4)

    def vftable_rows(self):
        return [row for row in self.tree.items if str(row[1]).startswith("vtable__")]

    def test_the_two_vftables_of_the_class_are_both_there(self):
        derived = [col for col in self.result.values() if col.name == "Derived"]
        self.assertEqual([0, 8], sorted(col.offset for col in derived))
        # the record: no path, because the base class array could not be read
        for col in derived:
            self.assertEqual({}, col.paths)

    def test_the_tree_has_one_row_for_each_vftable(self):
        rows = self.vftable_rows()
        self.assertEqual(len(self.result), len(rows))
        self.assertEqual(["vtable__Base1", "vtable__Base2", "vtable__Derived",
                          "vtable__Derived (+0x8)"],
                         sorted(str(row[1]) for row in rows))

    def test_the_row_of_the_second_subobject_carries_its_offset(self):
        second = [row for row in self.vftable_rows()
                  if str(row[1]) == "vtable__Derived (+0x8)"]
        self.assertEqual(1, len(second))
        self.assertEqual("0x8", second[0][2])
        self.assertEqual(8, self.result[second[0][9]].offset)

    def test_the_other_surfaces_have_two_rows_for_the_class(self):
        """The tree is the one that lost one: the JSON, the CSV and the port did not."""
        import csv
        import io as io_module
        import pyclassinformer.pci_report as pci_report
        document, _text, port = _rows(self.result)
        offsets = sorted(row["offset"] for row in document["vftables"]
                         if row["class"] == "Derived")
        self.assertEqual([0, 8], offsets)
        self.assertEqual([0, 8], sorted(row["offset"] for row in port["vftables"]
                                        if row["class"] == "Derived"))
        rows = list(csv.reader(io_module.StringIO(pci_report.build_csv(self.result))))
        self.assertEqual(1 + len(self.result), len(rows))


if __name__ == "__main__":
    unittest.main()
