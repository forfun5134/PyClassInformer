"""Tests of the shared wording of the RTTI facts.

The textual dump and the database comments describe the same structures.  Each
field used to be worded in both modules; the copies drifted (an attribute that
every entry carries was hidden in one and printed in the other, an
undemanglable name was repeated in one), so the wording now lives in
``msvc_rtti`` and both surfaces call it.  These tests pin the wording down and
prove that a surface does not keep its own copy again.
"""

import glob
import os
import re
import types
import unittest

import harness


class TestPlural(unittest.TestCase):

    def test_one_is_singular(self):
        import pyclassinformer.msvc_rtti as msvc_rtti
        self.assertEqual(msvc_rtti.plural(1, "entry", "entries"), "1 entry")
        self.assertEqual(msvc_rtti.plural(1, "slot"), "1 slot")

    def test_the_plural_can_be_irregular(self):
        import pyclassinformer.msvc_rtti as msvc_rtti
        self.assertEqual(msvc_rtti.plural(3, "entry", "entries"), "3 entries")
        self.assertEqual(msvc_rtti.plural(0, "hierarchy entry", "hierarchy entries"),
                         "0 hierarchy entries")

    def test_the_annotation_module_uses_it(self):
        import pyclassinformer.msvc_rtti as msvc_rtti
        import pyclassinformer.pci_annotate as pci_annotate
        self.assertIs(pci_annotate._plural, msvc_rtti.plural)


class TestFieldWording(unittest.TestCase):
    """Every fact the two surfaces share, in its normal and its deviating form."""

    def setUp(self):
        import pyclassinformer.msvc_rtti as msvc_rtti
        self.f = msvc_rtti

    def test_pmd(self):
        bcd = types.SimpleNamespace(mdisp=8, pdisp=-1, vdisp=0)
        self.assertEqual(self.f.pmd_text(bcd), "mdisp 8, pdisp -1, vdisp 0")
        # a virtual base: pdisp is the vbtable offset, vdisp the slot in it
        virtual = types.SimpleNamespace(mdisp=16, pdisp=8, vdisp=2)
        self.assertEqual(self.f.pmd_text(virtual), "mdisp 16, pdisp 8, vdisp 2")

    def test_contained(self):
        self.assertEqual(self.f.contained_text(types.SimpleNamespace(nb_cbs=2)),
                         "2 contained")
        self.assertEqual(self.f.contained_text(types.SimpleNamespace(nb_cbs=0)), "")

    def test_attributes_hide_the_bit_every_entry_has(self):
        normal = types.SimpleNamespace(attributes=self.f.BCD_HASPCHD)
        self.assertEqual(self.f.attributes_text(normal), "")
        unusual = types.SimpleNamespace(attributes=self.f.BCD_HASPCHD | 0x2)
        self.assertEqual(self.f.attributes_text(unusual), "attributes AMBIGUOUS")
        unknown = types.SimpleNamespace(attributes=0x80)
        self.assertEqual(self.f.attributes_text(unknown), "attributes 0x80")

    def test_signature(self):
        self.assertEqual(self.f.signature_text(1, 1), "")
        self.assertEqual(self.f.signature_text(0, 1), "signature 0x0")
        self.assertEqual(self.f.signature_text(0, 0), "")

    def test_locator_details(self):
        col = types.SimpleNamespace(ea=0x1000, cdOffset=0, selfea=0x1000)
        self.assertEqual(self.f.cd_offset_text(col), "")
        self.assertEqual(self.f.self_text(col), "")
        odd = types.SimpleNamespace(ea=0x1000, cdOffset=0x20, selfea=0x1040)
        self.assertEqual(self.f.cd_offset_text(odd), "cdOffset 0x20")
        self.assertEqual(self.f.self_text(odd), "self 0x1040")

    def test_mangled_note(self):
        self.assertEqual(self.f.mangled_note("Dog", ".?AVDog@@"), " (.?AVDog@@)")
        self.assertEqual(self.f.mangled_note("Dog", ""), "")
        self.assertEqual(self.f.mangled_note("Dog", None), "")
        # the name is the mangled name: printing it twice says nothing new
        self.assertEqual(self.f.mangled_note(".?AV?$v@@", ".?AV?$v@@"), "")


class TestTheSurfacesAgree(unittest.TestCase):
    """The dump and the comments word a structure the same way."""

    def setUp(self):
        self.img, self.expected = harness.build(harness.MI_CLASSES, x64=True)
        self.result = harness.quiet(harness.parse, self.img)
        import pyclassinformer.msvc_rtti as msvc_rtti
        import pyclassinformer.pci_annotate as pci_annotate
        self.dump = msvc_rtti.rtti_parser.render(self.result)
        pci_annotate.annotate(self.result)
        import image
        self.cmts = image.IMAGE.cmts

    def test_every_base_class_descriptor_reads_the_same(self):
        for col in self.result.values():
            for bcd in col.bases:
                comment = self.cmts.get((bcd.ea, False), "")
                self.assertTrue(comment, "{:#x} has no comment".format(bcd.ea))
                line = [l for l in self.dump.splitlines()
                        if "BCD {:#x}".format(bcd.ea) in l][0]
                for fact in ("mdisp {}".format(bcd.mdisp),
                             "pdisp {}".format(bcd.pdisp),
                             "vdisp {}".format(bcd.vdisp)):
                    self.assertIn(fact, line)
                    self.assertIn(fact, comment)

    def test_a_deviating_attribute_reads_the_same(self):
        col = list(self.result.values())[0]
        bcd = [b for b in col.bases if b.name == col.name][0]
        bcd.attributes = 0x42                          # HASPCHD | AMBIGUOUS
        self.dump = __import__("pyclassinformer.msvc_rtti",
                               fromlist=["rtti_parser"]).rtti_parser.render(self.result)
        bcd.attributes = 0x42
        import pyclassinformer.pci_annotate as pci_annotate
        del self.cmts[(bcd.ea, False)]
        pci_annotate.annotate(self.result, funcs=False, slots=False, types=False)
        line = [l for l in self.dump.splitlines() if "BCD {:#x}".format(bcd.ea) in l][0]
        self.assertIn("attributes AMBIGUOUS", line)
        self.assertIn("attributes AMBIGUOUS", self.cmts[(bcd.ea, False)])
        self.assertNotIn("HASPCHD", line)
        self.assertNotIn("HASPCHD", self.cmts[(bcd.ea, False)])

    def test_a_deviating_locator_field_reads_the_same(self):
        import pyclassinformer.msvc_rtti as msvc_rtti
        col = list(self.result.values())[0]
        col.cdOffset = 0x20
        self.dump = msvc_rtti.rtti_parser.render(self.result)
        import pyclassinformer.pci_annotate as pci_annotate
        del self.cmts[(col.ea, False)]
        pci_annotate.annotate(self.result, funcs=False, slots=False, types=False)
        self.assertIn("cdOffset 0x20", self.cmts[(col.ea, False)])
        self.assertIn("cdOffset 0x20", self.dump)


class TestTheSummaryLine(unittest.TestCase):
    """What a run did, spelled out: the singular and the plural form."""

    def setUp(self):
        import pyclassinformer.method_classifier as method_classifier
        self.done = method_classifier.done_message

    def test_nothing_done_is_no_line(self):
        self.assertEqual(self.done(), "")
        self.assertEqual(self.done(0, 0, 0), "")

    def test_one_of_each(self):
        self.assertEqual(self.done(1, 1, 1),
                         "renamed 1 virtual method and 1 possible constructor or "
                         "destructor; moved 1 entry in Functions/Names")

    def test_many_of_each(self):
        self.assertEqual(self.done(5, 3, 8),
                         "renamed 5 virtual methods and 3 possible constructors or "
                         "destructors; moved 8 entries in Functions/Names")

    def test_only_what_happened(self):
        self.assertEqual(self.done(0, 0, 6), "moved 6 entries in Functions/Names")
        self.assertEqual(self.done(2), "renamed 2 virtual methods")


class TestTheHierarchyColumnAndComment(unittest.TestCase):
    """Documented: the column names the classes that share the vftable, the
    comment names the whole class hierarchy.  The two must not be "unified"."""

    def setUp(self):
        self.img, self.expected = harness.build(harness.MI_CLASSES, x64=True)
        self.result = harness.quiet(harness.parse, self.img)
        import pyclassinformer.pci_annotate as pci_annotate
        import pyclassinformer.pci_report as pci_report
        self.ann = pci_annotate
        self.report = pci_report

    def test_the_column_is_never_empty_and_the_comment_can_be(self):
        for vtable, col in self.result.items():
            column = self.report.hierarchy_summary(col, self.result)
            self.assertTrue(column, vtable)
            comment = self.ann.hierarchy_text(col)
            if not comment:
                # no base class: the column still names the owning class
                self.assertEqual(column, col.name)
            else:
                # the comment always starts at the complete object
                self.assertTrue(comment.startswith(col.name + ": "), comment)

    def test_a_subobject_vftable_names_its_base_in_the_column(self):
        for vtable, col in self.result.items():
            if not col.offset:
                continue
            column = self.report.hierarchy_summary(col, self.result)
            owner = self.ann.subobject_name(col).split(" at ")[0]
            self.assertEqual(column.split(":")[0], owner, vtable)
            # ...while the comment describes the whole class, so it lists a base
            # the column does not (the primary path of the class)
            self.assertIn(": ", self.ann.hierarchy_text(col))

    def test_the_primary_vftable_names_the_complete_object(self):
        for vtable, col in self.result.items():
            if col.offset:
                continue
            column = self.report.hierarchy_summary(col, self.result)
            self.assertEqual(column.split(":")[0], col.name, vtable)


class TestOneCopyOfTheWording(unittest.TestCase):
    """No surface may grow its own copy of a shared fact again."""

    def _source(self, name):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(root, "pyclassinformer", name)) as f:
            return f.read()

    def test_the_annotation_has_no_own_field_wording(self):
        source = self._source("pci_annotate.py")
        for pattern in (r'"mdisp ', r'"pdisp ', r'"vdisp ',
                        r'\{\} contained', r'"attributes "',
                        r'"cdOffset \{', r'"signature \{',
                        r'"self \{', r'\(\\\{\\}\)\.format\(mangled'):
            self.assertIsNone(re.search(pattern, source),
                              "pci_annotate.py words {} itself".format(pattern))

    def test_the_hierarchy_from_types_has_one_wording(self):
        """The label of the type-derived hierarchy lives in `msvc_rtti` only."""
        import pyclassinformer.msvc_rtti as msvc_rtti
        self.assertEqual(msvc_rtti.FROM_TYPES_LABEL, "hierarchy from types")
        for name in ("pci_annotate.py", "pci_report.py", "mc_tree.py"):
            self.assertNotIn(msvc_rtti.FROM_TYPES_LABEL, self._source(name), name)
        # ... and it is what the surfaces print
        self.assertEqual(self._source("msvc_rtti.py").count('FROM_TYPES_LABEL'), 2)

    def test_the_no_rtti_wording_has_one_copy(self):
        """The line of the dump that says a class came from a symbol."""
        import pyclassinformer.msvc_rtti as msvc_rtti
        self.assertEqual(msvc_rtti.NO_RTTI_LABEL, "no RTTI")
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        sentence = "the class is named by a symbol only"
        files = glob.glob(os.path.join(root, "pyclassinformer", "*.py"))
        self.assertEqual(
            sum(open(f).read().count(sentence) for f in files), 1,
            "only the dump may say this sentence")
        source = self._source("msvc_rtti.py")
        # the words are written once (in the label): the line that prints them
        # and the documentation both use them, neither spells them again
        self.assertEqual(source.count('"no RTTI"'), 1)
        self.assertEqual(source.count("NO_RTTI_LABEL"), 2)

    def test_the_dump_has_no_own_copy_either(self):
        source = self._source("msvc_rtti.py")
        # one definition of each wording, no second literal of the same field
        self.assertEqual(source.count('"mdisp '), 1)
        self.assertEqual(source.count("contained".join(("{} ", ""))), 1)
        self.assertEqual(source.count('"cdOffset {'), 1)
        self.assertEqual(source.count('"self {'), 1)


if __name__ == "__main__":
    unittest.main()
