"""Tests of the shared wording of the RTTI facts.

The textual dump and the database comments describe the same structures.  Each
field used to be worded in both modules; the copies drifted (an attribute that
every entry carries was hidden in one and printed in the other, an
undemanglable name was repeated in one), so the wording now lives in
``msvc_rtti`` and both surfaces call it.  These tests pin the wording down and
prove that a surface does not keep its own copy again.
"""

import ast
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
        """``pci_annotate`` holds the *object* `msvc_rtti.plural` made (round 192).

        The identity is the whole test, so it needs the modules of one load: a
        test that reloaded ``msvc_rtti`` (the ``require()`` chain does, item 109)
        leaves ``pci_annotate._plural`` pointing at the previous function object.
        Seeds 1-8 passed and seed 9 failed on exactly that, because a different
        draw put a reloading test first -- the same order dependence rounds 188
        and 190 found in another place.
        """
        harness.reset_modules()
        import importlib
        import pyclassinformer.msvc_rtti as msvc_rtti
        import pyclassinformer.pci_annotate as pci_annotate
        # the module the annotation surface holds is the one its own load made:
        # another test's require() may have reloaded the parser since, and
        # ``reset_modules()`` imports rather than reloads, so the surface is
        # reloaded the way IDA's own load does it before the two are compared
        importlib.reload(pci_annotate)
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

    #: the fixture the invariants below are asked of; the subclass asks them of
    #: a hierarchy whose subobject has a base class of its own
    classes = harness.MI_CLASSES

    def setUp(self):
        self.img, self.expected = harness.build(self.classes, x64=True)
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


class TestTheHierarchyColumnOnADiamond(TestTheHierarchyColumnAndComment):
    """The same three invariants on a hierarchy deeper than a single base.

    ``harness.DIAMOND_CLASSES``: the vftable of ``D`` at +0x8 belongs to ``R``,
    and ``Top`` -- a base of ``R`` -- sits at +0x8 too.  The annotation named
    the *last* entry of the path (``Top``) where the column, the JSON's
    ``owner``, the CSV's ``Owner`` and the tree named ``R``; the fixtures had no
    path deeper than two, where the last entry *is* the subobject's class, so
    every test above passed on the wrong answer (round 274).
    """

    classes = harness.DIAMOND_CLASSES


class TestTheHierarchyColumnOnAVirtualBase(TestTheHierarchyColumnAndComment):
    """The same three invariants where a class shares two virtual bases.

    ``harness.VI_CLASSES``: ``D : virtual V1, virtual V2``.  Both hops read
    ``mdisp 0`` -- the displacement of a virtual base is in the vbtable, not in
    the array -- so no offset tells the two vftables at +0x10 and +0x18 apart.
    Until round 275 the second path was refused, so the column read ``D: V1``
    and the vftable of ``V2`` was filed under ``V1``.
    """

    classes = harness.VI_CLASSES

    def test_the_class_lists_both_virtual_bases_and_each_has_its_own_row(self):
        rows = {}
        for vtable, col in self.result.items():
            if col.name in ("D", "M"):
                rows[(col.name, col.offset)] = (
                    self.report.hierarchy_summary(col, self.result),
                    self.ann.subobject_name(col))
        self.assertEqual(rows[("D", 0)], ("D: V1, V2", ""))
        self.assertEqual(rows[("D", 0x10)], ("V1", "V1 at +0x10"))
        self.assertEqual(rows[("D", 0x18)], ("V2", "V2 at +0x18"))
        # ``M : B1, virtual V1``: the plain base keeps the middle vftable
        self.assertEqual(rows[("M", 0x10)], ("B1", "B1 at +0x10"))
        self.assertEqual(rows[("M", 0x18)], ("V1", "V1 at +0x18"))


class TestTheHierarchyColumnOnABaseInsideAVirtualBase(
        TestTheHierarchyColumnAndComment):
    """The same three invariants where a virtual base has a base of its own.

    ``harness.VI_INNER_CLASSES``: ``V2 : P`` in ``D : virtual V1, virtual V2``.
    ``V2``'s own entry says ``mdisp 0`` and ``P``'s says 24, so the only entry
    of the array that names the offset of the second subobject is a class that
    is not the subobject's.  Until round 276 the vftable at +0x18 kept no path
    at all -- the column read ``D`` where the comment said ``D at +0x18`` and
    neither of them was the base the dump, the CSV, the JSON and the tree name.
    """

    classes = harness.VI_INNER_CLASSES

    def test_the_three_rows_of_the_object(self):
        rows = {}
        for vtable, col in self.result.items():
            if col.name == "D":
                rows[col.offset] = (self.report.hierarchy_summary(col, self.result),
                                    self.ann.subobject_name(col))
        self.assertEqual(rows[0], ("D: V1, V2, P", ""))
        self.assertEqual(rows[0x10], ("V1", "V1 at +0x10"))
        self.assertEqual(rows[0x18], ("V2: P", "V2 at +0x18"))


class TestTheHierarchyColumnOnAVirtualBaseWithTwoVftables(
        TestTheHierarchyColumnAndComment):
    """The same three invariants where a virtual base has two vftables.

    ``harness.VI_MULTI_CLASSES``: ``V2 : A, B`` in ``D : virtual V1, virtual
    V2``.  Two hops, four vftables: the hop table of round 275 counted one
    vftable per hop and gave the last two to the hops, so ``V1``'s own row kept
    no path (the parser's "paths list ... empty" warning), the column read ``V1``
    at +0x18 and ``V2`` at +0x20, the comment agreed with the column and both
    were wrong -- the array says ``A`` sits at +0x18 and ``B`` at +0x20, and
    ``B`` has a vftable of its own (round 277).
    """

    classes = harness.VI_MULTI_CLASSES

    def test_the_four_rows_of_the_object(self):
        rows = {}
        for vtable, col in self.result.items():
            if col.name == "D":
                rows[col.offset] = (self.report.hierarchy_summary(col, self.result),
                                    self.ann.subobject_name(col))
        self.assertEqual(rows[0], ("D: V1, V2, A, B", ""))
        self.assertEqual(rows[0x10], ("V1", "V1 at +0x10"))
        self.assertEqual(rows[0x18], ("V2: A", "V2 at +0x18"))
        self.assertEqual(rows[0x20], ("B", "B at +0x20"))


class TestTheHierarchyColumnOnAVirtualBaseThatStartsWithAnEmptyBase(
        TestTheHierarchyColumnAndComment):
    """The same three invariants where the hop's subobject starts with no vftable.

    ``harness.VI_EMPTY_BASE_CLASSES``: ``V2 : A, B`` with ``A`` empty, inside
    ``D : virtual V2``.  The class has two vftables, and the one at ``+0x18`` is
    ``B``'s -- ``A`` sits at the start of ``V2``'s subobject and declares no
    virtual method, so nothing there is a vftable and ``V2`` has none of its own.
    Until round 278 the hop took the first vftable its contents claimed, so the
    column read ``V2: A, B``, the comment ``V2 at +0x18`` and the two were
    consistently wrong while the dump, the CSV, the JSON and the tree agreed with
    them.
    """

    classes = harness.VI_EMPTY_BASE_CLASSES

    def test_the_two_rows_of_the_object(self):
        rows = {}
        for vtable, col in self.result.items():
            if col.name == "D":
                rows[col.offset] = (self.report.hierarchy_summary(col, self.result),
                                    self.ann.subobject_name(col))
        self.assertEqual(rows, {0: ("D: V2, A, B", ""),
                                0x18: ("B", "B at +0x18")})


class TestTheHierarchyColumnOnAVirtualBaseInsideAVirtualBase(
        TestTheHierarchyColumnAndComment):
    """The same three invariants where a virtual base sits in a virtual base.

    ``harness.VI_NESTED_CLASSES``: ``V2 : virtual W`` in ``D : virtual V2``.  The
    class has one path, ``[D, V2, W]``, and three vftables -- its own at 0,
    ``V2``'s at +0x10 and ``W``'s at +0x20 -- so the path crosses two hops.
    Until round 279 it was offered to the vftable of the deepest hop alone: the
    row at +0x10 kept no path, the column read ``D``, the comment ``D at +0x10``
    and the two were consistently wrong while the dump, the CSV, the JSON and the
    tree agreed with them.
    """

    classes = harness.VI_NESTED_CLASSES

    def test_the_three_rows_of_the_object(self):
        rows = {}
        for vtable, col in self.result.items():
            if col.name == "D":
                rows[col.offset] = (self.report.hierarchy_summary(col, self.result),
                                    self.ann.subobject_name(col))
        self.assertEqual(rows, {0: ("D: V2, W", ""),
                                0x10: ("V2: W", "V2 at +0x10"),
                                0x20: ("W", "W at +0x20")})


class TestTheHierarchyColumnOnAClassWithNoVftableOfItsOwn(
        TestTheHierarchyColumnAndComment):
    """The same three invariants where the class's only vftable is a base's.

    ``harness.VI_NO_OWN_VFTABLE_CLASSES``: ``struct V { virtual void v(); };
    struct D : virtual V { };`` -- ``D`` declares no virtual method of its own,
    so its one vftable, at +0x8, is the one ``V``'s subobject starts with, and
    ``M : D`` answers the same for the row at +0x8.  Until round 280 neither row
    kept a path: the column read ``D``/``M`` and the comment ``D at +0x8``, so
    the two agreed on naming the complete object for a vftable that is a base's.
    """

    classes = harness.VI_NO_OWN_VFTABLE_CLASSES

    def test_the_row_of_the_virtual_base(self):
        rows = {}
        for vtable, col in self.result.items():
            if col.name in ("D", "M"):
                rows[col.name] = (self.report.hierarchy_summary(col, self.result),
                                  self.ann.subobject_name(col))
        self.assertEqual(rows, {"D": ("V", "V at +0x8"),
                                "M": ("V", "V at +0x8")})


class TestTheHierarchyColumnOnAClassWithNoVftableAtZero(
        TestTheHierarchyColumnAndComment):
    """The same three invariants where the class has no vftable at 0.

    ``harness.VI_ONLY_VIRTUAL_VFTABLES_CLASSES``: ``struct V1 { virtual void
    v1(); }; struct V2 { virtual void v2(); }; struct D : virtual V1, virtual
    V2 { };`` -- ``D`` declares nothing, so its object starts with the vbtable
    and its two vftables are the two hops', at +0x8 and +0x10.  Until round 281
    the rule that the class's own vftable carries every path read the lowest
    vftable as that one: the row at +0x8 read ``V1: V2`` in the column, a base
    class ``V1`` does not have, and the comment (``V1 at +0x8``) agreed with it.
    """

    classes = harness.VI_ONLY_VIRTUAL_VFTABLES_CLASSES

    def test_the_two_rows_of_the_object(self):
        rows = {}
        for vtable, col in self.result.items():
            if col.name == "D":
                rows[col.offset] = (self.report.hierarchy_summary(col, self.result),
                                    self.ann.subobject_name(col))
        self.assertEqual(rows, {0x8: ("V1", "V1 at +0x8"),
                                0x10: ("V2", "V2 at +0x10")})


class TestTheHierarchyColumnOnAPlainBaseWithAVirtualBase(
        TestTheHierarchyColumnAndComment):
    """The same three invariants where a plain base has a virtual base.

    ``harness.MI_VIRTUAL_BASE_CLASSES``: ``D : B1, B2`` where ``B2 : virtual
    W``.  The array states ``B2`` at +0x10 and ``W`` at +0x20, so the vftable at
    +0x10 is B2's own and its column is the hierarchy under it, ``B2: W``.
    Until round 282 only the leaf of a path was asked for its offset, so that
    row read ``D`` in the column while the comment (``D at +0x10``) agreed with
    it and the parse warned that its paths list was empty.
    """

    classes = harness.MI_VIRTUAL_BASE_CLASSES

    def test_the_three_rows_of_the_object(self):
        rows = {}
        for vtable, col in self.result.items():
            if col.name == "D":
                rows[col.offset] = (self.report.hierarchy_summary(col, self.result),
                                    self.ann.subobject_name(col))
        self.assertEqual(rows, {0: ("D: B1, B2, W", ""),
                                0x10: ("B2: W", "B2 at +0x10"),
                                0x20: ("W", "W at +0x20")})


class TestTheHierarchyColumnOnAClassWithAVirtualBaseAndPlainOnes(
        TestTheHierarchyColumnAndComment):
    """The same three invariants where a virtual base and plain ones meet.

    ``harness.VI_AND_PLAIN_CLASSES``: ``D : virtual V, B1, B2``.  The virtual
    base is laid out last and the plain ones take the vftables at 0 and +0x8,
    so the class's own row must name every one of them -- ``D: V, B1, B2``.
    Until round 283 a path that crosses no hop was answered with the offset of
    its own subobject before the rule that the vftable at 0 is the complete
    object's: the column read ``D: V, B1`` and ``Hierarchy Order`` left ``B2``
    out of the class's own row.
    """

    classes = harness.VI_AND_PLAIN_CLASSES

    def test_the_three_rows_of_the_object(self):
        rows = {}
        for vtable, col in self.result.items():
            if col.name == "D":
                rows[col.offset] = (self.report.hierarchy_summary(col, self.result),
                                    self.ann.subobject_name(col))
        self.assertEqual(rows, {0: ("D: V, B1, B2", ""),
                                0x8: ("B2", "B2 at +0x8"),
                                0x10: ("V", "V at +0x10")})


class TestTheHierarchyColumnOnASharedVirtualBase(
        TestTheHierarchyColumnAndComment):
    """The same three invariants where two bases share one virtual base.

    ``harness.VI_SHARED_CLASSES``: ``D : B1, B2`` where both derive from ``W``
    virtually.  ``W`` is one subobject, listed once in the array, and each row
    of ``D`` names the subobject it starts with -- ``D``, ``B2`` and ``W``.
    Until round 284 the builder wrote ``W`` twice, so the only fixture of this
    shape was an array no compiler writes.
    """

    classes = harness.VI_SHARED_CLASSES

    def test_the_three_rows_of_the_object(self):
        rows = {}
        for vtable, col in self.result.items():
            if col.name == "D":
                rows[col.offset] = (self.report.hierarchy_summary(col, self.result),
                                    self.ann.subobject_name(col))
        self.assertEqual(rows, {0: ("D: B1, W, B2", ""),
                                0x8: ("B2", "B2 at +0x8"),
                                0x10: ("W", "W at +0x10")})


class TestOneCopyOfTheWording(unittest.TestCase):
    """No surface may grow its own copy of a shared fact again."""

    def _source(self, name):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(root, "pyclassinformer", name), encoding="utf-8") as f:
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
        said = 0
        for path in files:
            with open(path, encoding="utf-8") as handle:
                said += handle.read().count(sentence)
        self.assertEqual(said, 1, "only the dump may say this sentence")
        source = self._source("msvc_rtti.py")
        # the words are written once (in the label): the line that prints them
        # and the documentation both use them, neither spells them again
        self.assertEqual(source.count('"no RTTI"'), 1)
        self.assertEqual(source.count("NO_RTTI_LABEL"), 2)

    def test_the_walk_stopped_wording_has_one_copy(self):
        """The tree names the slot and the reason; the dump only the address.

        The reason (a value in the code segment that IDA has not made code) is
        a long sentence: it is written once, in ``walk_stopped_text()``, and the
        message channel says its own version of it for the reader of the output
        window.  A second copy in the tree would drift.
        """
        import pyclassinformer.msvc_rtti as msvc_rtti
        self.assertEqual(msvc_rtti.walk_stopped_text(0xdead), "")
        fake = types.SimpleNamespace(truncated_slots={
            0x10: {"slot": 0x20, "value": 0x140001000, "reason": "no_code",
                   "max_entries": None}})
        self.assertEqual(
            msvc_rtti.walk_stopped_text(0x10, u=fake),
            "method walk stopped at 0x20 (the slot holds 0x140001000, which IDA "
            "has not made code)")
        # no surface spells it again
        files = glob.glob(os.path.join(os.path.dirname(os.path.dirname(
            os.path.abspath(__file__))), "pyclassinformer", "*.py"))
        for phrase in ("method walk stopped at", "walk stopped at"):
            outside = set()
            for path in files:
                if os.path.basename(path) == "msvc_rtti.py":
                    continue
                with open(path, encoding="utf-8") as handle:
                    if phrase in handle.read():
                        outside.add(os.path.basename(path))
            self.assertEqual(outside, set(), phrase)

    def test_the_dump_has_no_own_copy_either(self):
        source = self._source("msvc_rtti.py")
        # one definition of each wording, no second literal of the same field
        self.assertEqual(source.count('"mdisp '), 1)
        self.assertEqual(source.count("contained".join(("{} ", ""))), 1)
        self.assertEqual(source.count('"cdOffset {'), 1)
        self.assertEqual(source.count('"self {'), 1)


class TestEveryMessageIsFindable(unittest.TestCase):
    """Every message the plugin prints carries the ``[PyClassInformer]`` prefix.

    In a real IDA the output window is shared with the kernel and other
    plugins (and ``IDALOG`` collects the same lines), so a message without the
    prefix cannot be found again.  A message is either a literal (the prefix is
    in the printed text) or the return value of a helper of the same module
    (``print(note)``), which is then checked for the prefix.
    """

    PREFIX = "[PyClassInformer]"

    def setUp(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        self.paths = sorted(glob.glob(os.path.join(root, "pyclassinformer", "*.py")))
        self.assertTrue(self.paths)

    @staticmethod
    def source(path):
        with open(path, encoding="utf-8") as f:
            return f.read()

    @staticmethod
    def constants(node):
        """Every string constant of an expression."""
        return [n.value for n in ast.walk(node)
                if isinstance(n, ast.Constant) and isinstance(n.value, str)]

    @staticmethod
    def functions(tree):
        return {node.name: node for node in ast.walk(tree)
                if isinstance(node, ast.FunctionDef)}

    def test_every_print_has_the_prefix(self):
        missing = []
        for path in self.paths:
            tree = ast.parse(self.source(path))
            defined = self.functions(tree)
            for node in ast.walk(tree):
                if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                        and node.func.id == "print"):
                    continue
                texts = []
                for arg in node.args:
                    texts.extend(self.constants(arg))
                if not any(t.startswith(self.PREFIX) for t in texts):
                    # print(<name>) where <name> came from a helper of this module
                    helper = None
                    for arg in node.args:
                        if isinstance(arg, ast.Name):
                            helper = self.helper_of(tree, defined, arg.id)
                    if helper is None or not any(
                            t.startswith(self.PREFIX)
                            for t in self.constants(defined[helper])):
                        missing.append("{}:{}".format(os.path.basename(path),
                                                      node.lineno))
        self.assertEqual(missing, [], "a message without the prefix cannot be found")

    def helper_of(self, tree, defined, name):
        """The function whose return value ``name`` holds (same module)."""
        for node in ast.walk(tree):
            if not isinstance(node, ast.Assign):
                continue
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == name \
                        and isinstance(node.value, ast.Call) \
                        and isinstance(node.value.func, ast.Name) \
                        and node.value.func.id in defined:
                    return node.value.func.id
        return None

    def test_both_routes_of_the_prefix_are_used(self):
        """Most messages spell it; `print(note)` goes through a helper.

        If every message spelled the prefix the helper route would be dead
        code; if none did the check above would not have anything to resolve.
        """
        spelled = helpers = 0
        for path in self.paths:
            tree = ast.parse(self.source(path))
            for node in ast.walk(tree):
                if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                        and node.func.id == "print"):
                    continue
                texts = [t for arg in node.args for t in self.constants(arg)]
                if any(t.startswith(self.PREFIX) for t in texts):
                    spelled += 1
                else:
                    helpers += 1
        self.assertGreaterEqual(spelled, 30)
        self.assertEqual(helpers, 2, "the helper route is print(note) in msvc_rtti")


if __name__ == "__main__":
    unittest.main()
