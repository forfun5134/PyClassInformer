"""Tests of the database annotations (comments / type comments).

The comments are what the analyst sees in the disassembly and, more
importantly, in the pseudocode of the constructors, the destructors and the
virtual methods.  The mock database records them, so their exact content,
their idempotence and the "never overwrite a user comment" rule can be
checked without IDA.
"""

import unittest

import harness


class AnnotationBase(unittest.TestCase):

    #: the classes :meth:`setUp` builds; a subclass with another fixture sets it
    classes = None
    #: a callable ``setUp`` hands to :func:`harness.build` after the build
    extra_setup = None

    def setUp(self):
        self.img, self.expected = harness.build(self.classes or harness.SI_CLASSES,
                                               x64=True, extra_setup=self.extra_setup)
        self.result = harness.quiet(harness.parse, self.img)
        import image
        self.db = image.IMAGE
        self.cmts = self.db.cmts
        self.func_cmts = self.db.func_cmts
        import pyclassinformer.pci_annotate as pci_annotate
        self.ann = pci_annotate

    def comments(self):
        return [self.cmts[key] for key in sorted(self.cmts)]

    def func_comments(self):
        return [self.func_cmts[key] for key in sorted(self.func_cmts)]


class TestTheCountersAreOptional(AnnotationBase):
    """The three comment writers promise a caller may pass no counters.

    ``set_code_comment(ea, text, counters=None)`` and its two siblings say the
    dict is "the caller's if it has one and this call's own if it has not", and
    no test had ever called one without it: the three ``counters = {}`` lines
    were among the sixty-nine statements §12 of `docs/inventory.md` lists as
    executed by no run (round 219).
    """

    def setUp(self):
        super(TestTheCountersAreOptional, self).setUp()
        self.ann.annotate(self.result)

    def test_a_comment_written_without_a_counter_dict(self):
        ea = sorted(self.cmts)[0][0]
        self.assertTrue(self.ann.set_code_comment(ea, "a second note"))
        self.assertIn("a second note", self.cmts[(ea, False)])

    def test_a_function_comment_written_without_a_counter_dict(self):
        col = self.result[sorted(self.result)[0]]
        vfea = col.vfeas[0]
        self.ann.set_func_comment(vfea, "a second note")
        self.assertIn("a second note", self.func_cmts.get((vfea, False), ""))

    def test_a_type_comment_written_without_a_counter_dict(self):
        name = self.ann.TYPE_COMMENTS[0][0]
        self.assertTrue(self.ann.set_type_comment(name, "a second note"))


class TestARejectedHierarchy(unittest.TestCase):
    """What the comments say when the class hierarchy had to be ignored."""

    DAMAGED = [{"name": "Dog", "bases": [], "vftables": [
        {"offset": 0, "methods": ["Dog::speak"]}], "bad_chd_signature": True}]

    def _annotated(self, bases=None):
        def setup(img):
            if bases is not None:
                harness.define_class_type("Dog", bases)

        img, expected = harness.build(self.DAMAGED, x64=True, extra_setup=setup)
        result = harness.quiet(harness.parse, img)
        import image
        import pyclassinformer.pci_annotate as pci_annotate
        harness.quiet(pci_annotate.annotate, result)
        col = list(result.values())[0]
        return col, image.IMAGE

    def test_no_count_and_no_array_are_invented(self):
        """The parser refused the descriptor: nothing may suggest otherwise."""
        col, db = self._annotated()
        text = db.cmts[(col.chdea, False)]
        self.assertEqual(text, "[PyClassInformer] class hierarchy descriptor of Dog "
                               "(ignored, signature 0x1)")
        # the base class array was not read, so it is not described either
        self.assertNotIn((col.bcaea, False), db.cmts)

    def test_the_types_that_know_the_bases_are_named(self):
        col, db = self._annotated(["Animal"])
        self.assertEqual(db.cmts[(col.chdea, False)],
                         "[PyClassInformer] class hierarchy descriptor of Dog "
                         "(ignored, signature 0x1, hierarchy from types: Dog -> Animal)")

class TestAColumnThatSaysNothing(AnnotationBase):
    """Two ``continue``s in the annotation that no corpus column reaches.

    ``annotate()`` skips a column with no class name, and
    ``comment_rtti_structures()`` skips a base class descriptor with no
    address.  §12 of the inventory listed both as lines no run executes; the
    parser never produces either, so each is asked for here on a hand-made
    object (round 220).
    """

    def test_a_column_with_no_class_name_is_not_annotated(self):
        class Col(object):
            name = ""

        before = len(self.cmts)
        counters = self.ann.annotate({0x1000: Col()}, types=False)
        self.assertEqual({}, counters)
        self.assertEqual(before, len(self.cmts))

    def test_a_base_descriptor_with_no_address_is_skipped(self):
        class Bcd(object):
            mdisp = 0
            pdisp = -1
            vdisp = 0
            tdea = 0
            chdea = 0

        class Col(object):
            """The real column, with a base class descriptor that has no ea."""

            def __init__(self, col, bases):
                self._col = col
                self._bases = bases

            def __getattr__(self, name):
                return getattr(self._col, name)

            @property
            def bases(self):
                return self._bases

        real = self.result[sorted(self.result)[0]]
        self.ann.comment_rtti_structures(Col(real, []))
        without = set(self.cmts)
        self.cmts.clear()
        self.ann.comment_rtti_structures(Col(real, [Bcd()]))
        self.assertEqual(without, set(self.cmts))
        self.assertNotIn(0, [key[0] for key in self.cmts])


class TestComments(AnnotationBase):

    def test_all_comment_kinds_are_created(self):
        counters = self.ann.annotate(self.result)
        self.assertEqual(counters.get("skipped", 0), 0)
        self.assertGreater(counters["comments"], 0)
        self.assertGreater(counters["func_comments"], 0)
        self.assertEqual(counters["type_comments"], len(self.ann.TYPE_COMMENTS))

    def test_every_comment_starts_with_the_prefix(self):
        self.ann.annotate(self.result)
        self.assertTrue(self.cmts)
        for text in self.comments() + self.func_comments():
            self.assertTrue(text.startswith(self.ann.PREFIX), text)
        for _, text in self.ann.TYPE_COMMENTS:
            self.assertFalse(text.startswith(self.ann.PREFIX))  # the prefix is added

    def test_vtable_slot_comments_name_the_class_and_the_method(self):
        self.ann.annotate(self.result)
        texts = self.comments()
        self.assertIn("[PyClassInformer] Animal vtable slot 0: Animal::speak", texts)
        self.assertIn("[PyClassInformer] Dog vtable slot 1: Dog::fetch", texts)
        # the slot address is the address of the pointer inside the vftable
        animal = [ea for ea, info in self.expected["vftables"].items()
                  if info["class"] == "Animal" and info["offset"] == 0][0]
        self.assertIn("[PyClassInformer] Animal vtable slot 1: Animal::eat",
                      self.cmts.get((animal + 8, False), ""))

    def test_ctor_dtor_reference_is_commented(self):
        """The instruction that loads the vftable is commented (shows in pseudocode)."""
        self.ann.annotate(self.result)
        self.assertIn("[PyClassInformer] vftable of Animal (possible constructor/destructor)",
                      self.comments())
        self.assertIn("[PyClassInformer] possible constructor/destructor of Animal",
                      self.func_comments())

    def test_virtual_methods_get_a_function_comment(self):
        self.ann.annotate(self.result)
        self.assertIn("[PyClassInformer] virtual method of Animal", self.func_comments())
        # Dog derives from Animal, so the comment says so
        self.assertIn("[PyClassInformer] virtual method of Dog (Dog: Animal)",
                      self.func_comments())

    def test_inheritance_reaches_the_pseudocode_comments(self):
        """The hierarchy is part of the comments the decompiler shows."""
        self.ann.annotate(self.result)
        self.assertIn("[PyClassInformer] possible constructor/destructor of Dog (Dog: Animal)",
                      self.func_comments())
        self.assertIn("[PyClassInformer] vftable of Dog (possible constructor/destructor; "
                      "Dog: Animal)", self.comments())
        self.assertIn("[PyClassInformer] vftable of Dog (2 virtual methods; Dog: Animal)",
                      self.comments())

    def test_locator_comment_lists_the_hierarchy(self):
        self.ann.annotate(self.result)
        self.assertIn("[PyClassInformer] complete object locator of Dog "
                      "(offset 0x0, hierarchy: Dog, Animal)", self.comments())
        # a class without base classes has no hierarchy part
        self.assertIn("[PyClassInformer] complete object locator of Animal (offset 0x0)",
                      self.comments())

    def test_comments_have_no_nested_parentheses(self):
        self.ann.annotate(self.result)
        for text in self.comments() + self.func_comments():
            self.assertNotIn("((", text)
            self.assertEqual(text.count("("), text.count(")"), text)

    def test_rtti_structures_are_documented(self):
        self.ann.annotate(self.result)
        import pyclassinformer.ida_compat as ida_compat
        for name, text in self.ann.TYPE_COMMENTS:
            tif = ida_compat.get_named_tinfo(name)
            self.assertIsNotNone(tif, name)
            cmt = tif.get_type_cmt()
            self.assertTrue(cmt.startswith(self.ann.PREFIX), cmt)
            self.assertIn(text[:20], cmt)

    def test_plural(self):
        self.assertEqual(self.ann._plural(1, "base class", "base classes"), "1 base class")
        self.assertEqual(self.ann._plural(2, "base class", "base classes"), "2 base classes")
        self.assertEqual(self.ann._plural(2, "virtual method"), "2 virtual methods")


class TestMultipleInheritance(AnnotationBase):
    """The inheritance information of the multiple inheritance fixture."""

    def setUp(self):
        self.img, self.expected = harness.build(harness.MI_CLASSES, x64=True)
        self.result = harness.quiet(harness.parse, self.img)
        import image
        self.db = image.IMAGE
        import pyclassinformer.pci_annotate as pci_annotate
        self.ann = pci_annotate

    def texts(self):
        return list(self.db.cmts.values()) + list(self.db.func_cmts.values())

    def test_all_bases_are_listed(self):
        self.ann.annotate(self.result)
        self.assertIn("[PyClassInformer] virtual method of Derived (Derived: Base1, Base2)",
                      self.texts())

    def test_base_subobject_vftable_is_marked(self):
        self.ann.annotate(self.result)
        texts = self.texts()
        marked = [t for t in texts if "subobject: Base2 at +0x8" in t]
        self.assertTrue(marked, texts)
        for text in marked:
            self.assertIn("Derived: Base1, Base2", text)
        # the vftable at offset 0 is not marked
        self.assertIn("[PyClassInformer] vftable of Derived (2 virtual methods; "
                      "Derived: Base1, Base2)", texts)

    def test_no_hierarchy_for_classes_without_bases(self):
        self.ann.annotate(self.result)
        self.assertIn("[PyClassInformer] virtual method of Base1", self.texts())
        self.assertIn("[PyClassInformer] vftable of Base1 (1 virtual method)", self.texts())

    def test_locator_comment_has_the_flags(self):
        self.ann.annotate(self.result)
        self.assertIn("[PyClassInformer] complete object locator of Derived "
                      "(offset 0x0, flags: MULTINH, hierarchy: Derived, Base1, Base2)",
                      self.texts())
        # single inheritance: no flags to report
        self.assertIn("[PyClassInformer] complete object locator of Base1 (offset 0x0)",
                      self.texts())

    def test_the_rtti_structures_are_documented(self):
        """CHD/BCA/BCD comments: the RTTI folder items explain themselves."""
        self.ann.annotate(self.result)
        texts = self.texts()
        derived = [col for col in self.result.values() if col.name == "Derived"][0]
        self.assertIn("[PyClassInformer] class hierarchy descriptor of Derived "
                      "(3 hierarchy entries, BCA {:#x}, flags: MULTINH)".format(
                          derived.bcaea), texts)
        self.assertIn("[PyClassInformer] base class array of Derived: "
                      "Derived, Base1, Base2", texts)
        # the BCD of a base class carries its position (mdisp is the offset)
        self.assertIn("[PyClassInformer] base class Base2 of Derived "
                      "(mdisp 8, pdisp -1, vdisp 0)", texts)
        # the entry of the class itself carries the number of its contained bases
        self.assertIn("[PyClassInformer] class hierarchy entry of Derived "
                      "(mdisp 0, pdisp -1, vdisp 0, 2 contained)", texts)
        # Base1 has no base classes of its own
        base1 = [col for col in self.result.values() if col.name == "Base1"][0]
        self.assertIn("[PyClassInformer] class hierarchy descriptor of Base1 "
                      "(1 hierarchy entry, BCA {:#x})".format(base1.bcaea), texts)

    def test_slot_comments_distinguish_the_vftables(self):
        """Both vftables of Derived must not produce identical slot comments."""
        self.ann.annotate(self.result)
        texts = self.texts()
        self.assertIn("[PyClassInformer] Derived vtable slot 0: Derived::a1", texts)
        self.assertIn("[PyClassInformer] Derived vtable (+0x8) slot 0: Derived::b1", texts)

    def test_hierarchy_helpers(self):
        derived = [col for col in self.result.values() if col.name == "Derived"]
        self.assertEqual(self.ann.hierarchy_names(derived[0]),
                         ["Derived", "Base1", "Base2"])
        texts = {self.ann.hierarchy_text(col) for col in derived}
        self.assertEqual(texts, {"Derived: Base1, Base2"})
        subobjects = {self.ann.subobject_name(col) for col in derived}
        self.assertEqual(subobjects, {"", "Base2 at +0x8"})


class TestADiamond(AnnotationBase):
    """A subobject whose base class sits at the same offset as the subobject.

    ``D : L, R`` where both ``L`` and ``R`` derive from ``Top`` -- a diamond of
    non-virtual inheritance (``harness.DIAMOND_CLASSES``).  ``D`` has a vftable
    per subobject: the one at 0 belongs to ``L`` and the one at +0x8 to ``R``,
    and ``Top``'s subobject sits *inside* ``R`` at +0x8 too.  So the path of the
    second vftable is ``D -> R -> Top`` and its last entry is ``Top``, which is
    what the comment named it after -- while the dump, the Hierarchy column, the
    CSV's ``Owner``, the JSON's ``owner`` and the tree's row (``vtable__D for R
    (+0x8)``) all gave the vftable to ``R`` (round 274).
    """

    classes = harness.DIAMOND_CLASSES

    def texts(self):
        return self.comments() + self.func_comments()

    def test_the_vftable_of_a_subobject_names_the_base_that_owns_it(self):
        self.ann.annotate(self.result)
        texts = self.texts()
        self.assertIn("[PyClassInformer] vftable of D (1 virtual method; "
                      "D: L, Top, R; subobject: R at +0x8)", texts)
        # ``Top`` is at +0x8 as well, but the vftable there is the subobject's
        # own, and the subobject is ``R``
        for text in texts:
            self.assertNotIn("subobject: Top at +0x8", text)

    def test_the_primary_vftable_is_not_a_subobject(self):
        self.ann.annotate(self.result)
        self.assertIn("[PyClassInformer] vftable of D (2 virtual methods; "
                      "D: L, Top, R)", self.texts())

    def test_both_branches_of_the_diamond_are_documented(self):
        """The two ``Top`` subobjects are two entries of the array, at two offsets."""
        self.ann.annotate(self.result)
        texts = self.texts()
        self.assertIn("[PyClassInformer] base class Top of D (mdisp 0, pdisp -1, "
                      "vdisp 0)", texts)
        self.assertIn("[PyClassInformer] base class Top of D (mdisp 8, pdisp -1, "
                      "vdisp 0)", texts)

    def test_the_comment_keeps_the_names_once(self):
        """``D: L, Top, R``: the array holds ``Top`` twice and the comment once."""
        d = [col for col in self.result.values() if col.name == "D"][0]
        self.assertEqual([bcd.name for bcd in d.bases],
                         ["D", "L", "Top", "R", "Top"])
        self.assertEqual(self.ann.hierarchy_names(d), ["D", "L", "Top", "R"])
        self.assertEqual(self.ann.hierarchy_text(d), "D: L, Top, R")


class TestAVirtualBase(AnnotationBase):
    """A class with two virtual bases, and no offset to tell them apart by.

    ``D : virtual V1, virtual V2`` (``harness.VI_CLASSES``): MSVC writes
    ``mdisp 0`` for a virtual base and keeps its displacement in the vbtable,
    so ``D``'s array cannot say which of its three vftables is which.  Until
    round 275 the comment, like every other surface, gave the second base's
    vftable to the first one -- ``subobject: V1 at +0x18`` -- and named ``V1``
    alone in the class's hierarchy.
    """

    classes = harness.VI_CLASSES

    def texts(self):
        return self.comments() + self.func_comments()

    def test_each_subobject_names_the_base_that_owns_it(self):
        self.ann.annotate(self.result)
        texts = self.texts()
        self.assertIn("[PyClassInformer] vftable of D (1 virtual method; "
                      "D: V1, V2; subobject: V1 at +0x10)", texts)
        self.assertIn("[PyClassInformer] vftable of D (1 virtual method; "
                      "D: V1, V2; subobject: V2 at +0x18)", texts)
        # ``M``'s virtual base *is* at +0x18; ``D``'s is not
        for text in [t for t in texts if "vftable of D" in t]:
            self.assertNotIn("subobject: V1 at +0x18", text)

    def test_the_class_comment_lists_both_virtual_bases(self):
        self.ann.annotate(self.result)
        self.assertIn("[PyClassInformer] vftable of D (2 virtual methods; "
                      "D: V1, V2)", self.texts())

    def test_the_two_hops_are_documented_with_their_slot(self):
        """``pdisp`` is the vbptr, ``vdisp`` the slot in the vbtable."""
        self.ann.annotate(self.result)
        texts = self.texts()
        self.assertIn("[PyClassInformer] base class V1 of D (mdisp 0, pdisp 8, "
                      "vdisp 0)", texts)
        self.assertIn("[PyClassInformer] base class V2 of D (mdisp 0, pdisp 8, "
                      "vdisp 4)", texts)

    def test_a_plain_base_beside_a_virtual_one_keeps_its_own_offset(self):
        self.ann.annotate(self.result)
        texts = self.texts()
        self.assertIn("[PyClassInformer] vftable of M (1 virtual method; "
                      "M: B1, V1; subobject: B1 at +0x10)", texts)
        self.assertIn("[PyClassInformer] vftable of M (1 virtual method; "
                      "M: B1, V1; subobject: V1 at +0x18)", texts)


class TestABaseClassInsideAVirtualBase(AnnotationBase):
    """``V2 : P`` in ``D : virtual V1, virtual V2``: the base *inside* the base.

    The path of the second vftable is ``D -> V2 -> P``, and ``P`` -- a plain
    entry whose ``mdisp`` is ``V2``'s offset, the only place that offset appears
    in the array -- is the last entry of it.  The comment named the vftable
    after ``P`` (round 276, by the shallowest-entry rule of round 274) while the
    dump, the Hierarchy column, the CSV's ``Owner``, the JSON's ``owner`` and
    the tree's row give it to ``V2``, whose subobject starts there.
    """

    classes = harness.VI_INNER_CLASSES

    def texts(self):
        return self.comments() + self.func_comments()

    def test_the_comment_names_the_virtual_base_and_not_the_base_inside_it(self):
        self.ann.annotate(self.result)
        texts = self.texts()
        self.assertIn("[PyClassInformer] vftable of D (1 virtual method; "
                      "D: V1, V2, P; subobject: V1 at +0x10)", texts)
        self.assertIn("[PyClassInformer] vftable of D (1 virtual method; "
                      "D: V1, V2, P; subobject: V2 at +0x18)", texts)
        for text in texts:
            self.assertNotIn("subobject: P at +0x18", text)

    def test_the_virtual_base_is_one_hop_of_the_path(self):
        self.ann.annotate(self.result)
        self.assertIn("[PyClassInformer] base class V2 of D (mdisp 0, pdisp 8, "
                      "vdisp 4, 1 contained)", self.texts())
        # ``P`` is a plain entry, and the array does state *its* offset
        self.assertIn("[PyClassInformer] base class P of D (mdisp 24, pdisp -1, "
                      "vdisp 0)", self.texts())


def both_subobject_vftables(img):
    """Make a many-inheritance constructor reference both of its vftables.

    The constructor of a class with two bases stores the vftable pointer of each
    subobject, so one function references both vftables -- and it is that
    reference that makes a function a "possible constructor/destructor" here.
    :func:`tests.fakepe.RTTIImage.build` gives every vftable its own constructor,
    so the two references have to be added for the primary one to have both.
    """
    derived = [info for info in img.expected["vftables"].values()
               if info["class"] == "Derived"]
    primary = [info for info in derived if not info["offset"]][0]
    second = [info for info in derived if info["offset"]][0]
    img.img.add_xref(primary["ctor"], second["col_ptr"], 1)


#: ``Derived: Base1, Base2`` whose second vftable holds its first method too: one
#: implementation, two subobjects -- what a compiler emits for a method both
#: subobjects share.
MI_SHARED_SLOT = [
    {"name": "Base1", "bases": [], "vftables": [{"offset": 0, "methods": ["Base1::a"]}]},
    {"name": "Base2", "bases": [], "vftables": [{"offset": 0, "methods": ["Base2::b"]}]},
    {"name": "Derived", "bases": ["Base1", "Base2"], "chd_flags": 1, "vftables": [
        {"offset": 0, "methods": ["Derived::a1", "Derived::x"]},
        {"offset": 8, "methods": ["Derived::a1"]}]},
]


class TestOneRolePerClass(AnnotationBase):
    """A function that belongs to one class twice is named once.

    A role is a class, not a subobject.  ``_note()`` puts "subobject: Base2 at
    +0x8" after the hierarchy so that the *vftables* of a many-inheritance class
    can be told apart, and that note was also written into every function that
    is a slot of such a vftable.  Two shapes then named one class twice: one
    function in both subobjects ("virtual method of Derived (...); virtual
    method of Derived (...; subobject: Base2 at +0x8)"), and one constructor
    that stores both vftable pointers, which references both vftables.  The
    second line says nothing the first did not, and ``MAX_ROLES`` counts those
    lines: three subobjects filled the comment with one class and pushed a class
    it had room for into "and N more" (round 267).
    """

    classes = MI_SHARED_SLOT
    extra_setup = staticmethod(both_subobject_vftables)

    def derived(self):
        return [col for col in self.result.values() if col.name == "Derived"]

    def test_a_function_in_two_subobjects_is_named_once(self):
        self.ann.annotate(self.result)
        primary = [col for col in self.derived() if not col.offset][0]
        second = [col for col in self.derived() if col.offset][0]
        self.assertEqual(primary.vfeas[0], second.vfeas[0])
        self.assertEqual(self.func_cmts[(primary.vfeas[0], False)],
                         "[PyClassInformer] virtual method of Derived "
                         "(Derived: Base1, Base2)")

    def test_one_constructor_of_both_vftables_is_named_once(self):
        self.ann.annotate(self.result)
        primary = [col for col in self.derived() if not col.offset][0]
        self.assertEqual(self.func_cmts[(primary.refeas[0], False)],
                         "[PyClassInformer] possible constructor/destructor of "
                         "Derived (Derived: Base1, Base2)")

    def test_the_vftables_still_say_which_subobject(self):
        """The note belongs to the vftable, and the vftable still has it."""
        self.ann.annotate(self.result)
        texts = self.comments()
        self.assertIn("[PyClassInformer] vftable of Derived (1 virtual method; "
                      "Derived: Base1, Base2; subobject: Base2 at +0x8)", texts)
        self.assertIn("[PyClassInformer] vftable of Derived (2 virtual methods; "
                      "Derived: Base1, Base2)", texts)
        # ...and the slot says which vftable it is a slot of
        self.assertIn("[PyClassInformer] Derived vtable (+0x8) slot 0: Derived::a1",
                      texts)
        self.assertIn("[PyClassInformer] Derived vtable slot 0: Derived::a1", texts)

    def test_the_subobject_note_does_not_spend_the_role_budget(self):
        """Three classes are three names, even when one owns two subobjects."""
        classes = self.classes + [
            {"name": "C1", "bases": [], "vftables": [
                {"offset": 0, "methods": ["Derived::a1", "C1::g"]}]},
            {"name": "C2", "bases": [], "vftables": [
                {"offset": 0, "methods": ["Derived::a1", "C2::g"]}]}]
        img, _expected = harness.build(classes, x64=True,
                                       extra_setup=self.extra_setup)
        result = harness.quiet(harness.parse, img)
        self.ann.annotate(result)
        import image
        primary = [col for col in result.values()
                   if col.name == "Derived" and not col.offset][0]
        self.assertEqual(image.IMAGE.func_cmts[(primary.vfeas[0], False)],
                         "[PyClassInformer] virtual method of Derived "
                         "(Derived: Base1, Base2); virtual method of C1; "
                         "virtual method of C2")
        self.assertEqual(self.ann.MAX_ROLES, 3)


class TestCommentContent(AnnotationBase):
    """What the comments say about the structures, field by field."""

    def test_the_type_descriptor_comment_carries_the_mangled_name(self):
        """The mangled name is the only content of a type descriptor, and the
        only handle on a class IDA could not demangle."""
        self.ann.annotate(self.result)
        dog = [col for col in self.result.values() if col.name == "Dog"][0]
        self.assertEqual(self.cmts.get((dog.tdea, False)),
                         "[PyClassInformer] type descriptor of Dog (.?AVDog@@)")

    def test_the_type_descriptor_comment_without_a_mangled_name(self):
        dog = [col for col in self.result.values() if col.name == "Dog"][0]
        dog.td.mangled = ""
        self.ann.annotate(self.result, funcs=False, slots=False, types=False)
        self.assertEqual(self.cmts.get((dog.tdea, False)),
                         "[PyClassInformer] type descriptor of Dog")

    def test_an_undemanglable_class_is_named_once(self):
        """With no demangler the class name is the mangled name: printing both
        would repeat the same string."""
        classes = [{"name": "?$vector@H@std", "bases": [], "vftables": [
            {"offset": 0, "methods": ["vec::f"]}]}]
        img, _ = harness.build(classes, x64=True)
        result = harness.quiet(harness.parse, img)
        self.ann.annotate(result, funcs=False, slots=False, types=False)
        import image
        col = list(result.values())[0]
        self.assertEqual(col.name, ".?AV?$vector@H@std@@")
        self.assertEqual(image.IMAGE.cmts.get((col.tdea, False)),
                         "[PyClassInformer] type descriptor of .?AV?$vector@H@std@@")

    def test_the_locator_comment_names_the_deviating_fields(self):
        """`cdOffset` and a self pointer that is not the locator are unusual:
        when they are, the comment says so."""
        dog = [col for col in self.result.values() if col.name == "Dog"][0]
        dog.cdOffset = 0x20
        dog.selfea = dog.ea + 0x40
        self.ann.annotate(self.result, funcs=False, slots=False, types=False)
        text = self.cmts.get((dog.ea, False), "")
        self.assertIn("offset 0x0", text)
        self.assertIn("cdOffset 0x20", text)
        self.assertIn("self {:#x}".format(dog.ea + 0x40), text)

    def test_a_normal_locator_comment_stays_short(self):
        self.ann.annotate(self.result, funcs=False, slots=False, types=False)
        dog = [col for col in self.result.values() if col.name == "Dog"][0]
        text = self.cmts.get((dog.ea, False), "")
        self.assertNotIn("signature", text)     # 1 on x64
        self.assertNotIn("cdOffset", text)      # 0
        self.assertNotIn("self", text)          # points at the locator

    def test_a_base_class_comment_names_unusual_attributes(self):
        """HASPCHD is on every entry; another bit is news."""
        self.ann.annotate(self.result, funcs=False, slots=False, types=False)
        dog = [col for col in self.result.values() if col.name == "Dog"][0]
        base = [bcd for bcd in dog.bases if bcd.name != "Dog"][0]
        self.assertNotIn("attributes", self.cmts.get((base.ea, False), ""))
        # now the same descriptor with an extra bit
        del self.cmts[(base.ea, False)]
        base.attributes = 0x42                    # HASPCHD | AMBIGUOUS
        base.flag_names = "AMBIGUOUS|HASPCHD"
        self.ann.annotate(self.result, funcs=False, slots=False, types=False)
        # HASPCHD is implied, only the bit that says something is named
        self.assertEqual(self.cmts.get((base.ea, False)),
                         "[PyClassInformer] base class {} of Dog "
                         "(mdisp {}, pdisp {}, vdisp {}, attributes AMBIGUOUS)".format(
                             base.name, base.mdisp, base.pdisp, base.vdisp))

    def test_a_base_class_comment_names_a_chd_of_another_class(self):
        """A base class descriptor normally points at the CHD of its own class."""
        self.ann.annotate(self.result, funcs=False, slots=False, types=False)
        dog = [col for col in self.result.values() if col.name == "Dog"][0]
        base = [bcd for bcd in dog.bases if bcd.name != "Dog"][0]
        base.chdea = dog.chdea + 0x100
        self.ann.annotate(self.result, funcs=False, slots=False, types=False)
        self.assertIn("CHD {:#x}".format(dog.chdea + 0x100),
                      self.cmts.get((base.ea, False), ""))


class TestReferenceComments(AnnotationBase):
    """A reference to a vftable is not always a constructor."""

    def test_a_reference_from_code_is_a_constructor_candidate(self):
        self.ann.annotate(self.result, funcs=False, slots=False, types=False)
        dog = [col for col in self.result.values() if col.name == "Dog"][0]
        ctor = dog.refeas[0]
        self.assertEqual(self.cmts.get((ctor, False)),
                         "[PyClassInformer] vftable of Dog (possible constructor/destructor; "
                         "Dog: Animal)")

    def test_a_reference_from_data_is_a_stored_pointer(self):
        """A static object or a table holds the vftable address; nothing is
        constructed there."""
        dog = [col for col in self.result.values() if col.name == "Dog"][0]
        data_ea = self.img.imagebase + 0x9000      # data, not inside a function
        dog.refaddrs.append(data_ea)
        self.ann.annotate(self.result, funcs=False, slots=False, types=False)
        self.assertEqual(self.cmts.get((data_ea, False)),
                         "[PyClassInformer] pointer to the vftable of Dog (Dog: Animal)")

    def test_a_reference_never_replaces_the_description_of_a_structure(self):
        dog = [col for col in self.result.values() if col.name == "Dog"][0]
        dog.refaddrs.append(dog.tdea)              # a pointer to the TD
        self.ann.annotate(self.result, funcs=False, slots=False, types=False)
        self.assertEqual(self.cmts.get((dog.tdea, False)),
                         "[PyClassInformer] type descriptor of Dog (.?AVDog@@)")

    def test_in_a_function_tells_code_from_data(self):
        dog = [col for col in self.result.values() if col.name == "Dog"][0]
        self.assertTrue(self.ann.in_a_function(dog.refeas[0]))
        self.assertFalse(self.ann.in_a_function(self.img.imagebase + 0x9000))


class TestCounters(AnnotationBase):
    """The one line the run prints: what was written, and nothing else."""

    def test_a_first_run_names_the_comments_it_wrote(self):
        counters = self.ann.annotate(self.result)
        text = self.ann.format_counters(counters)
        self.assertTrue(text.startswith("added "), text)
        for key, label in (("comments", "data comments"),
                           ("func_comments", "function comments"),
                           ("type_comments", "type comments")):
            self.assertIn("{} {}".format(counters[key], label), text)
        self.assertNotIn("left untouched", text)   # nothing was skipped

    def test_a_second_run_says_nothing(self):
        self.ann.annotate(self.result)
        self.assertEqual(self.ann.format_counters(self.ann.annotate(self.result)), "")

    def test_the_comments_left_alone_are_counted(self):
        """A run that skipped an existing comment says so, in the singular."""
        text = self.ann.format_counters({"comments": 3, "skipped": 1})
        self.assertEqual(text, "added 3 data comments; 1 existing comment left untouched")
        text = self.ann.format_counters({"comments": 3, "skipped": 2})
        self.assertEqual(text, "added 3 data comments; 2 existing comments left untouched")

    def test_a_zero_part_is_not_named(self):
        text = self.ann.format_counters({"comments": 0, "func_comments": 4})
        self.assertEqual(text, "added 4 function comments")


class TestACommentThatCouldNotBeWritten(AnnotationBase):
    """A refused write is counted and said (round 52).

    ``annotate()`` returns counters and the run prints them.  A write that
    raised used to leave the counters alone, so the line said "added 18 data
    comments" and the comment that was not written looked like one that was
    never needed.
    """

    def annotate_with(self, patch, undo):
        """Run annotate() with one SDK function patched, then undo it."""
        patch()
        try:
            return harness.capture_stdout(self.ann.annotate, self.result)
        finally:
            undo()

    def test_a_data_comment_that_ida_refuses_is_counted(self):
        import ida_bytes
        saved = ida_bytes.set_cmt

        def boom(*args):
            raise ValueError("read only database")

        def patch():
            ida_bytes.set_cmt = boom

        def undo():
            ida_bytes.set_cmt = saved

        counters, out = self.annotate_with(patch, undo)
        self.assertGreater(counters["comments_failed"], 0)
        self.assertNotIn("comments", counters)
        # one warning, not one per comment
        self.assertEqual(out.count("could not be written"), 1)
        self.assertIn("(ValueError: read only database)", out)
        text = self.ann.format_counters(counters)
        self.assertIn("{} comments could not be written".format(
            counters["comments_failed"]), text)
        # the kinds that did write are still named
        self.assertIn("function comments", text)
        self.assertNotIn("data comments", text)

    def test_the_warning_names_the_address_of_the_first_one(self):
        import ida_bytes
        saved = ida_bytes.set_cmt
        slots = []

        def boom(ea, text, rptble):
            slots.append(ea)
            raise ValueError("no")

        ida_bytes.set_cmt = boom
        try:
            counters, out = harness.capture_stdout(self.ann.annotate, self.result)
        finally:
            ida_bytes.set_cmt = saved
        self.assertIn("the comment at {:#x} could not be written".format(slots[0]), out)
        self.assertEqual(counters["comments_failed"], len(slots))

    def test_a_data_comment_ida_answers_false_to_is_not_counted(self):
        """A refusal is an answer, not an exception: ``bytes.hpp:2283``.

        ``set_cmt(ea, comm, rptble)`` is "``\\return`` success" (:2283, the
        declaration is :2285), so a False is a comment the database did not
        write.  The run used to count it anyway -- "1 data comment" about a
        place that has none (round 87).
        """
        import ida_bytes
        saved = ida_bytes.set_cmt
        ida_bytes.set_cmt = lambda ea, text, rptble: False
        try:
            counters, out = harness.capture_stdout(self.ann.annotate, self.result)
        finally:
            ida_bytes.set_cmt = saved
        self.assertGreater(counters["comments_failed"], 0)
        self.assertNotIn("comments", counters)
        self.assertIn("the database refused it (set_cmt answered False)", out)
        self.assertIn("could not be written", self.ann.format_counters(counters))
        # ... and the function itself answers the database's answer
        ida_bytes.set_cmt = lambda ea, text, rptble: False
        try:
            self.assertFalse(self.ann.set_code_comment(
                sorted(self.result)[0], "a note", {}))
        finally:
            ida_bytes.set_cmt = saved

    def test_a_function_comment_ida_answers_false_to_is_not_counted(self):
        """``set_func_cmt_ea()`` answers success too: ``funcs.hpp:966``, decl :968."""
        import pyclassinformer.ida_compat as ida_compat
        saved = ida_compat.set_func_comment
        ida_compat.set_func_comment = lambda ea, text, rptble: False
        try:
            counters, out = harness.capture_stdout(self.ann.annotate, self.result)
        finally:
            ida_compat.set_func_comment = saved
        self.assertGreater(counters["func_comments_failed"], 0)
        self.assertNotIn("func_comments", counters)
        self.assertIn("the database refused it (set_func_cmt answered False)", out)
        self.assertIn("could not be written", self.ann.format_counters(counters))

    def test_a_comment_is_not_written_over_what_cannot_be_read(self):
        """An unreadable existing comment may be the analyst's: leave it."""
        import ida_bytes
        saved_get, saved_set = ida_bytes.get_cmt, ida_bytes.set_cmt
        written = []

        def unreadable(ea, rptble):
            raise ValueError("no comment API")

        ida_bytes.get_cmt = unreadable
        ida_bytes.set_cmt = lambda ea, text, rptble: written.append(ea)
        try:
            counters, out = harness.capture_stdout(self.ann.annotate, self.result)
        finally:
            ida_bytes.get_cmt, ida_bytes.set_cmt = saved_get, saved_set
        self.assertEqual(written, [])
        self.assertGreater(counters["comments_failed"], 0)
        self.assertIn("the existing comment could not be read", out)

    def test_a_function_comment_that_ida_refuses_is_counted(self):
        import ida_funcs
        saved = ida_funcs.set_func_cmt

        def boom(func, cmt, rptble):
            raise ValueError("no")

        ida_funcs.set_func_cmt = boom
        try:
            counters, out = harness.capture_stdout(self.ann.annotate, self.result)
        finally:
            ida_funcs.set_func_cmt = saved
        self.assertGreater(counters["func_comments_failed"], 0)
        self.assertIn("function comment of 0x", out)
        self.assertIn("function comments", self.ann.format_counters(
            {"func_comments": 4, "func_comments_failed": counters[
                "func_comments_failed"]}))

    def test_a_type_comment_that_cannot_be_saved_is_counted(self):
        import pyclassinformer.ida_compat as ida_compat
        saved = ida_compat.save_type
        ida_compat.save_type = lambda tif, name: False
        try:
            counters, out = harness.capture_stdout(self.ann.annotate, self.result)
        finally:
            ida_compat.save_type = saved
        self.assertGreater(counters["type_comments_failed"], 0)
        self.assertIn("the type could not be saved (save_type)", out)
        self.assertIn("could not be written", self.ann.format_counters(counters))

    def test_a_type_that_is_not_there_is_said(self):
        """No type, no comment -- and the run must not count one it never made."""
        import pyclassinformer.ida_compat as ida_compat
        saved = ida_compat.get_named_tinfo
        ida_compat.get_named_tinfo = lambda name: None
        try:
            counters, out = harness.capture_stdout(self.ann.annotate, self.result)
        finally:
            ida_compat.get_named_tinfo = saved
        self.assertEqual(counters["type_comments_failed"], 5)
        self.assertIn("the type is not in the database", out)
        # only the first of the five, like the other kinds
        self.assertIn("the type comment of RTTITypeDescriptor", out)
        self.assertNotIn("type_comments", counters)

    def test_each_kind_is_named_once(self):
        """A broken database must not print one warning per comment."""
        import ida_bytes
        import ida_funcs
        saved_cmt, saved_func = ida_bytes.set_cmt, ida_funcs.set_func_cmt

        def boom(*args):
            raise ValueError("no")

        ida_bytes.set_cmt = boom
        ida_funcs.set_func_cmt = boom
        try:
            counters, out = harness.capture_stdout(self.ann.annotate, self.result)
        finally:
            ida_bytes.set_cmt, ida_funcs.set_func_cmt = saved_cmt, saved_func
        self.assertEqual(out.count("the comment at 0x"), 1)
        self.assertEqual(out.count("function comment of 0x"), 1)
        self.assertGreater(counters["comments_failed"], 1)
        self.assertGreater(counters["func_comments_failed"], 1)


class TestTheCounterLineSaysWhatFailed(unittest.TestCase):
    """The line itself: added, left untouched, not written."""

    def setUp(self):
        import pyclassinformer.pci_annotate as pci_annotate
        self.ann = pci_annotate

    def test_all_three_parts_in_one_line(self):
        text = self.ann.format_counters({"comments": 3, "skipped": 1,
                                         "comments_failed": 2})
        self.assertEqual(text, "added 3 data comments; 1 existing comment left "
                               "untouched; 2 comments could not be written")

    def test_the_singular(self):
        self.assertEqual(self.ann.format_counters({"comments_failed": 1}),
                         "1 comment could not be written")

    def test_a_run_that_wrote_nothing_does_not_read_like_a_run_with_nothing_to_do(self):
        self.assertEqual(self.ann.format_counters({"comments_failed": 2}),
                         "2 comments could not be written")
        # ... while a run with nothing to do still says nothing at all
        self.assertEqual(self.ann.format_counters({"comments": 0}), "")

    def test_the_three_kinds_add_up(self):
        text = self.ann.format_counters({"comments_failed": 1,
                                         "func_comments_failed": 2,
                                         "type_comments_failed": 3})
        self.assertEqual(text, "6 comments could not be written")


class TestIdempotence(AnnotationBase):

    def test_running_twice_does_not_duplicate(self):
        self.ann.annotate(self.result)
        before = dict(self.cmts)
        n_func = len(self.func_cmts)
        counters = self.ann.annotate(self.result)
        self.assertEqual(self.cmts, before)
        self.assertEqual(len(self.func_cmts), n_func)
        self.assertEqual(sum(counters.values()), 0, counters)
        self.assertEqual(self.ann.format_counters(counters), "")
        self.assertEqual(len(set(self.comments())), len(before))

    def test_user_comments_are_never_overwritten(self):
        """A comment written by the analyst wins over ours."""
        import ida_bytes
        animal = [ea for ea, info in self.expected["vftables"].items()
                  if info["class"] == "Animal" and info["offset"] == 0][0]
        slot = animal + 8
        ida_bytes.set_cmt(slot, "my own note", False)
        counters = self.ann.annotate(self.result)
        self.assertEqual(self.cmts.get((slot, False)), "my own note")
        self.assertEqual(counters.get("skipped"), 1)
        # ...and our comment on the other slots is still there
        self.assertTrue(self.cmts.get((animal, False), "").startswith(self.ann.PREFIX))

    def test_user_function_comment_is_kept(self):
        import ida_funcs
        method = self.result[[ea for ea, col in self.result.items()
                              if col.name == "Animal"][0]].vfeas[0]
        ida_funcs.set_func_cmt(ida_funcs.get_func(method), "user comment", False)
        counters = self.ann.annotate(self.result)
        self.assertEqual(self.func_cmts.get((method, False)), "user comment")
        self.assertEqual(counters.get("skipped"), 1)

    def test_user_type_comment_is_kept(self):
        import pyclassinformer.ida_compat as ida_compat
        tif = ida_compat.get_named_tinfo("RTTITypeDescriptor")
        tif.set_type_cmt("mine")
        self.ann.annotate(self.result)
        self.assertEqual(tif.get_type_cmt(), "mine")
        tif.set_type_cmt("")


class TestTheFunctionCommentAPI(AnnotationBase):
    """``set_function_comment`` reads and writes through the documented pair.

    ``get_func_cmt``/``set_func_cmt`` take a ``func_t *`` and are
    ``IDA_DEPRECATED`` in 9.5 ("Use get_func_cmt_ea() for safer access",
    funcs.hpp:390/401); the annotator used them directly while ``pci_port``
    already preferred the address form.  Both go through
    ``ida_compat.get_func_comment``/``set_func_comment`` now.
    """

    def method(self):
        animal = [ea for ea, col in self.result.items() if col.name == "Animal"][0]
        return self.result[animal].vfeas[0]

    def test_the_address_form_is_used_when_the_ida_has_it(self):
        import ida_funcs
        called = []
        real_get = ida_funcs.get_func_cmt_ea
        real_set = ida_funcs.set_func_cmt_ea

        def get(ea, repeatable):
            called.append(("get", ea, repeatable))
            return real_get(ea, repeatable)

        def set_(ea, text, repeatable):
            called.append(("set", ea, repeatable))
            return real_set(ea, text, repeatable)

        ida_funcs.get_func_cmt_ea = get
        ida_funcs.set_func_cmt_ea = set_
        try:
            self.ann.annotate(self.result)
        finally:
            ida_funcs.get_func_cmt_ea = real_get
            ida_funcs.set_func_cmt_ea = real_set
        method = self.method()
        self.assertIn(("get", method, False), called)
        self.assertIn(("set", method, False), called)
        self.assertTrue(self.func_cmts.get((method, False), "").startswith(self.ann.PREFIX))

    def test_an_older_ida_still_gets_the_comment(self):
        import unittest.mock as mock
        import ida_funcs
        with mock.patch.object(ida_funcs, "get_func_cmt_ea", None), \
                mock.patch.object(ida_funcs, "set_func_cmt_ea", None):
            counters = self.ann.annotate(self.result)
        method = self.method()
        self.assertGreater(counters["func_comments"], 0)
        self.assertTrue(self.func_cmts.get((method, False), "").startswith(self.ann.PREFIX))

    def test_no_function_is_no_comment(self):
        import ida_funcs
        import pyclassinformer.ida_compat as ida_compat
        method = self.method()
        ida_funcs.del_func(method)
        self.assertEqual(ida_compat.get_func_comment(method, False), "")
        self.assertFalse(ida_compat.set_func_comment(method, "x", False))


class TestACommentThatCouldNotBePlaced(AnnotationBase):
    """The ways a comment is not written, each with the sentence it says.

    ``_failed`` counts the kind and names the reason once, and
    ``format_counters`` then says the run tried and did not land (round 87).
    Every one of these branches was unexecuted when round 157 covered the
    suite: the counter, the sentence and the ``False`` are what a caller has to
    go by, so each is asserted here rather than assumed.
    """

    def address(self):
        animal = [ea for ea, col in self.result.items() if col.name == "Animal"][0]
        return self.result[animal].vfeas[0]

    def test_a_function_that_cannot_be_looked_up_says_so(self):
        """``func_start()`` raises: no comment is written and the counter says it."""
        import pyclassinformer.ida_compat as ida_compat
        saved = ida_compat.func_start
        ida_compat.func_start = lambda ea: (_ for _ in ()).throw(ValueError("no funcs"))
        counters = {}
        try:
            answer, out = harness.capture_stdout(
                self.ann.set_func_comment, self.address(), "a note", counters)
        finally:
            ida_compat.func_start = saved
        self.assertFalse(answer)
        self.assertEqual(counters, {"func_comments_failed": 1})
        self.assertIn("the function could not be looked up, ValueError: no funcs", out)
        self.assertIn("function comment of {:#x} could not be written"
                      .format(self.address()), out)
        self.assertIn("1 comment could not be written",
                      self.ann.format_counters(counters))

    def test_an_address_that_is_not_in_a_function_says_so(self):
        """A comment belongs to a function; an address outside one has none."""
        counters = {}
        answer, out = harness.capture_stdout(
            self.ann.set_func_comment, 0x1000, "a note", counters)
        self.assertFalse(answer)
        self.assertEqual(counters, {"func_comments_failed": 1})
        self.assertIn("the address is not in a function", out)

    def test_a_comment_that_cannot_be_read_is_not_written(self):
        """The analyst's comment cannot be told from ours: leave the place alone."""
        import pyclassinformer.ida_compat as ida_compat
        saved_get, saved_set = ida_compat.get_func_comment, ida_compat.set_func_comment
        written = []
        ida_compat.get_func_comment = lambda ea, repeatable: (
            _ for _ in ()).throw(OSError("gone"))
        ida_compat.set_func_comment = lambda ea, text, repeatable: written.append(ea)
        counters = {}
        try:
            answer, out = harness.capture_stdout(
                self.ann.set_func_comment, self.address(), "a note", counters)
        finally:
            ida_compat.get_func_comment = saved_get
            ida_compat.set_func_comment = saved_set
        self.assertFalse(answer)
        self.assertEqual(written, [])
        self.assertEqual(counters, {"func_comments_failed": 1})
        self.assertIn("the existing comment could not be read, OSError: gone", out)

    def test_one_sentence_per_kind(self):
        """The warning is said once per kind, however many comments fail."""
        counters = {}
        first, out = harness.capture_stdout(
            self.ann.set_func_comment, 0x1000, "a note", counters)
        second, out_again = harness.capture_stdout(
            self.ann.set_func_comment, 0x2000, "a note", counters)
        self.assertFalse(first)
        self.assertFalse(second)
        self.assertEqual(counters, {"func_comments_failed": 2})
        self.assertIn("Warning", out)
        self.assertNotIn("Warning", out_again)


class TestATypeCommentThatCouldNotBeWritten(unittest.TestCase):
    """``set_type_comment`` has four ways to answer False, and four sentences.

    The type is asked for by name, so a database without the type, a type whose
    comment cannot be read, a type that refuses the comment and a type that
    cannot be saved are four different things an analyst may have to fix.
    """

    def setUp(self):
        import pyclassinformer.ida_compat as ida_compat
        import pyclassinformer.pci_annotate as pci_annotate
        self.compat = ida_compat
        self.ann = pci_annotate
        self.saved = ida_compat.get_named_tinfo, ida_compat.save_type
        self.addCleanup(self.restore)

    def restore(self):
        self.compat.get_named_tinfo, self.compat.save_type = self.saved

    def with_type(self, tif, saves=True):
        self.compat.get_named_tinfo = lambda name: tif
        self.compat.save_type = lambda tinfo, name: saves

    def test_a_type_the_database_does_not_have(self):
        self.compat.get_named_tinfo = lambda name: None
        counters = {}
        answer, out = harness.capture_stdout(
            self.ann.set_type_comment, "Dog", "a note", counters)
        self.assertFalse(answer)
        self.assertEqual(counters, {"type_comments_failed": 1})
        self.assertIn("the type is not in the database", out)

    def test_a_type_whose_comment_cannot_be_read(self):
        class Tif(object):
            def get_type_cmt(self):
                raise OSError("gone")

            def set_type_cmt(self, text):
                return 0

        self.with_type(Tif())
        counters = {}
        answer, out = harness.capture_stdout(
            self.ann.set_type_comment, "Dog", "a note", counters)
        self.assertFalse(answer)
        self.assertEqual(counters, {"type_comments_failed": 1})
        self.assertIn("the existing comment could not be read, OSError: gone", out)

    def test_a_type_that_refuses_the_comment(self):
        """``set_type_cmt()`` answers a ``terr_t``: anything but TERR_OK is no."""
        class Refused(object):
            def get_type_cmt(self):
                return ""

            def set_type_cmt(self, text):
                return 1

        self.with_type(Refused())
        counters = {}
        answer, out = harness.capture_stdout(
            self.ann.set_type_comment, "Dog", "a note", counters)
        self.assertFalse(answer)
        self.assertEqual(counters, {"type_comments_failed": 1})
        self.assertIn("the type refused it (set_type_cmt)", out)

    def test_a_save_that_raises_is_the_same_sentence_with_its_reason(self):
        """``save_type()`` answers a bool, but it can also raise -- and does."""
        class Tif(object):
            def get_type_cmt(self):
                return ""

            def set_type_cmt(self, text):
                return 0

        self.compat.get_named_tinfo = lambda name: Tif()
        self.compat.save_type = lambda tinfo, name: (
            _ for _ in ()).throw(RuntimeError("no write access"))
        counters = {}
        answer, out = harness.capture_stdout(
            self.ann.set_type_comment, "Dog", "a note", counters)
        self.assertFalse(answer)
        self.assertEqual(counters, {"type_comments_failed": 1})
        self.assertIn("(RuntimeError: no write access)", out)

    def test_a_type_that_cannot_be_saved(self):
        """``set_type_cmt()`` changes the type in memory; the save may fail."""
        class Tif(object):
            def get_type_cmt(self):
                return ""

            def set_type_cmt(self, text):
                return 0

        self.with_type(Tif(), saves=False)
        counters = {}
        answer, out = harness.capture_stdout(
            self.ann.set_type_comment, "Dog", "a note", counters)
        self.assertFalse(answer)
        self.assertEqual(counters, {"type_comments_failed": 1})
        self.assertIn("the type could not be saved (save_type)", out)

    def test_the_terr_t_is_read_as_success_zero(self):
        """The same type with TERR_OK is written and counted."""
        class Tif(object):
            def __init__(self):
                self.cmt = ""

            def get_type_cmt(self):
                return self.cmt

            def set_type_cmt(self, text):
                self.cmt = text
                return 0

        tif = Tif()
        self.with_type(tif)
        counters = {}
        answer = self.ann.set_type_comment("Dog", "a note", counters)
        self.assertTrue(answer)
        self.assertEqual(counters, {"type_comments": 1})
        self.assertTrue(tif.cmt.startswith(self.ann.PREFIX))


class TestTheNamesItCouldNotRead(unittest.TestCase):
    """A damaged descriptor must not cost the class the name it does have.

    ``col.bases`` (the base class array of the hierarchy descriptor) and
    ``col.get_paths_by_offset()`` both read the file; either can raise, and the
    fallback is the class's own name -- not an empty string, which would make
    the annotation say nothing at all (round 157).
    """

    def test_a_class_whose_base_array_raises_keeps_its_own_name(self):
        import pyclassinformer.pci_annotate as pci_annotate

        class NoBases(object):
            name = "Dog"

            @property
            def bases(self):
                raise OSError("no array")

        self.assertEqual(pci_annotate.hierarchy_names(NoBases()), ["Dog"])

    def test_a_subobject_whose_paths_raise_is_named_and_offset(self):
        import pyclassinformer.pci_annotate as pci_annotate

        class NoPaths(object):
            name = "Base2"
            offset = 8

            def get_paths_by_offset(self):
                raise OSError("no paths")

        self.assertEqual(pci_annotate.subobject_name(NoPaths()), "Base2 at +0x8")

    def test_a_subobject_whose_paths_are_empty_is_still_named_and_offset(self):
        """No path at all is not a raise: the offset still says it is a subobject.

        ``subobject_name()`` uses the last name of a path when there is one
        (``pci_annotate.py:169``) and falls back to the class's own name when
        the walk answers nothing; the three tests around this one raise, answer
        at offset zero, or find a path, so the empty answer had never happened
        (round 265 measured it).  A locator that mapped but whose paths the
        parser could not build answers exactly this.
        """
        import pyclassinformer.pci_annotate as pci_annotate

        class NoPath(object):
            name = "Base2"
            offset = 8

            def get_paths_by_offset(self):
                return []

        self.assertEqual(pci_annotate.subobject_name(NoPath()), "Base2 at +0x8")

    def test_a_path_that_names_no_subobject_falls_back_to_its_last_entry(self):
        """A damaged path can hold no entry at the vftable's offset.

        ``_subobject_owner()`` answers the shallowest entry whose ``mdisp`` is
        the offset; when the array was damaged enough that no entry names it,
        the deepest name of the path is still a base class of the class, and
        that is the answer -- the shape that had never happened (round 274).
        """
        import types
        import pyclassinformer.pci_annotate as pci_annotate

        class Damaged(object):
            name = "Derived"
            offset = 8

            def get_paths_by_offset(self):
                return [[types.SimpleNamespace(name="Derived", mdisp=0),
                         types.SimpleNamespace(name="Base2", mdisp=4)]]

        self.assertEqual(pci_annotate.subobject_name(Damaged()), "Base2 at +0x8")

    def test_a_vftable_at_offset_zero_is_not_a_subobject(self):
        import pyclassinformer.pci_annotate as pci_annotate

        class Main(object):
            name = "Dog"
            offset = 0

        self.assertEqual(pci_annotate.subobject_name(Main()), "")

    def test_the_base_inside_a_virtual_base_does_not_own_its_vftable(self):
        """``V2 : P``: ``P``'s ``mdisp`` is ``V2``'s offset, and ``P`` is not the row.

        The offset of a virtual base is nowhere in the array, so the only entry
        that names the vftable's offset can be a base *inside* it.  The class
        whose subobject starts there is the virtual base, and the array says
        where its own vftable is (``vi_offsets()``) -- round 276 found the row
        wrong, round 277 gave every surface the same table to read.
        """
        import types
        import pyclassinformer.msvc_rtti as msvc_rtti
        import pyclassinformer.pci_annotate as pci_annotate

        def bcd(name, mdisp=0, pdisp=-1, nb_cbs=0):
            return types.SimpleNamespace(name=name, mdisp=mdisp, pdisp=pdisp,
                                         vdisp=0, nb_cbs=nb_cbs, ea=id(name),
                                         pmd="({},{},{})".format(mdisp, pdisp, 0))

        d, v1, v2, p = (bcd("D", nb_cbs=3, pdisp=-1), bcd("V1", pdisp=8),
                        bcd("V2", pdisp=8, nb_cbs=1), bcd("P", mdisp=24))
        bca = object.__new__(msvc_rtti.RTTIBaseClassArray)
        bca.bases = [d, v1, v2, p]
        bca.paths = {0: [[d, v1], [d, v2, p]], 16: [[d, v1]], 24: [[d, v2, p]]}
        bca.col_offs = [0, 16, 24]

        class Locator(object):
            name = "D"
            offset = 24
            chd = types.SimpleNamespace(bca=bca)

            def get_paths_by_offset(self):
                return [[d, v2, p]]

        self.assertEqual(pci_annotate.subobject_name(Locator()), "V2 at +0x18")

    def test_a_hop_that_starts_with_an_empty_base_names_the_base_inside_it(self):
        """``V2 : A, B`` with ``A`` empty: the hop has no vftable to name.

        ``A`` sits where ``V2``'s subobject starts and declares no virtual
        method, so the vftable at ``B``'s offset belongs to ``B``; the hop table
        says so with a ``None`` where ``V2``'s own vftable would be, and the
        comment answers the entry that states the offset (round 278).
        """
        import types
        import pyclassinformer.msvc_rtti as msvc_rtti
        import pyclassinformer.pci_annotate as pci_annotate

        def bcd(name, mdisp=0, pdisp=-1, nb_cbs=0):
            return types.SimpleNamespace(name=name, mdisp=mdisp, pdisp=pdisp,
                                         vdisp=0, nb_cbs=nb_cbs, ea=id(name),
                                         pmd="({},{},{})".format(mdisp, pdisp, 0))

        d, v2 = bcd("D", nb_cbs=3), bcd("V2", pdisp=8, nb_cbs=2)
        a, b = bcd("A", mdisp=16), bcd("B", mdisp=24)
        bca = object.__new__(msvc_rtti.RTTIBaseClassArray)
        bca.bases = [d, v2, a, b]
        bca.paths = {0: [[d, v2, a], [d, v2, b]], 24: [[d, v2, b]]}
        bca.col_offs = [0, 16] if False else [0, 24]
        path = [d, v2, b]

        class Locator(object):
            name = "D"
            offset = 24
            chd = types.SimpleNamespace(bca=bca)

            def get_paths_by_offset(self):
                return [path]

        self.assertEqual(bca.vi_offsets(Locator(), [0, 24]), [None])
        self.assertEqual(pci_annotate.subobject_name(Locator()), "B at +0x18")
        self.assertEqual(pci_annotate._subobject_owner(path, 24, Locator()), "B")

    def test_an_array_that_cannot_be_read_leaves_the_deepest_name(self):
        """``_subobject_owner()``: a descriptor that raises answers as before.

        The hop table is a reading of the array, and an array the database has
        half a mapping for makes that reading raise.  The comment falls back to
        the rule the surfaces kept before round 276 -- the deepest entry of the
        path -- rather than costing the comment of the whole run.
        """
        import types
        import pyclassinformer.pci_annotate as pci_annotate

        def bcd(name, mdisp=0, pdisp=-1):
            return types.SimpleNamespace(name=name, mdisp=mdisp, pdisp=pdisp)

        path = [bcd("D"), bcd("V2", pdisp=8)]
        self.assertEqual(pci_annotate._subobject_owner(path, 24), "V2")
        broken = types.SimpleNamespace(
            chd=types.SimpleNamespace(bca=types.SimpleNamespace(
                col_offs=[0, 16], paths={0: [path]})))
        self.assertEqual(pci_annotate._subobject_owner(path, 24, broken), "V2")

    def test_a_hop_table_without_the_hop_list_answers_the_deepest_hop(self):
        """``_subobject_owner()``: the reading before round 279 is still there.

        The comment is also written for a descriptor whose hop table is the one
        place of the deepest hop -- the answer every surface gave before
        ``vi_hop_positions()`` existed -- and that descriptor names the
        virtual base rather than losing the comment.
        """
        import types
        import pyclassinformer.pci_annotate as pci_annotate

        def bcd(name, mdisp=0, pdisp=-1):
            return types.SimpleNamespace(name=name, mdisp=mdisp, pdisp=pdisp)

        path = [bcd("D"), bcd("V2", pdisp=8), bcd("A", mdisp=24)]
        bca = types.SimpleNamespace(
            col_offs=[0, 24], paths={0: [path]},
            vi_offsets=lambda col, col_offs: [24],
            vi_hop=lambda col, p: (0, 1))
        locator = types.SimpleNamespace(
            name="D", offset=24, chd=types.SimpleNamespace(bca=bca))
        # the base inside the virtual base states the offset, so the deepest
        # entry is `A`: the answer has to come from the hop, not from the leaf
        self.assertEqual(pci_annotate._subobject_owner(path, 24, locator), "V2")
        # and a hop list that raises is the same table read one way further
        raising = types.SimpleNamespace(
            col_offs=[0, 24], paths={0: [path]},
            vi_offsets=lambda col, col_offs: [24],
            vi_hop=lambda col, p: (0, 1),
            vi_hop_positions=lambda col, p: (_ for _ in ()).throw(ValueError("no")))
        locator.chd.bca = raising
        self.assertEqual(pci_annotate._subobject_owner(path, 24, locator), "V2")

    def test_a_base_inside_a_virtual_base_at_a_later_offset_keeps_its_name(self):
        """``V2 : A, B``: ``V2``'s own vftable is ``A``'s; ``B``'s is its own.

        Both ``A`` and ``B`` state their offsets, so the entry that names the
        offset is the answer -- except at ``V2``'s own vftable, where ``A`` sits
        too and the outer class wins (round 277).
        """
        import types
        import pyclassinformer.msvc_rtti as msvc_rtti
        import pyclassinformer.pci_annotate as pci_annotate

        def bcd(name, mdisp=0, pdisp=-1, nb_cbs=0):
            return types.SimpleNamespace(name=name, mdisp=mdisp, pdisp=pdisp,
                                         vdisp=0, nb_cbs=nb_cbs, ea=id(name),
                                         pmd="({},{},{})".format(mdisp, pdisp, 0))

        d = bcd("D", nb_cbs=5)
        v1 = bcd("V1", pdisp=8)
        v2 = bcd("V2", pdisp=8, nb_cbs=2)
        a, b = bcd("A", mdisp=24), bcd("B", mdisp=32)
        bca = object.__new__(msvc_rtti.RTTIBaseClassArray)
        bca.bases = [d, v1, v2, a, b]
        bca.paths = {0: [[d, v1], [d, v2, a], [d, v2, b]],
                     16: [[d, v1]], 24: [[d, v2, a]], 32: [[d, v2, b]]}
        bca.col_offs = [0, 16, 24, 32]

        def locator(offset, path):
            class Locator(object):
                name = "D"
                chd = types.SimpleNamespace(bca=bca)

                def get_paths_by_offset(self):
                    return [path]

            item = Locator()
            item.offset = offset
            return item

        self.assertEqual(pci_annotate.subobject_name(locator(24, [d, v2, a])),
                         "V2 at +0x18")
        self.assertEqual(pci_annotate.subobject_name(locator(32, [d, v2, b])),
                         "B at +0x20")


class TestACommentWhenTheStructuresWillNotAnswer(unittest.TestCase):
    """The annotation when an attribute of the locator raises.

    ``col.bases`` is the base class array of the hierarchy descriptor, read
    through ``chd.bca``; a database whose descriptor is half known makes that a
    raise rather than a list.  Three places meet it, and all three were
    unexecuted before round 158: ``in_a_function()`` (a reference that cannot be
    looked up), ``comment_vftable()`` (the set of addresses a reference comment
    must not replace) and ``comment_rtti_structures()`` (the entries of the
    array).  None of them may cost the comments the run *can* write.
    """

    def setUp(self):
        self.img, self.expected = harness.build(harness.MI_CLASSES, x64=True)
        self.result = harness.quiet(harness.parse, self.img)
        import image
        self.cmts = image.IMAGE.cmts
        import pyclassinformer.pci_annotate as pci_annotate
        self.ann = pci_annotate

    def unreadable(self, col):
        """Make ``col.bases`` raise, the way a half-read descriptor does."""
        col.chd.bca = object()
        with self.assertRaises(Exception):
            col.bases

    def test_a_reference_that_cannot_be_looked_up_counts_as_code(self):
        """A raise is not evidence that the analyst's address is data."""
        import pyclassinformer.ida_compat as ida_compat
        saved = ida_compat.func_start
        ida_compat.func_start = lambda ea: (
            _ for _ in ()).throw(OSError("no functions"))
        try:
            self.assertTrue(self.ann.in_a_function(0x1000))
        finally:
            ida_compat.func_start = saved

    def test_an_unreadable_array_costs_the_structure_guard_not_the_comment(self):
        """The reference is still commented: it is not a structure's address."""
        col = [c for c in self.result.values() if c.name == "Derived" and not c.offset][0]
        self.unreadable(col)
        counters = {}
        self.ann.comment_vftable(col, counters)
        self.assertEqual(counters, {"comments": 2})
        texts = [self.cmts[key] for key in sorted(self.cmts)]
        self.assertIn("[PyClassInformer] vftable of Derived (2 virtual methods)", texts)
        self.assertIn("[PyClassInformer] vftable of Derived "
                      "(possible constructor/destructor)", texts)

    def test_the_array_that_cannot_be_read_leaves_the_two_comments_it_can_write(self):
        """The descriptor and the array are named; the entries are not invented."""
        col = [c for c in self.result.values() if c.name == "Derived" and not c.offset][0]
        self.unreadable(col)
        counters = {}
        self.ann.comment_rtti_structures(col, counters)
        self.assertEqual(counters, {"comments": 2})
        texts = " ".join(self.cmts[key] for key in sorted(self.cmts))
        self.assertIn("class hierarchy descriptor of Derived", texts)
        self.assertIn("base class array of Derived", texts)
        self.assertNotIn("class hierarchy entry of", texts)
        self.assertNotIn("base class Base1", texts)

    def test_the_array_it_can_read_is_commented_entry_by_entry(self):
        """... and the same walked run is five comments, so the two differ."""
        col = [c for c in self.result.values() if c.name == "Derived" and not c.offset][0]
        counters = {}
        self.ann.comment_rtti_structures(col, counters)
        self.assertEqual(counters, {"comments": 5})


class TestRoles(AnnotationBase):

    def test_one_comment_lists_every_role(self):
        """A function that is a method of one class and a ctor of another."""
        import types
        col = types.SimpleNamespace(name="Foo", ea=0, offset=0, nb_bases=1,
                                    tdea=0xFFFFFFFF, col_ptr_ea=0, vfeas=[],
                                    refeas=[], refaddrs=[])
        other = types.SimpleNamespace(name="Bar", ea=0, offset=0, nb_bases=1,
                                      tdea=0xFFFFFFFF, col_ptr_ea=0, vfeas=[],
                                      refeas=[], refaddrs=[])
        shared = self.result[[ea for ea, c in self.result.items() if c.name == "Animal"][0]].vfeas[0]
        col.vfeas = [shared]
        other.refeas = [shared]
        counters = self.ann.annotate({0x1000: col, 0x2000: other}, code=False,
                                     slots=False, types=False)
        self.assertEqual(self.func_cmts.get((shared, False)),
                         "[PyClassInformer] virtual method of Foo; "
                         "possible constructor/destructor of Bar")
        self.assertEqual(counters.get("func_comments"), 1)


class TestManyOwners(unittest.TestCase):
    """A function that belongs to many classes must not produce a huge comment."""

    def test_pure_call_stub_is_not_annotated(self):
        """_purecall belongs to every abstract class: no function comment."""
        classes = [{"name": "Abstract", "bases": [], "vftables": [
            {"offset": 0, "methods": ["_purecall", "Abstract::ok"]}]},
                   {"name": "Other", "bases": [], "vftables": [
                       {"offset": 0, "methods": ["_purecall", "Other::ok"]}]}]
        img, expected = harness.build(classes, x64=True)
        result = harness.quiet(harness.parse, img)
        import image
        import pyclassinformer.pci_annotate as pci_annotate
        counters = pci_annotate.annotate(result)
        purecall = None
        import ida_funcs
        for col in result.values():
            for vfea in col.vfeas:
                if ida_funcs.get_func_name(vfea) == "_purecall":
                    self.assertNotIn((vfea, False), image.IMAGE.func_cmts)
                    purecall = vfea
        self.assertIsNotNone(purecall)
        # ...but the slot and the vftable still say that there is a pure method
        self.assertIn("[PyClassInformer] Abstract vtable slot 0: _purecall [pure]",
                      image.IMAGE.cmts.values())
        self.assertIn("[PyClassInformer] vftable of Abstract (2 virtual methods, 1 pure)",
                      image.IMAGE.cmts.values())
        self.assertGreater(counters["comments"], 0)

    def test_exactly_the_limit_is_listed_in_full(self):
        """Three classes are three names; the fourth is where a count starts.

        The cap is ``len(texts) > MAX_ROLES``, so the limit itself is spelled
        out.  ``>=`` turned a method of three classes into two and "and 1
        more" -- a comment that hides a class it had room for -- and no test
        noticed, because the capping test builds six.
        """
        classes = [{"name": "C%d" % (i,), "bases": [], "vftables": [
            {"offset": 0, "methods": ["Shared::f", "C%d::g" % (i,)]}]}
            for i in range(3)]
        img, expected = harness.build(classes, x64=True)
        result = harness.quiet(harness.parse, img)
        import image
        import pyclassinformer.pci_annotate as pci_annotate
        pci_annotate.annotate(result)
        shared = [v for v in image.IMAGE.func_cmts.values()
                  if "virtual method of C0" in v and ";" in v]
        self.assertEqual(len(shared), 1, image.IMAGE.func_cmts)
        self.assertEqual(shared[0],
                         "[PyClassInformer] virtual method of C0; virtual method of C1; "
                         "virtual method of C2")

    def test_class_list_is_capped(self):
        classes = [{"name": "C%d" % i, "bases": [], "vftables": [
            {"offset": 0, "methods": ["Shared::f", "C%d::g" % i]}]} for i in range(6)]
        img, expected = harness.build(classes, x64=True)
        result = harness.quiet(harness.parse, img)
        import image
        import pyclassinformer.pci_annotate as pci_annotate
        pci_annotate.annotate(result)
        shared = [v for v in image.IMAGE.func_cmts.values() if "virtual method of C0" in v
                  and ";" in v]
        self.assertEqual(len(shared), 1, image.IMAGE.func_cmts)
        self.assertEqual(shared[0],
                         "[PyClassInformer] virtual method of C0; virtual method of C1; "
                         "virtual method of C2; and 3 more")
        self.assertEqual(pci_annotate.MAX_ROLES, 3)


class TestDiamond(unittest.TestCase):
    """A base class that appears twice in the base class array."""

    def _col(self):
        import types

        def bcd(name):
            return types.SimpleNamespace(name=name, ea=0, mdisp=0, pdisp=-1, vdisp=0)

        return types.SimpleNamespace(
            name="D", ea=0x1000, offset=0, sig=1, cdOffset=0, selfea=0x1000,
            chd=object(), chdea=0x1010, bcaea=0x1020,
            tdea=0xFFFFFFFF, col_ptr_ea=0x1030, vfeas=[], refeas=[], refaddrs=[],
            nb_bases=5, flag_names="",
            bases=[bcd("D"), bcd("B"), bcd("A"), bcd("C"), bcd("A")],
            get_paths_by_offset=lambda: [])

    def test_base_class_array_keeps_repeated_entries(self):
        import image
        import pyclassinformer.pci_annotate as pci_annotate
        col = self._col()
        pci_annotate.annotate({0x2000: col}, funcs=False, slots=False, types=False)
        # the array has one entry per subobject, the hierarchy note does not
        self.assertEqual(image.IMAGE.cmts[(0x1020, False)],
                         "[PyClassInformer] base class array of D: D, B, A, C, A")
        self.assertEqual(pci_annotate.hierarchy_names(col), ["D", "B", "A", "C"])
        self.assertEqual(pci_annotate.hierarchy_names(col, unique=False),
                         ["D", "B", "A", "C", "A"])
        self.assertEqual(pci_annotate.hierarchy_text(col), "D: B, A, C")

    def test_the_base_class_array_comment_names_the_dropped_entries(self):
        """The names are fewer than the count: the comment says why."""
        import image
        import pyclassinformer.pci_annotate as pci_annotate
        col = self._col()
        col.bca_skipped = {"invalid": 0, "unmapped_type_descriptor": 0,
                           "nameless_type_descriptor": 1}
        pci_annotate.annotate({0x2000: col}, funcs=False, slots=False, types=False)
        self.assertEqual(image.IMAGE.cmts[(0x1020, False)],
                         "[PyClassInformer] base class array of D: D, B, A, C, A; "
                         "skipped: 1 entry (type descriptor names no class)")

    def test_hierarchy_entry_count_is_the_array_size(self):
        import image
        import pyclassinformer.pci_annotate as pci_annotate
        pci_annotate.annotate({0x2000: self._col()},
                              funcs=False, slots=False, types=False)
        self.assertEqual(image.IMAGE.cmts[(0x1010, False)],
                         "[PyClassInformer] class hierarchy descriptor of D "
                         "(5 hierarchy entries, BCA 0x1020)")


class TestCoverage(unittest.TestCase):
    """Every structure the parser found must end up with exactly one comment."""

    def setUp(self):
        self.img, self.expected = harness.build(harness.MI_CLASSES, x64=True)
        self.result = harness.quiet(harness.parse, self.img)

    @staticmethod
    def _data_eas(result):
        import ida_idaapi
        import pyclassinformer.pci_utils as pci_utils
        ptr = pci_utils.utils.get().PTR_SIZE
        eas = set()
        for vtable, col in result.items():
            eas.add(col.ea)
            if col.tdea != ida_idaapi.BADADDR:
                eas.add(col.tdea)
            if getattr(col, "chd", None) is not None:
                eas.add(col.chdea)
                eas.add(col.bcaea)
                eas.update(b.ea for b in col.bases
                           if b.ea not in (ida_idaapi.BADADDR, None))
            eas.add(col.col_ptr_ea)
            eas.update(col.refaddrs)
            eas.update(vtable + i * ptr for i in range(len(col.vfeas)))
        return eas

    @staticmethod
    def _function_eas(result):
        import pyclassinformer.msvc_rtti as msvc_rtti
        eas = set()
        for col in result.values():
            eas.update(ea for ea in col.vfeas if not msvc_rtti.is_pure_virtual(ea))
            eas.update(col.refeas)
        return eas

    def test_no_structure_is_left_without_a_comment(self):
        import image
        import pyclassinformer.pci_annotate as pci_annotate
        counters = pci_annotate.annotate(self.result)
        data = self._data_eas(self.result)
        funcs = self._function_eas(self.result)
        self.assertTrue(data and funcs)
        self.assertEqual(sorted(ea for ea, _ in image.IMAGE.cmts), sorted(data))
        self.assertEqual(sorted(ea for ea, _ in image.IMAGE.func_cmts), sorted(funcs))
        self.assertEqual(counters["comments"], len(data))
        self.assertEqual(counters["func_comments"], len(funcs))

    def test_a_structure_is_never_commented_twice(self):
        """The counters of the second run are all zero."""
        import pyclassinformer.pci_annotate as pci_annotate
        pci_annotate.annotate(self.result)
        counters = pci_annotate.annotate(self.result)
        self.assertEqual(counters, {})

    def test_the_helpers_are_usable_one_by_one(self):
        """Each comment kind can be produced on its own (also used by tests)."""
        import image
        import pyclassinformer.pci_annotate as pci_annotate
        col = [c for c in self.result.values()
               if c.name == "Derived" and c.offset == 0][0]
        counters = {}
        pci_annotate.comment_locator(col, counters)
        self.assertIn((col.ea, False), image.IMAGE.cmts)
        self.assertNotIn(col.col_ptr_ea, [ea for ea, _ in image.IMAGE.cmts])
        pci_annotate.comment_vftable(col, counters)
        self.assertIn((col.col_ptr_ea, False), image.IMAGE.cmts)
        pci_annotate.comment_rtti_structures(col, counters)
        self.assertIn((col.chdea, False), image.IMAGE.cmts)
        pci_annotate.comment_slots(0x1000, col, 8, counters)
        self.assertIn((0x1000, False), image.IMAGE.cmts)
        roles = {}
        pci_annotate.collect_roles(col, roles)
        pci_annotate.write_function_comments(roles, counters)
        self.assertTrue(image.IMAGE.func_cmts)


class TestOptions(AnnotationBase):

    def test_only_types(self):
        counters = self.ann.annotate(self.result, funcs=False, code=False,
                                     slots=False, types=True)
        self.assertEqual(self.cmts, {})
        self.assertEqual(self.func_cmts, {})
        self.assertEqual(counters.get("type_comments"), len(self.ann.TYPE_COMMENTS))

    def test_only_functions(self):
        counters = self.ann.annotate(self.result, funcs=True, code=False,
                                     slots=False, types=False)
        self.assertEqual(self.cmts, {})
        self.assertTrue(self.func_cmts)
        self.assertNotIn("type_comments", counters)

    def test_nothing_enabled(self):
        counters = self.ann.annotate(self.result, funcs=False, code=False,
                                     slots=False, types=False)
        self.assertEqual(counters, {})
        self.assertEqual(self.cmts, {})

    def test_empty_result(self):
        self.assertEqual(self.ann.annotate(None), {})
        self.assertEqual(self.ann.annotate({}), {})


class TestRunPCI(unittest.TestCase):

    def test_annotate_is_on_by_default(self):
        img, expected = harness.build(harness.SI_CLASSES, x64=True)
        import image
        import pyclassinformer.pyclassinformer as pci
        import pyclassinformer.pci_config as pci_config
        self.assertTrue(pci_config.pci_config().annotate)
        _, output = harness.capture_stdout(pci.run_pci,
                                          config=pci_config.pci_config(summary=True))
        self.assertIn("added", output)
        self.assertIn("comments", output)
        self.assertTrue(image.IMAGE.cmts)

    def test_the_run_says_a_comment_could_not_be_written(self):
        """The counters reach the run's own line, not only the test's."""
        import ida_bytes
        import pyclassinformer.pyclassinformer as pci
        import pyclassinformer.pci_config as pci_config
        img, expected = harness.build(harness.SI_CLASSES, x64=True)
        saved = ida_bytes.set_cmt

        def boom(*args):
            raise ValueError("read only database")

        ida_bytes.set_cmt = boom
        try:
            _, output = harness.capture_stdout(
                pci.run_pci, config=pci_config.pci_config(summary=False))
        finally:
            ida_bytes.set_cmt = saved
        self.assertIn("[PyClassInformer] Warning: the comment at 0x", output)
        # ... and the counter line of the run says it too, in one sentence
        line = [l for l in output.splitlines()
                if "comments could not be written." in l][0]
        self.assertTrue(line.startswith("[PyClassInformer] added "), line)
        self.assertIn("; 19 comments could not be written.", line)

    def test_annotate_can_be_disabled(self):
        img, expected = harness.build(harness.SI_CLASSES, x64=True)
        import image
        import pyclassinformer.pyclassinformer as pci
        import pyclassinformer.pci_config as pci_config
        _, output = harness.capture_stdout(
            pci.run_pci, config=pci_config.pci_config(annotate=False))
        self.assertEqual(image.IMAGE.cmts, {})
        self.assertEqual(image.IMAGE.func_cmts, {})
        self.assertNotIn("comments", output)

    def test_comments_use_the_final_function_names(self):
        """The annotation runs after the renaming, so it shows the new names."""
        img, expected = harness.build(harness.SI_CLASSES, x64=True, name_functions=False)
        import image
        import ida_funcs
        import pyclassinformer.pyclassinformer as pci
        import pyclassinformer.pci_config as pci_config
        import pyclassinformer.pci_report as pci_report
        harness.quiet(pci.run_pci, config=pci_config.pci_config(rnvm=True))
        result = pci_report.LAST_RESULT["result"]
        animal = [ea for ea, col in result.items() if col.name == "Animal"][0]
        vfea = result[animal].vfeas[0]
        name = ida_funcs.get_func_name(vfea)
        self.assertTrue(name.startswith("Animal::"), name)
        self.assertIn("Animal vtable slot 0: " + name,
                      image.IMAGE.cmts.get((animal, False), ""))

    def test_form_has_the_flag(self):
        import pyclassinformer.pci_config_form as form
        with open(form.__file__, encoding="utf-8") as handle:
            src = handle.read()
        self.assertIn("{annotate}", src)
        self.assertIn('"annotate"', src)


class TestScale(AnnotationBase):
    """A larger database: every vftable is annotated, exactly once."""

    def setUp(self):
        classes = []
        for i in range(8):
            classes.append({"name": "Root%d" % i, "bases": [], "vftables": [
                {"offset": 0, "methods": ["Root%d::m%d" % (i, j) for j in range(3)]}]})
        for i in range(32):
            classes.append({"name": "Leaf%d" % i, "bases": ["Root%d" % (i % 8)],
                            "vftables": [{"offset": 0,
                                          "methods": ["Leaf%d::a%d" % (i, j) for j in range(4)]}]})
        self.img, self.expected = harness.build(classes, x64=True)
        self.result = harness.quiet(harness.parse, self.img)
        import image
        self.db = image.IMAGE
        import pyclassinformer.pci_annotate as pci_annotate
        self.ann = pci_annotate

    def test_every_slot_is_commented_once(self):
        counters = self.ann.annotate(self.result)
        slots = sum(len(col.vfeas) for col in self.result.values())
        self.assertEqual(len(self.result), 40)
        self.assertEqual(slots, 8 * 3 + 32 * 4)
        # every vftable contributes its slots plus the locator/TD/vftable
        # comments, and every method exactly one function comment
        self.assertEqual(counters["type_comments"], len(self.ann.TYPE_COMMENTS))
        self.assertEqual(counters["func_comments"] - slots,
                         len(self.result) - self._overlapping_ctors())
        self.assertEqual(len([c for c in self.db.cmts.values()
                              if "vtable slot" in c]), slots)
        again = self.ann.annotate(self.result)
        self.assertEqual(sum(again.values()), 0)

    def _overlapping_ctors(self):
        """Functions that are both a method and a ctor candidate."""
        owners = {}
        for col in self.result.values():
            for ea in col.vfeas:
                owners.setdefault(ea, set()).add(("method", col.name))
            for ea in col.refeas:
                owners.setdefault(ea, set()).add(("ctor", col.name))
        return len([ea for ea, roles in owners.items()
                    if len({r[0] for r in roles}) > 1])


if __name__ == "__main__":
    unittest.main()
