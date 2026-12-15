"""Unit tests of the hierarchy machinery of the parser.

These use the parser's own objects without reading a database: the offset
classification of a base class path (``fix_offset`` / ``fix_offset_final`` /
``is_path_added``) and the scope of the virtual inheritance state.  A virtual
inheritance *image* is not built here - the synthetic image builder does not
model one - so nothing below claims that a real MSVC layout was reproduced.
"""

import os
import sys
import types
import unittest

#: `python3 -m unittest test_inheritance` from `tests/` puts neither the mock nor
#: the package on the path; the runner adds both, this keeps the file runnable
HERE = os.path.dirname(os.path.abspath(__file__))
for _path in (os.path.join(HERE, "mock_ida"), os.path.dirname(HERE)):
    if _path not in sys.path:
        sys.path.insert(0, _path)


def bcd(name, mdisp=0, pdisp=-1, vdisp=0, nb_cbs=0, ea=0x1000):
    """A base class descriptor, as far as the offset logic looks at it."""
    return types.SimpleNamespace(name=name, mdisp=mdisp, pdisp=pdisp,
                                 vdisp=vdisp, nb_cbs=nb_cbs, ea=ea,
                                 pmd="({},{},{})".format(mdisp, pdisp, vdisp))


def col(offset=0, name="C", chdea=0x4000):
    return types.SimpleNamespace(offset=offset, name=name, chdea=chdea)


class TestOffsetOfAPath(unittest.TestCase):
    """``fix_offset``: where the path of a base class subobject starts."""

    def setUp(self):
        import pyclassinformer.msvc_rtti as msvc_rtti
        self.bca = object.__new__(msvc_rtti.RTTIBaseClassArray)   # no database
        self.bca.bases = []
        self.bca.paths = {}

    def test_a_single_vftable_uses_its_offset(self):
        self.assertEqual(self.bca.fix_offset([0], [], 0), 0)
        self.assertEqual(self.bca.fix_offset([8], [], 0), 8)

    def test_without_any_known_offset_the_current_one_stays(self):
        self.assertEqual(self.bca.fix_offset([], [], 16), 16)

    def test_several_vftables_take_the_offset_of_the_last_entry(self):
        path = [bcd("D"), bcd("B", mdisp=8)]
        self.assertEqual(self.bca.fix_offset([0, 8], path, 0), 8)

    def test_an_entry_that_is_not_a_vftable_offset_keeps_the_current_one(self):
        path = [bcd("D"), bcd("B", mdisp=3)]
        self.assertEqual(self.bca.fix_offset([0, 8], path, 8), 8)


class TestWhetherAPathBelongsToThisVftable(unittest.TestCase):

    def setUp(self):
        import pyclassinformer.msvc_rtti as msvc_rtti
        self.bca = object.__new__(msvc_rtti.RTTIBaseClassArray)
        self.bca.bases = []
        self.bca.paths = {}

    def test_a_negative_offset_is_never_added(self):
        self.assertFalse(self.bca.is_path_added([bcd("D")], -1, {}, col()))

    def test_without_virtual_inheritance_every_path_is_added(self):
        self.assertTrue(self.bca.is_path_added([bcd("D")], 0, {}, col()))

    def test_a_virtual_base_is_added_to_the_vftable_that_owns_its_offset(self):
        recorded = {0: [bcd("D"), bcd("V")]}
        self.assertTrue(self.bca.is_path_added(
            [bcd("D"), bcd("V")], 0, recorded, col(offset=0)))

    def test_it_is_not_added_to_another_vftable(self):
        recorded = {0: [bcd("D"), bcd("V")]}
        # the same names, but the owner is another locator
        self.assertFalse(self.bca.is_path_added(
            [bcd("D"), bcd("V")], 0, recorded, col(offset=8)))
        # the locator owns the offset, but the recorded path is another one
        self.assertFalse(self.bca.is_path_added(
            [bcd("D"), bcd("W")], 0, recorded, col(offset=0)))


class TestTheFinalOffset(unittest.TestCase):
    """``fix_offset_final`` decides which vftable a virtual base path joins."""

    def setUp(self):
        import pyclassinformer.msvc_rtti as msvc_rtti
        self.bca = object.__new__(msvc_rtti.RTTIBaseClassArray)
        self.bca.bases = []
        self.bca.paths = {}

    def test_a_single_vftable_is_unchanged(self):
        path = [bcd("D"), bcd("V", pdisp=8)]
        self.assertEqual(self.bca.fix_offset_final([0], path, 0, {}, col()), 0)

    def test_a_path_without_a_virtual_base_is_unchanged(self):
        path = [bcd("D"), bcd("B", mdisp=8)]
        self.assertEqual(self.bca.fix_offset_final([0, 8], path, 8, {}, col(8)), 8)

    def test_the_owner_keeps_its_offset(self):
        path = [bcd("D"), bcd("V", pdisp=8)]
        recorded = {8: [bcd("D"), bcd("V")]}
        self.assertEqual(
            self.bca.fix_offset_final([0, 8], path, 0, recorded, col(offset=8)), 8)

    def test_a_new_path_takes_the_offset_of_this_vftable_and_is_recorded(self):
        path = [bcd("D"), bcd("V", pdisp=8)]
        recorded = {}
        offset = self.bca.fix_offset_final([0, 8], path, 0, recorded, col(offset=0))
        self.assertEqual(offset, 0)
        self.assertEqual(list(recorded), [0])
        self.assertIs(recorded[0], path)

    def test_a_path_that_another_vftable_already_has_is_skipped(self):
        path = [bcd("D"), bcd("V", pdisp=8)]
        recorded = {0: [bcd("D"), bcd("V")]}
        # the paths have the same names, and this locator's offset is not one
        # of the offsets of the class: the path belongs to the other vftable
        self.assertEqual(
            self.bca.fix_offset_final([0, 8], path, 16, recorded, col(offset=16)), -1)
        self.assertEqual(list(recorded), [0])

    def test_a_path_needed_by_both_vftables_is_not_skipped(self):
        """A path whose own offset is one of the offsets of the class is kept by
        the second vftable as well.

        ``D (0,-1,0) -> V (0,4,4)`` starts at offset 0, but the locator that
        carries it sits at offset 8 (the virtual base is only reachable through
        the vbtable), so the path has to be recorded for both.
        """
        path = [bcd("D"), bcd("V", pdisp=8)]
        recorded = {0: [bcd("D"), bcd("V")]}
        offset = self.bca.fix_offset_final([0, 8], path, 0, recorded, col(offset=8))
        self.assertEqual(offset, 8)
        self.assertEqual(sorted(recorded), [0, 8])


class TestVirtualInheritanceState(unittest.TestCase):
    """The state is per class hierarchy, not per scan order."""

    def test_the_vftables_of_one_class_share_it(self):
        import pyclassinformer.msvc_rtti as msvc_rtti
        state = {}
        first = msvc_rtti.vi_offs_for(state, col(offset=0, chdea=0x5000))
        second = msvc_rtti.vi_offs_for(state, col(offset=8, chdea=0x5000))
        self.assertIs(first, second)
        first[0] = [bcd("D")]
        self.assertEqual(second, {0: [bcd("D")]})

    def test_another_class_does_not_interfere(self):
        """Another class may sit between the two vftables of a class."""
        import pyclassinformer.msvc_rtti as msvc_rtti
        state = {}
        a1 = msvc_rtti.vi_offs_for(state, col(offset=0, chdea=0x5000))
        b1 = msvc_rtti.vi_offs_for(state, col(offset=0, chdea=0x6000))
        a2 = msvc_rtti.vi_offs_for(state, col(offset=8, chdea=0x5000))
        self.assertIsNot(a1, b1)
        self.assertIs(a1, a2)
        a1[8] = [bcd("D")]
        self.assertEqual(b1, {})
        self.assertEqual(a2, {8: [bcd("D")]})

    def test_two_classes_with_the_same_name_are_kept_apart(self):
        import pyclassinformer.msvc_rtti as msvc_rtti
        state = {}
        first = msvc_rtti.vi_offs_for(state, col(name="Same", chdea=0x5000))
        second = msvc_rtti.vi_offs_for(state, col(name="Same", chdea=0x6000))
        self.assertIsNot(first, second)

    def test_a_class_without_a_hierarchy_descriptor_has_its_own_state(self):
        import pyclassinformer.msvc_rtti as msvc_rtti
        import ida_idaapi
        state = {}
        self.assertIs(msvc_rtti.vi_offs_for(state, col(chdea=ida_idaapi.BADADDR)),
                      msvc_rtti.vi_offs_for(state, col(chdea=ida_idaapi.BADADDR)))


class TestHierarchyOrder(unittest.TestCase):
    """The ``A (0,-1,0) -> B (0,4,4)`` wording of a path."""

    def setUp(self):
        import pyclassinformer.msvc_rtti as msvc_rtti
        self.bca = object.__new__(msvc_rtti.RTTIBaseClassArray)
        self.bca.bases = []
        self.bca.paths = {}

    def _col(self, offset, paths):
        return types.SimpleNamespace(
            offset=offset, name="D", chdea=0x5000,
            get_paths_by_offset=lambda offset=None: paths)

    def test_one_path(self):
        c = self._col(0, [[bcd("D"), bcd("B", mdisp=8, pdisp=4, vdisp=4)]])
        import pyclassinformer.msvc_rtti as msvc_rtti
        text = msvc_rtti.RTTICompleteObjectLocator.get_hierarchy_order(c)
        self.assertEqual(text, "D (0,-1,0) -> B (8,4,4)")

    def test_two_paths_are_separated_by_a_comma(self):
        c = self._col(0, [[bcd("D")], [bcd("D"), bcd("B", mdisp=8)]])
        import pyclassinformer.msvc_rtti as msvc_rtti
        text = msvc_rtti.RTTICompleteObjectLocator.get_hierarchy_order(c)
        self.assertEqual(text, "D (0,-1,0), D (0,-1,0) -> B (8,-1,0)")

    def test_the_offset_of_the_vftable_is_used_when_none_is_given(self):
        """``get_paths_by_offset()`` with no argument reads the vftable's own offset.

        ``offset=None`` is the default every renderer uses (``msvc_rtti.py:1629``,
        and ``pci_annotate``'s ``subobject_name()`` relies on it); every test of
        the walk above passes an offset explicitly, so the line that fills the
        default in had never run.  Round 265 found it among §10's half-taken
        branches, where the section had argued it away.
        """
        import pyclassinformer.msvc_rtti as msvc_rtti
        paths = {0x10: [[bcd("D"), bcd("B")]]}
        col = object.__new__(msvc_rtti.RTTICompleteObjectLocator)
        col.offset = 0x10
        col.chd = types.SimpleNamespace(bca=types.SimpleNamespace(paths=paths))
        self.assertEqual(col.get_paths_by_offset(), paths[0x10])
        self.assertEqual(col.get_paths_by_offset(0x10), paths[0x10])

    def test_the_name_is_the_owner_when_there_is_no_parse_to_ask(self):
        """``get_owner_name()`` without the parse result answers this vftable's name.

        ``vftables=None`` is what ``pci_port`` passes when it has one row and
        not a database (``msvc_rtti.py:1645``); the other half of the branch had
        never run, so the answer for a caller without the parse was untested
        (round 265).
        """
        import pyclassinformer.msvc_rtti as msvc_rtti
        col = object.__new__(msvc_rtti.RTTICompleteObjectLocator)
        col.name = "Dog"
        col.chd = None
        self.assertEqual(col.get_owner_name(), "Dog")
        self.assertEqual(col.get_owner_name(None), "Dog")

    def test_a_vftable_without_paths_says_nothing(self):
        c = self._col(8, [])
        import pyclassinformer.msvc_rtti as msvc_rtti
        self.assertEqual(
            msvc_rtti.RTTICompleteObjectLocator.get_hierarchy_order(c), "")



class TestTheBaseNamesFromTheTypes(unittest.TestCase):
    """``base_names_from_types()``: the hierarchy a PDB can still give.

    The parser reads the hierarchy out of the binary; when that fails (a damaged
    descriptor, a binary built without RTTI) the type information may still know
    the class, and ``pci_port``/``pci_report`` then answer with these names.
    A type system that raises instead of answering has to cost the base classes
    and not the run -- both handlers were never entered before round 158.
    """

    def setUp(self):
        import pyclassinformer.ida_compat as ida_compat
        import pyclassinformer.msvc_rtti as msvc_rtti
        self.compat = ida_compat
        self.rtti = msvc_rtti
        self.saved = (ida_compat.get_named_tinfo, ida_compat.base_class_names)
        self.addCleanup(self.restore)

    def restore(self):
        self.compat.get_named_tinfo, self.compat.base_class_names = self.saved

    def test_the_names_the_type_knows_and_nothing_else(self):
        self.compat.get_named_tinfo = lambda name: object()
        self.compat.base_class_names = lambda tif: [(0, "class Animal"),
                                                    (8, "NS::Base"), (12, "")]
        self.assertEqual(self.rtti.base_names_from_types("Dog"),
                         ["Animal", "NS::Base"])

    def test_a_type_system_that_raises_costs_the_names(self):
        """The lookup raises: no hierarchy, and the caller still has a name."""
        self.compat.get_named_tinfo = lambda name: (
            _ for _ in ()).throw(OSError("no type system"))
        self.assertEqual(self.rtti.base_names_from_types("Dog"), [])

    def test_base_classes_that_cannot_be_read_cost_the_names(self):
        self.compat.get_named_tinfo = lambda name: object()
        self.compat.base_class_names = lambda tif: (
            _ for _ in ()).throw(OSError("no base classes"))
        self.assertEqual(self.rtti.base_names_from_types("Dog"), [])



if __name__ == "__main__":
    unittest.main()
