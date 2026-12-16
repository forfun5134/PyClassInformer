"""Unit tests of the hierarchy machinery of the parser.

These use the parser's own objects without reading a database -- the offset
classification of a base class path (``fix_offset`` / ``fix_offset_final`` /
``is_path_added``) -- and then the images ``harness`` builds: single, multiple,
chained, diamond and (since round 275) virtual inheritance, where a virtual
base has no offset of its own and is reached through the vbtable hop instead.
"""

import copy
import os
import sys
import types
import unittest

import harness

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
    """``is_path_added``: is this path new at that offset of this vftable?"""

    def setUp(self):
        import pyclassinformer.msvc_rtti as msvc_rtti
        self.bca = object.__new__(msvc_rtti.RTTIBaseClassArray)
        self.bca.bases = []
        self.bca.paths = {}

    def test_a_negative_offset_is_never_added(self):
        self.assertFalse(self.bca.is_path_added([bcd("D")], -1, {}))

    def test_a_path_that_is_not_recorded_yet_is_added(self):
        self.assertTrue(self.bca.is_path_added([bcd("D")], 0, {}))

    def test_a_path_recorded_at_its_offset_is_not_added_twice(self):
        recorded = {0: [[bcd("D"), bcd("V")]]}
        self.assertFalse(self.bca.is_path_added([bcd("D"), bcd("V")], 0, recorded))

    def test_a_path_with_other_names_at_the_same_offset_is_added(self):
        """Two virtual bases share the offset of the class's own vftable."""
        recorded = {0: [[bcd("D"), bcd("V1")]]}
        self.assertTrue(self.bca.is_path_added([bcd("D"), bcd("V2")], 0, recorded))


class TestTheHopOfAVirtualBase(unittest.TestCase):
    """``vi_hop``: which of the virtual bases of an array a path reaches."""

    def setUp(self):
        import pyclassinformer.msvc_rtti as msvc_rtti
        self.bca = object.__new__(msvc_rtti.RTTIBaseClassArray)
        self.hops = [bcd("V1", pdisp=8, ea=0x2000), bcd("V2", pdisp=8, vdisp=4, ea=0x3000)]
        self.bases = [bcd("D", nb_cbs=2, ea=0x1000), bcd("B1", mdisp=16, ea=0x1800)] + self.hops
        self.col = types.SimpleNamespace(offset=0, name="D", chd=types.SimpleNamespace(
            bca=types.SimpleNamespace(bases=self.bases)))

    def test_the_first_and_the_second_virtual_base_of_an_array(self):
        self.assertEqual(self.bca.vi_hop(self.col, [self.hops[0]]), (0, 2))
        self.assertEqual(self.bca.vi_hop(self.col, [self.hops[1]]), (1, 2))

    def test_the_hop_is_the_deepest_entry_of_the_path_that_has_one(self):
        """``V2 : P``: the path ends at ``P``, and the subobject is ``V2``'s.

        ``P`` is a plain entry -- ``pdisp`` -1 -- whose ``mdisp`` is the offset
        of ``V2``'s subobject, so answering with the *last* entry (round 275)
        put the path under the wrong virtual base as soon as a virtual base had
        a base class of its own (round 276).
        """
        plain = bcd("P", mdisp=24, ea=0x4000)
        self.assertEqual(self.bca.vi_hop(self.col, [self.hops[1], plain]), (1, 2))
        self.assertEqual(self.bca.vi_hop(self.col, [self.hops[0], plain]), (0, 2))
        self.assertEqual(self.bca.vi_hop(self.col, [plain]), (0, 2))

    def test_an_entry_the_path_copied_is_found_by_its_address(self):
        """The walk hands out the entries of the array, but a copy is answered too."""
        copy = bcd("V2", pdisp=8, vdisp=4, ea=0x3000)
        self.assertIsNot(copy, self.hops[1])
        self.assertEqual(self.bca.vi_hop(self.col, [copy]), (1, 2))

    def test_an_array_without_a_virtual_base_has_no_hop(self):
        col = types.SimpleNamespace(offset=0, name="D", chd=types.SimpleNamespace(
            bca=types.SimpleNamespace(bases=[bcd("D"), bcd("B", mdisp=8)])))
        self.assertEqual(self.bca.vi_hop(col, [bcd("B", mdisp=8)]), (0, 0))

    def test_a_class_without_a_hierarchy_descriptor_has_no_hop_either(self):
        col = types.SimpleNamespace(offset=0, name="D", chd=None)
        self.assertEqual(self.bca.vi_hop(col, [bcd("V", pdisp=8)]), (0, 0))


class TestTheHopsAPathCrosses(unittest.TestCase):
    """``vi_hop_positions``: every virtual base of an array a path passes through.

    One path can cross two hops: ``V2 : virtual W`` inside ``D : virtual V2``
    lists ``[D, V2, W]``, and the vftables of both ``V2`` (as the subobject the
    path enters) and ``W`` (the subobject it ends in) are on it.  Round 279: only
    the *deepest* hop was asked where its vftable was, so ``V2``'s row kept no
    path at all, was filed under the class and the parser warned that it was
    dispatching paths it could not place.
    """

    def setUp(self):
        import pyclassinformer.msvc_rtti as msvc_rtti
        self.bca = object.__new__(msvc_rtti.RTTIBaseClassArray)
        self.bca.paths = {}
        self.hop_v2 = bcd("V2", pdisp=8, nb_cbs=1, ea=0x2000)
        self.hop_w = bcd("W", mdisp=16, pdisp=8, ea=0x3000)
        self.bases = [bcd("D", nb_cbs=2, ea=0x1000), self.hop_v2, self.hop_w]
        self.bca.bases = self.bases
        self.col = types.SimpleNamespace(offset=0, name="D", chd=types.SimpleNamespace(
            bca=types.SimpleNamespace(bases=self.bases)))

    def test_both_hops_of_a_path_are_reported(self):
        self.assertEqual(
            self.bca.vi_hop_positions(self.col, [self.bases[0], self.hop_v2, self.hop_w]),
            [(0, 1), (1, 2)])

    def test_a_path_that_ends_on_its_hop(self):
        self.assertEqual(self.bca.vi_hop_positions(self.col, [self.bases[0], self.hop_v2]),
                         [(0, 1)])

    def test_a_path_without_a_virtual_base_crosses_none(self):
        self.assertEqual(
            self.bca.vi_hop_positions(self.col, [bcd("D"), bcd("B", mdisp=8)]), [])

    def test_a_hop_copied_out_of_the_array_is_found_by_its_address(self):
        copy = bcd("V2", pdisp=8, nb_cbs=1, ea=0x2000)
        self.assertIsNot(copy, self.hop_v2)
        self.assertEqual(
            self.bca.vi_hop_positions(self.col, [self.bases[0], copy, self.hop_w]),
            [(0, 1), (1, 2)])

    def test_the_deepest_hop_is_still_what_vi_hop_answers(self):
        self.assertEqual(
            self.bca.vi_hop(self.col, [self.bases[0], self.hop_v2, self.hop_w]), (1, 2))

    def test_an_entry_the_array_does_not_hold_is_not_a_hop_of_it(self):
        """``hop_contents()``, and a hop descriptor of another array.

        A path built from another array is compared by address, and one that is
        nowhere in this array is no hop of it -- it is left out of the list
        rather than answered for a position the array does not have.
        """
        self.assertEqual(self.bca.hop_contents(self.col, self.hop_v2), [self.hop_w])
        stranger = bcd("X", pdisp=8, ea=0x9000)
        self.assertEqual(self.bca.hop_contents(self.col, stranger), [])
        self.assertEqual(
            self.bca.vi_hop_positions(self.col, [self.bases[0], stranger]), [])


class TestTheFinalOffset(unittest.TestCase):
    """``fix_offset_final``: which vftable a path with a virtual base joins.

    The array of the class answers it: the class's own vftable carries every
    virtual base of the object, and the n-th virtual base of the array has the
    n-th of the *last* vftables, because MSVC lays the virtual bases out at the
    end of the object.  Nothing here depends on a path that was processed
    before this one.
    """

    def setUp(self):
        import pyclassinformer.msvc_rtti as msvc_rtti
        self.bca = object.__new__(msvc_rtti.RTTIBaseClassArray)
        self.bca.bases = []
        self.bca.paths = {}
        self.hop1 = bcd("V1", pdisp=8, ea=0x2000)
        self.hop2 = bcd("V2", pdisp=8, vdisp=4, ea=0x3000)

    def _col(self, offset, hops=(), plain=()):
        """A locator whose class hierarchy lists ``hops`` virtual bases, in order."""
        bases = [bcd("D", nb_cbs=len(hops), ea=0x1000)] + list(plain) + list(hops)
        return types.SimpleNamespace(
            offset=offset, name="D", chdea=0x5000,
            chd=types.SimpleNamespace(bca=types.SimpleNamespace(bases=bases)))

    def test_a_base_inside_a_virtual_base_with_no_vftable_of_its_own(self):
        """A plain entry whose ``mdisp`` is 0 states no offset, so the hop answers.

        ``V2`` has a base of its own that declares no virtual method: it sits at
        the start of ``V2``'s subobject, and its ``mdisp`` is the 0 every base at
        offset 0 has -- which is also what a virtual base's own entry says, so
        the entry cannot be the one that names the vftable.  The vftable is the
        hop's, from the array (round 277).
        """
        leaf = bcd("P", mdisp=0)
        bases = [bcd("D", nb_cbs=2, ea=0x1000), self.hop2, leaf]
        col = types.SimpleNamespace(
            offset=16, name="D", chdea=0x5000,
            chd=types.SimpleNamespace(bca=types.SimpleNamespace(bases=bases)))
        path = [bases[0], self.hop2, leaf]
        self.assertEqual(self.bca.fix_offset_final([0, 16, 24], path, 16, col), 16)
        col.offset = 24
        self.assertEqual(self.bca.fix_offset_final([0, 16, 24], path, 24, col), -1)

    def test_a_single_vftable_is_unchanged(self):
        path = [bcd("D"), self.hop1]
        self.assertEqual(
            self.bca.fix_offset_final([0], path, 0, self._col(0, [self.hop1])), 0)

    def test_a_path_without_a_virtual_base_is_unchanged(self):
        path = [bcd("D"), bcd("B", mdisp=8)]
        self.assertEqual(self.bca.fix_offset_final([0, 8], path, 8, self._col(8)), 8)

    def test_the_class_vftable_carries_every_virtual_base(self):
        """``D : virtual V1, virtual V2``: both are part of ``D``'s hierarchy."""
        hops = [self.hop1, self.hop2]
        for hop in hops:
            self.assertEqual(
                self.bca.fix_offset_final([0, 16, 24], [bcd("D"), hop], 0,
                                          self._col(0, hops)), 0)

    def test_each_virtual_base_has_the_vftable_of_its_own_subobject(self):
        hops = [self.hop1, self.hop2]
        self.assertEqual(
            self.bca.fix_offset_final([0, 16, 24], [bcd("D"), self.hop1], 0,
                                      self._col(16, hops)), 16)
        self.assertEqual(
            self.bca.fix_offset_final([0, 16, 24], [bcd("D"), self.hop2], 0,
                                      self._col(24, hops)), 24)

    def test_one_virtual_base_does_not_take_the_vftable_of_the_other(self):
        hops = [self.hop1, self.hop2]
        self.assertEqual(
            self.bca.fix_offset_final([0, 16, 24], [bcd("D"), self.hop1], 0,
                                      self._col(24, hops)), -1)
        self.assertEqual(
            self.bca.fix_offset_final([0, 16, 24], [bcd("D"), self.hop2], 0,
                                      self._col(16, hops)), -1)

    def test_a_plain_base_before_the_virtual_one_keeps_the_middle_vftable(self):
        """``M : B1, virtual V1``: ``B1`` is not a hop, so the hop is the last."""
        path = [bcd("M"), self.hop1]
        plain = [bcd("B1", mdisp=16)]
        self.assertEqual(
            self.bca.fix_offset_final([0, 16, 24], path, 0, self._col(24, [self.hop1], plain)), 24)
        self.assertEqual(
            self.bca.fix_offset_final([0, 16, 24], path, 0, self._col(16, [self.hop1], plain)), -1)

    def test_a_base_inside_a_virtual_base_joins_that_virtual_base(self):
        """``V2 : P`` in ``D : virtual V1, virtual V2``: ``P`` is ``V2``'s own row.

        The path ends at ``P``, whose ``mdisp`` is 24 -- ``V2``'s offset, which
        the array never states -- so the *last* entry named a plain class and
        the vftable at +0x18 kept no path at all: the row read ``D``, its
        hierarchy was empty and the parser printed its "paths list ... empty"
        warning (round 276).
        """
        hops = [self.hop1, self.hop2]
        path = [bcd("D"), self.hop2, bcd("P", mdisp=24)]
        self.assertEqual(
            self.bca.fix_offset_final([0, 16, 24], path, 0, self._col(24, hops)), 24)
        self.assertEqual(
            self.bca.fix_offset_final([0, 16, 24], path, 0, self._col(16, hops)), -1)
        self.assertEqual(
            self.bca.fix_offset_final([0, 16, 24], path, 0, self._col(0, hops)), 0)

    def test_more_hops_than_vftables_leave_the_later_bases_with_the_class(self):
        """A damaged array: two hops, one vftable at the end of the object.

        The virtual bases are laid out at the end of the object in the order the
        array lists them, so the one vftable there is the *first* hop's
        (``V1``'s); until round 277 the last hop took it, which is the same guess
        read backwards.  ``V2``'s subobject would sit after the last vftable of
        the class, so no vftable of the class can be its.
        """
        hops = [self.hop1, self.hop2]
        self.assertEqual(
            self.bca.fix_offset_final([0, 16], [bcd("D"), self.hop1], 0,
                                      self._col(16, hops)), 16)
        self.assertEqual(
            self.bca.fix_offset_final([0, 16], [bcd("D"), self.hop2], 0,
                                      self._col(16, hops)), -1)
        self.assertEqual(
            self.bca.fix_offset_final([0, 16], [bcd("D"), self.hop1], 0,
                                      self._col(0, hops)), 0)

    def test_the_answer_does_not_depend_on_what_was_processed_before(self):
        """The order the vftables are scanned in cannot change the answer."""
        hops = [self.hop1, self.hop2]
        path = [bcd("D"), self.hop2]
        first = self.bca.fix_offset_final([0, 16, 24], path, 0, self._col(24, hops))
        again = self.bca.fix_offset_final([0, 16, 24], path, 0, self._col(24, hops))
        self.assertEqual(first, 24)
        self.assertEqual(again, 24)


class TestAPathThatCrossesTwoHops(unittest.TestCase):
    """``fix_offset_final`` where a virtual base sits inside a virtual base.

    ``V2 : virtual W`` in ``D : virtual V2``: the array lists ``[D, V2, W]``, two
    hops and one path, and the object has a vftable at each of ``+0x10``
    (``V2``'s own, where its subobject starts) and ``+0x20`` (``W``'s).  Round
    279: the path was offered to the vftable of the deepest hop only, so ``V2``'s
    row kept no path and the parser warned that it was dispatching paths it could
    not place.
    """

    def setUp(self):
        import pyclassinformer.msvc_rtti as msvc_rtti
        self.bca = object.__new__(msvc_rtti.RTTIBaseClassArray)
        self.bca.paths = {}
        self.hop_v2 = bcd("V2", pdisp=8, nb_cbs=1, ea=0x2000)
        self.hop_w = bcd("W", mdisp=16, pdisp=8, ea=0x3000)
        self.bases = [bcd("D", nb_cbs=2, ea=0x1000), self.hop_v2, self.hop_w]
        self.path = list(self.bases)

    def _col(self, offset):
        return types.SimpleNamespace(
            offset=offset, name="D", chdea=0x5000,
            chd=types.SimpleNamespace(bca=types.SimpleNamespace(bases=self.bases)))

    def test_the_vftable_of_the_hop_the_path_enters_carries_it(self):
        self.assertEqual(
            self.bca.fix_offset_final([0, 16, 32], self.path, 0, self._col(16)), 16)

    def test_the_vftable_of_the_hop_the_path_ends_in_carries_it(self):
        self.assertEqual(
            self.bca.fix_offset_final([0, 16, 32], self.path, 0, self._col(32)), 32)

    def test_no_other_vftable_of_the_class_carries_it(self):
        self.assertEqual(
            self.bca.fix_offset_final([0, 16, 32], self.path, 0, self._col(24)), -1)


class TestTheOnlyVftableOfAClass(unittest.TestCase):
    """``fix_offset_final``: the class's only vftable is its virtual base's.

    ``struct V { virtual void v(); }; struct D : virtual V { };`` -- ``D``
    declares no virtual method of its own, so it has no vftable at 0 and the one
    at ``+8`` belongs to ``V``'s subobject.  Round 280: the single-vftable rule
    of round 278 asked the array for an entry that states ``+8``, and a virtual
    base never states its own offset, so the class's only vftable kept no path.
    """

    def setUp(self):
        import pyclassinformer.msvc_rtti as msvc_rtti
        self.bca = object.__new__(msvc_rtti.RTTIBaseClassArray)
        self.bca.paths = {}
        self.hop = bcd("V", pdisp=0, ea=0x2000)
        self.bases = [bcd("D", nb_cbs=1, ea=0x1000), self.hop]
        self.bca.bases = self.bases
        self.path = list(self.bases)

    def _col(self, offset):
        return types.SimpleNamespace(
            offset=offset, name="D", chdea=0x5000,
            chd=types.SimpleNamespace(bca=types.SimpleNamespace(bases=self.bases)))

    def test_the_only_vftable_of_the_class_carries_the_path(self):
        self.assertEqual(
            self.bca.fix_offset_final([8], self.path, 8, self._col(8)), 8)

    def test_a_hop_that_owns_no_vftable_of_the_class_carries_nothing(self):
        other = bcd("W", pdisp=0, ea=0x2100)
        bases = [bcd("D", nb_cbs=2, ea=0x1000), self.hop, other]
        self.bases = bases
        self.bca.bases = bases
        self.assertEqual(
            self.bca.fix_offset_final([8], [bases[0], other], 8, self._col(8)), -1)

    def test_a_base_that_states_the_offset_still_decides_alone(self):
        """The round-278 answer for a class whose only vftable a base starts."""
        empty = bcd("A", mdisp=0, ea=0x3000)
        plain = bcd("B", mdisp=8, ea=0x3100)
        bases = [bcd("V2", nb_cbs=2, ea=0x4000), empty, plain]
        col = types.SimpleNamespace(
            offset=8, name="V2", chdea=0x6000,
            chd=types.SimpleNamespace(bca=types.SimpleNamespace(bases=bases)))
        self.assertEqual(
            self.bca.fix_offset_final([8], [bases[0], plain], 8, col), 8)
        # the base with no virtual method of its own states +0x0, not +0x8
        self.assertEqual(
            self.bca.fix_offset_final([8], [bases[0], empty], 8, col), -1)

    def test_a_hop_that_starts_with_a_base_of_its_own_keeps_none_of_them(self):
        """``V2 : A, virtual W``: the vftable at ``V2``'s offset is ``A``'s.

        ``A`` states its offset itself, so the vftable there is the one ``A``
        carries, and the vftables of the bases inside ``V2`` are not on ``V2``'s
        paths (round 277).  Only a hop with no plain base under it starts with
        itself (round 279).
        """
        plain = bcd("A", mdisp=24, ea=0x4000)
        bases = [bcd("D", nb_cbs=3, ea=0x1000),
                 bcd("V2", pdisp=8, nb_cbs=2, ea=0x2000), plain,
                 bcd("W", pdisp=8, ea=0x3000)]
        path = [bases[0], bases[1], bases[3]]
        col = types.SimpleNamespace(
            offset=24, name="D", chdea=0x5000,
            chd=types.SimpleNamespace(bca=types.SimpleNamespace(bases=bases)))
        self.assertEqual(self.bca.fix_offset_final([0, 24, 32], path, 0, col), -1)
        col.offset = 32
        self.assertEqual(self.bca.fix_offset_final([0, 24, 32], path, 0, col), 32)


class TestTheVftableAtZero(unittest.TestCase):
    """``fix_offset_final``: which paths the vftable at offset 0 carries.

    A class's vftable at 0 is the complete object's, so every path of the class
    is on it.  A class that declares no virtual method of its own and has two
    virtual bases that do has **no** vftable at 0 at all -- ``struct V1 {
    virtual void v1(); }; struct V2 { virtual void v2(); }; struct D : virtual
    V1, virtual V2 { };`` lays the vbtable at 0, ``V1`` at ``+0x8`` and ``V2`` at
    ``+0x10`` -- and until round 281 the rule read the *lowest* vftable as the
    class's own, so ``V1``'s row carried V2's path too and read ``V1: V2``.
    """

    def setUp(self):
        import pyclassinformer.msvc_rtti as msvc_rtti
        self.bca = object.__new__(msvc_rtti.RTTIBaseClassArray)
        self.bca.paths = {}
        self.v1 = bcd("V1", pdisp=0, vdisp=0, ea=0x2000)
        self.v2 = bcd("V2", pdisp=0, vdisp=4, ea=0x2100)
        self.bases = [bcd("D", nb_cbs=2, ea=0x1000), self.v1, self.v2]
        self.bca.bases = self.bases

    def _col(self, offset):
        return types.SimpleNamespace(
            offset=offset, name="D", chdea=0x5000,
            chd=types.SimpleNamespace(bca=types.SimpleNamespace(bases=self.bases)))

    def test_a_hop_keeps_its_own_vftable(self):
        self.assertEqual(
            self.bca.fix_offset_final([8, 16], [self.bases[0], self.v1], 8, self._col(8)),
            8)

    def test_a_hop_does_not_keep_the_other_hop_s_vftable(self):
        self.assertEqual(
            self.bca.fix_offset_final([8, 16], [self.bases[0], self.v2], 8, self._col(8)),
            -1)

    def test_the_second_hop_keeps_the_second_vftable(self):
        self.assertEqual(
            self.bca.fix_offset_final([8, 16], [self.bases[0], self.v2], 16,
                                      self._col(16)), 16)

    def test_a_vftable_at_zero_still_carries_every_path(self):
        """The old rule, kept for the vftable it was written about."""
        self.bca.bases = [bcd("D", nb_cbs=2, ea=0x1000), self.v1, self.v2]
        for path in ([self.bases[0], self.bases[1]], [self.bases[0], self.bases[2]]):
            self.assertEqual(
                self.bca.fix_offset_final([0, 8, 16], path, 0, self._col(0)), 0)


class TestAPlainBaseWithAVirtualBase(unittest.TestCase):
    """``fix_offset_final``: which paths the vftable at a base's own offset carries.

    ``struct W { virtual void w(); }; struct B1 { virtual void b1(); };
    struct B2 : virtual W { virtual void b2(); }; struct D : B1, B2 { };`` --
    ``B2``'s subobject sits at ``+0x10`` with its own vftable there, the array
    states that offset (``mdisp`` 16), and ``W`` sits at ``+0x20``.  Until round
    282 only the *leaf* entry of a path was asked for its offset, so the row at
    ``+0x10`` kept no path at all although the array states where it is.
    """

    def setUp(self):
        import pyclassinformer.msvc_rtti as msvc_rtti
        self.bca = object.__new__(msvc_rtti.RTTIBaseClassArray)
        self.bca.paths = {}
        self.b1 = bcd("B1", mdisp=0, ea=0x2000)
        self.b2 = bcd("B2", mdisp=16, nb_cbs=1, ea=0x2100)
        self.w = bcd("W", mdisp=32, pdisp=8, ea=0x2200)
        self.bases = [bcd("D", nb_cbs=2, ea=0x1000), self.b1, self.b2, self.w]
        self.bca.bases = self.bases

    def _col(self, offset):
        return types.SimpleNamespace(
            offset=offset, name="D", chdea=0x5000,
            chd=types.SimpleNamespace(bca=types.SimpleNamespace(bases=self.bases)))

    def test_the_base_that_states_the_offset_keeps_its_path(self):
        path = [self.bases[0], self.b2, self.w]
        self.assertEqual(self.bca.fix_offset_final([0, 16, 32], path, 16,
                                                   self._col(16)), 16)

    def test_the_virtual_base_keeps_its_own_vftable_too(self):
        path = [self.bases[0], self.b2, self.w]
        self.assertEqual(self.bca.fix_offset_final([0, 16, 32], path, 32,
                                                   self._col(32)), 32)

    def test_a_leaf_that_states_an_offset_joins_only_that_one(self):
        """``V2 : A, B``: the path to ``B`` is ``B``'s row, not ``V2``'s."""
        v2 = bcd("V2", pdisp=8, nb_cbs=2, ea=0x2300)
        a = bcd("A", mdisp=24, ea=0x2400)
        b = bcd("B", mdisp=32, ea=0x2500)
        bases = [bcd("D", nb_cbs=3, ea=0x1000), v2, a, b]
        self.bca.bases = bases
        offsets = [0, 16, 24, 32]
        self.assertEqual(self.bca.fix_offset_final(
            offsets, [bases[0], v2, a], 24, self._col(24)), 24)
        # ``B`` states +0x20, so ``V2``'s vftable at +0x18 is not its row
        self.assertEqual(self.bca.fix_offset_final(
            offsets, [bases[0], v2, b], 24, self._col(24)), -1)
        self.assertEqual(self.bca.fix_offset_final(
            offsets, [bases[0], v2, b], 32, self._col(32)), 32)

    def test_the_complete_object_keeps_every_path(self):
        for path in ([self.bases[0], self.b1], [self.bases[0], self.b2, self.w]):
            self.assertEqual(self.bca.fix_offset_final([0, 16, 32], path, 0,
                                                       self._col(0)), 0)


class TestAPlainBaseBesideAVirtualBase(unittest.TestCase):
    """``fix_offset_final``: a plain path of a class that *has* a hop.

    ``struct V { virtual void v(); }; struct B1 { virtual void b1(); };
    struct B2 { virtual void b2(); }; struct D : virtual V, B1, B2 { };`` --
    ``B1`` at 0, ``B2`` at ``+0x8``, ``V`` at ``+0x10`` and a hop.  The path
    ``D -> B2`` crosses no hop, so it was answered with the offset of its own
    subobject and never reached the rule that the vftable at 0 is the complete
    object's: ``B2`` was missing from ``D``'s own row (round 283).
    """

    def setUp(self):
        import pyclassinformer.msvc_rtti as msvc_rtti
        self.bca = object.__new__(msvc_rtti.RTTIBaseClassArray)
        self.bca.paths = {}
        self.v = bcd("V", mdisp=16, pdisp=8, ea=0x2000)
        self.b1 = bcd("B1", mdisp=0, ea=0x2100)
        self.b2 = bcd("B2", mdisp=8, ea=0x2200)
        self.bases = [bcd("D", nb_cbs=3, ea=0x1000), self.v, self.b1, self.b2]
        self.bca.bases = self.bases

    def _col(self, offset):
        return types.SimpleNamespace(
            offset=offset, name="D", chdea=0x5000,
            chd=types.SimpleNamespace(bca=types.SimpleNamespace(bases=self.bases)))

    def test_a_plain_path_joins_the_complete_objects_vftable(self):
        """``B2``'s path is on the row at 0 *and* on the one at ``+0x8``.

        Another row's parse still answers the offset the path sits at -- the
        JSON keeps those -- but only the two rows above show it.
        """
        path = [self.bases[0], self.b2]
        self.assertEqual(self.bca.fix_offset_final([0, 8, 16], path, 8,
                                                   self._col(0)), 0)
        self.assertEqual(self.bca.fix_offset_final([0, 8, 16], path, 8,
                                                   self._col(8)), 8)

    def test_a_virtual_path_joins_both_of_its_vftables(self):
        path = [self.bases[0], self.v]
        self.assertEqual(self.bca.fix_offset_final([0, 8, 16], path, 8,
                                                   self._col(0)), 0)
        self.assertEqual(self.bca.fix_offset_final([0, 8, 16], path, 8,
                                                   self._col(16)), 16)
        self.assertEqual(self.bca.fix_offset_final([0, 8, 16], path, 8,
                                                   self._col(8)), -1)

    def test_a_class_without_a_virtual_base_keeps_each_path_where_it_sits(self):
        """The rule is the hop's: ``D : L, R`` has no complete-object row to share."""
        left = bcd("L", mdisp=0, ea=0x3000)
        right = bcd("R", mdisp=8, ea=0x3100)
        bases = [bcd("D", nb_cbs=2, ea=0x1000), left, right]
        self.bca.bases = self.bases = bases
        self.assertEqual(self.bca.fix_offset_final(
            [0, 8], [bases[0], right], 8, self._col(0)), 8)
        self.assertEqual(self.bca.fix_offset_final(
            [0, 8], [bases[0], left], 0, self._col(0)), 0)


class TestTheTableOfTheHops(unittest.TestCase):
    """``vi_offsets``: where each virtual base's own vftable is.

    A virtual base never states its own offset -- ``mdisp`` stays 0 -- so the
    array is read for it: the vftables under it are stated by the bases inside
    it, and its own is the first of them, or the first vftable no entry claims.
    Round 277: a virtual base with two vftables of its own was given the vftable
    of the next hop, because the rule counted one vftable per hop.
    """

    def setUp(self):
        import pyclassinformer.msvc_rtti as msvc_rtti
        self.bca = object.__new__(msvc_rtti.RTTIBaseClassArray)
        self.bca.paths = {}

    def _col(self, bases, offset=0):
        self.bca.bases = bases
        return types.SimpleNamespace(offset=offset, name="D", chdeea=None,
                                     chd=types.SimpleNamespace(bca=self.bca))

    def test_one_vftable_per_hop(self):
        """``D : virtual V1, virtual V2``: the last two vftables, in order."""
        bases = [bcd("D", nb_cbs=2), bcd("V1", pdisp=8), bcd("V2", pdisp=8)]
        self.assertEqual(self.bca.vi_offsets(self._col(bases), [0, 16, 24]),
                         [16, 24])

    def test_a_hop_with_bases_inside_it_owns_the_first_of_their_vftables(self):
        """``V2 : A, B``: ``A`` at +0x18 and ``B`` at +0x20, so ``V2`` is +0x18."""
        bases = [bcd("D", nb_cbs=4), bcd("V1", pdisp=8),
                 bcd("V2", pdisp=8, nb_cbs=2), bcd("A", mdisp=24),
                 bcd("B", mdisp=32)]
        self.assertEqual(
            self.bca.vi_offsets(self._col(bases), [0, 16, 24, 32]), [16, 24])

    def test_a_plain_base_claims_the_vftable_it_states(self):
        """``M : B1, virtual V1``: ``B1`` at +0x10, the hop after it."""
        bases = [bcd("M", nb_cbs=2), bcd("B1", mdisp=16), bcd("V1", pdisp=8)]
        self.assertEqual(self.bca.vi_offsets(self._col(bases), [0, 16, 24]), [24])

    def test_a_hop_whose_subobject_starts_with_an_empty_base_has_none(self):
        """``V2 : A, B`` with ``A`` empty: the one vftable there is ``B``'s.

        ``A`` sits where ``V2``'s subobject starts and declares no virtual
        method, so nothing of ``V2``'s subobject is a vftable: the hop has none,
        and the vftable at ``B``'s offset belongs to ``B`` (round 278).
        """
        bases = [bcd("D", nb_cbs=3), bcd("V2", pdisp=8, nb_cbs=2),
                 bcd("A", mdisp=16), bcd("B", mdisp=24)]
        self.assertEqual(self.bca.vi_offsets(self._col(bases), [0, 24]), [None])
        # the unclaimed offset is not handed to the hop: ``B`` states it
        self.assertEqual(
            self.bca.fix_offset_final([0, 24], [bases[0], bases[1], bases[3]], 24,
                                      self._col(bases, offset=24)), 24)
        self.assertEqual(
            self.bca.fix_offset_final([0, 24], [bases[0], bases[1], bases[2]], 24,
                                      self._col(bases, offset=24)), -1)

    def test_a_hop_with_nothing_under_it_takes_the_next_free_vftable(self):
        """A damaged array with more hops than vftables leaves one of them out."""
        bases = [bcd("D", nb_cbs=2), bcd("V1", pdisp=8), bcd("V2", pdisp=8)]
        self.assertEqual(self.bca.vi_offsets(self._col(bases), [0, 16]), [16, None])

    def test_the_only_vftable_of_a_class_can_be_a_virtual_bases(self):
        """``D : virtual V`` with ``D`` declaring nothing: the vftable is at ``+8``.

        A class with no virtual method of its own has no vftable at 0, so the one
        its virtual base's subobject starts with is the only one it has -- and
        the rule that skipped the class's own offset has nothing to skip
        (round 280).
        """
        bases = [bcd("D", nb_cbs=1), bcd("V", pdisp=0)]
        self.assertEqual(self.bca.vi_offsets(self._col(bases), [8]), [8])
        # ... while a class with a vftable at 0 keeps it, as it did
        self.assertEqual(self.bca.vi_offsets(self._col(bases), [0, 8]), [8])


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

        ``offset=None`` is the default every renderer uses (``msvc_rtti.py:1819``,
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
        not a database (``msvc_rtti.py:1827``); the other half of the branch had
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



class TestTheBaseClassArrayOfAFixture(unittest.TestCase):
    """What the synthetic builder writes, and what MSVC writes: one array.

    The builder wrote the class and its *direct* bases, gave every entry after
    the class zero contained bases and put a repeated base at its first
    occurrence's offset -- an array no compiler emits.  A hierarchy three deep
    and a base class reachable twice therefore could not be described at all,
    and every test of the hierarchy machinery used a path at most two deep
    (round 274).
    """

    def test_a_chain_three_deep_counts_what_each_entry_contains(self):
        img, expected = harness.build(harness.CHAIN_CLASSES, x64=True)
        info = expected["classes"]["C"]
        contained = [img.img.read_uint(ea + 4, 4) for ea in info["bcds"]]
        offsets = [img.img.read_uint(ea + 8, 4) for ea in info["bcds"]]
        self.assertEqual(contained, [2, 1, 0])
        # one uniform inheritance chain: every subobject is at offset 0
        self.assertEqual(offsets, [0, 0, 0])

    def test_a_base_reachable_twice_is_written_twice(self):
        img, expected = harness.build(harness.DIAMOND_CLASSES, x64=True)
        info = expected["classes"]["D"]
        contained = [img.img.read_uint(ea + 4, 4) for ea in info["bcds"]]
        offsets = [img.img.read_uint(ea + 8, 4) for ea in info["bcds"]]
        # [D, L, Top, R, Top]: D contains four entries, L and R one each, and
        # the two Top subobjects sit at the offsets of the bases that hold them
        self.assertEqual(contained, [4, 1, 0, 1, 0])
        self.assertEqual(offsets, [0, 0, 0, 8, 8])


class TestAHierarchyThreeDeep(unittest.TestCase):
    """``C : B : A``: the path of the class, and what each surface makes of it."""

    def setUp(self):
        self.img, self.expected = harness.build(harness.CHAIN_CLASSES, x64=True)
        self.result = harness.quiet(harness.parse, self.img)
        import pyclassinformer.msvc_rtti as msvc_rtti
        self.msvc_rtti = msvc_rtti
        self.col = [col for col in self.result.values() if col.name == "C"][0]

    def test_the_path_holds_every_class_of_the_chain(self):
        paths = self.col.get_paths_by_offset()
        self.assertEqual([[bcd.name for bcd in path] for path in paths],
                         [["C", "B", "A"]])

    def test_each_entry_knows_its_depth_and_what_it_contains(self):
        path = self.col.get_paths_by_offset()[0]
        self.assertEqual([bcd.depth for bcd in path], [0, 1, 2])
        self.assertEqual([bcd.nb_cbs for bcd in path], [2, 1, 0])
        # the position of the entry in the array of the class, which is what
        # the JSON's "index" says: one array holds the whole hierarchy
        self.assertEqual([bcd.index for bcd in path], [0, 1, 2])

    def test_the_dump_and_the_list_show_the_chain(self):
        self.assertEqual(self.col.get_hierarchy_order(),
                         "C (0,-1,0) -> B (0,-1,0) -> A (0,-1,0)")
        import pyclassinformer.pci_report as pci_report
        self.assertEqual(pci_report.hierarchy_summary(self.col, self.result), "C: B, A")

    def test_the_tree_nests_one_folder_per_class(self):
        import pyclassinformer.mc_tree as mc_tree
        import pyclassinformer.method_classifier as method_classifier
        paths = method_classifier.get_base_classes(self.result)
        tree = mc_tree.show_mc_tree_t(self.result, paths)
        folders = [folder for folder, name in tree.dirspec.inodes]
        self.assertIn("/C/hierarchy/C (0,-1,0)/B (0,-1,0)/A (0,-1,0)/", folders)


class TestABaseReachableTwice(unittest.TestCase):
    """``D : L, R`` with both deriving from ``Top`` (a diamond, not virtual)."""

    def setUp(self):
        self.img, self.expected = harness.build(harness.DIAMOND_CLASSES, x64=True)
        self.result = harness.quiet(harness.parse, self.img)
        self.four = [col for col in self.result.values() if col.name == "D"]
        self.primary = [col for col in self.four if not col.offset][0]
        self.second = [col for col in self.four if col.offset][0]

    def test_the_class_has_one_path_per_subobject(self):
        paths = self.primary.paths
        self.assertEqual(sorted(paths), [0, 8])
        self.assertEqual([[bcd.name for bcd in path] for path in paths[0]],
                         [["D", "L", "Top"]])
        self.assertEqual([[bcd.name for bcd in path] for path in paths[8]],
                         [["D", "R", "Top"]])

    def test_each_vftable_reads_its_own_branch(self):
        self.assertEqual(self.primary.get_hierarchy_order(),
                         "D (0,-1,0) -> L (0,-1,0) -> Top (0,-1,0)")
        self.assertEqual(self.second.get_hierarchy_order(),
                         "D (0,-1,0) -> R (8,-1,0) -> Top (8,-1,0)")

    def test_the_vftable_of_a_subobject_belongs_to_the_shallowest_base_there(self):
        """``R`` is at +0x8 and so is the ``Top`` inside it; the vftable is ``R``'s."""
        self.assertEqual(self.second.get_owner_name(self.result), "R")
        import pyclassinformer.pci_annotate as pci_annotate
        import pyclassinformer.pci_report as pci_report
        self.assertEqual(pci_annotate.subobject_name(self.second), "R at +0x8")
        self.assertEqual(pci_report.hierarchy_summary(self.second, self.result), "R: Top")

    def test_the_class_reaches_top_through_both_bases(self):
        names = [bcd.name for bcd in self.primary.bases]
        self.assertEqual(names, ["D", "L", "Top", "R", "Top"])
        self.assertEqual(self.primary.nb_bases, 5)


class TestAVirtualBase(unittest.TestCase):
    """``D : virtual V1, virtual V2``: a class that shares two virtual bases.

    In MSVC's x64 layout the two hops of ``D``'s array read ``mdisp 0, pdisp 8``
    with ``vdisp`` 0 and 4: a virtual base has no offset of its own (the
    displacement lives in the vbtable the vbptr at +0x8 points at), so the
    array cannot say by offset which vftable is which.  Until round 275 the
    parser decided it by the order it scanned the vftables in: the first path
    it met was handed to every vftable of the class after the first, so ``D``
    listed ``D: V1`` on every surface, the vftable at +0x18 was named ``V1``,
    and ``V2`` -- an entry of the array -- appeared nowhere at all.  The array
    is read now: the class's own vftable carries every virtual base, and the
    n-th hop has the n-th of the last vftables, which is where MSVC lays the
    virtual bases out (``harness.VI_CLASSES``).
    """

    def setUp(self):
        self.img, self.expected = harness.build(harness.VI_CLASSES, x64=True)
        self.result = harness.quiet(harness.parse, self.img)
        import pyclassinformer.msvc_rtti as msvc_rtti
        import pyclassinformer.pci_annotate as pci_annotate
        import pyclassinformer.pci_report as pci_report
        self.msvc_rtti = msvc_rtti
        self.ann = pci_annotate
        self.report = pci_report

    def rows(self, name):
        """The locators of ``name``, in offset order."""
        return sorted([col for col in self.result.values() if col.name == name],
                      key=lambda col: col.offset)

    def test_the_class_holds_a_path_for_every_virtual_base(self):
        primary = self.rows("D")[0]
        self.assertEqual(sorted(primary.paths), [0])
        self.assertEqual([[bcd.name for bcd in path] for path in primary.paths[0]],
                         [["D", "V1"], ["D", "V2"]])
        self.assertEqual(primary.get_hierarchy_order(),
                         "D (0,-1,0) -> V1 (0,8,0), D (0,-1,0) -> V2 (0,8,4)")

    def test_each_virtual_base_has_the_vftable_of_its_own_subobject(self):
        first, second, third = self.rows("D")
        self.assertEqual((first.offset, second.offset, third.offset), (0, 0x10, 0x18))
        self.assertEqual(first.get_owner_name(self.result), "D")
        self.assertEqual(second.get_owner_name(self.result), "V1")
        self.assertEqual(third.get_owner_name(self.result), "V2")

    def test_the_dump_names_the_base_of_each_subobject(self):
        text = self.msvc_rtti.rtti_parser.render(self.result)
        self.assertIn("vftable 0x{:x} (D +0x10, vftable of V1)".format(
            [vtable for vtable, col in self.result.items()
             if col.name == "D" and col.offset == 0x10][0]), text)
        self.assertIn("vftable 0x{:x} (D +0x18, vftable of V2)".format(
            [vtable for vtable, col in self.result.items()
             if col.name == "D" and col.offset == 0x18][0]), text)
        # ...and the class's own line lists both paths, not just the first
        self.assertIn("hierarchy: D (0,-1,0) -> V1 (0,8,0), D (0,-1,0) -> V2 (0,8,4)",
                      text)

    def test_no_vftable_of_the_class_is_left_without_a_hierarchy(self):
        for col in self.rows("D") + self.rows("E") + self.rows("M"):
            self.assertTrue(col.get_paths_by_offset(), hex(col.offset))
            self.assertTrue(self.report.hierarchy_summary(col, self.result), col.offset)

    def test_a_hop_at_the_end_of_a_longer_chain(self):
        """``E : D``: the chain is ``E (0,-1,0) -> D (0,-1,0) -> V (0,8,4)``."""
        primary, first, second = self.rows("E")
        self.assertEqual(primary.get_hierarchy_order(),
                         "E (0,-1,0) -> D (0,-1,0) -> V1 (0,8,0), "
                         "E (0,-1,0) -> D (0,-1,0) -> V2 (0,8,4)")
        self.assertEqual(self.report.hierarchy_summary(primary, self.result),
                         "E: D, V1, V2")
        self.assertEqual(first.get_owner_name(self.result), "V1")
        self.assertEqual(second.get_owner_name(self.result), "V2")

    def test_a_plain_base_keeps_the_vftable_between_the_two(self):
        """``M : B1, virtual V1``: ``B1`` at +0x10, the virtual base at +0x18.

        ``M``'s own row carries the whole hierarchy, ``B1`` too -- the test read
        ``M: V1`` until round 283, which was the defect: a path that crosses no
        hop was answered with the offset of its own subobject before the rule
        that the vftable at 0 is the complete object's, so ``B1`` fell off the
        row at 0 and stayed only on its own.
        """
        primary, plain, virtual = self.rows("M")
        self.assertEqual(self.report.hierarchy_summary(primary, self.result),
                         "M: B1, V1")
        self.assertEqual(plain.get_owner_name(self.result), "B1")
        self.assertEqual(self.ann.subobject_name(plain), "B1 at +0x10")
        self.assertEqual(virtual.get_owner_name(self.result), "V1")
        self.assertEqual(self.ann.subobject_name(virtual), "V1 at +0x18")

    def test_the_json_files_both_paths_of_the_class(self):
        primary = self.rows("D")[0]
        vtable = [ea for ea, col in self.result.items() if col is primary][0]
        d = self.report.vftable_to_dict(primary, vtable, self.result)
        self.assertEqual(d["owner"], "D")
        self.assertEqual([[bcd["class"] for bcd in path] for path in d["hierarchy"]],
                         [["D", "V1"], ["D", "V2"]])
        # the class's whole hierarchy, which is what the port file reads
        every = [(item["offset"], item["path"]) for item in d["all_hierarchy_paths"]]
        self.assertIn((0, ["D", "V1"]), every)
        self.assertIn((0, ["D", "V2"]), every)

    def test_the_tree_puts_each_vftable_under_the_class_that_owns_it(self):
        import pyclassinformer.mc_tree as mc_tree
        import pyclassinformer.method_classifier as method_classifier
        paths = method_classifier.get_base_classes(self.result)
        tree = mc_tree.show_mc_tree_t(self.result, paths)
        names = [name for folder, name in tree.dirspec.inodes if name.startswith("vtable__D")]
        self.assertIn("vtable__D for V1 (+0x10)", names)
        self.assertIn("vtable__D for V2 (+0x18)", names)

    def test_the_fixture_writes_the_hop_of_a_real_msvc_layout(self):
        """The numbers above come from the image, not from the test."""
        info = self.expected["classes"]["D"]
        bcds = [self.img.img.read_uint(ea + 8, 4) for ea in info["bcds"]]
        pdisp = [self.img.img.read_uint(ea + 12, 4) for ea in info["bcds"]]
        vdisp = [self.img.img.read_uint(ea + 16, 4) for ea in info["bcds"]]
        # a virtual base has no offset of its own, and the array keeps its hop
        self.assertEqual(bcds, [0, 0, 0])
        self.assertEqual(pdisp, [0xFFFFFFFF, 8, 8])
        self.assertEqual(vdisp, [0, 0, 4])


class TestABaseClassInsideAVirtualBase(unittest.TestCase):
    """``V2 : P`` in ``D : virtual V1, virtual V2``: a virtual base that has a
    base class of its own.

    The base class array of ``D`` lists ``V2`` with its hop (``mdisp`` 0) and
    ``P`` -- a plain entry -- at ``+0x18``, the offset of ``V2``'s subobject,
    which ``V2``'s own entry never states.  The parser answered every surface
    with the *last* entry of the path (round 275): the vftable at ``+0x18``
    kept no path at all, its row read ``D`` instead of ``V2``, its hierarchy was
    empty, the comment said ``D at +0x18``, the path of ``V2`` joined the row of
    ``V1``, and the parser printed its "paths list ... empty" warning about a
    class the fixture had built on purpose.
    """

    def setUp(self):
        self.img, self.expected = harness.build(harness.VI_INNER_CLASSES, x64=True)
        self.result, self.output = harness.capture_stdout(harness.parse, self.img)
        import pyclassinformer.msvc_rtti as msvc_rtti
        import pyclassinformer.pci_annotate as pci_annotate
        import pyclassinformer.pci_report as pci_report
        self.msvc_rtti = msvc_rtti
        self.ann = pci_annotate
        self.report = pci_report

    def rows(self, name):
        return sorted([col for col in self.result.values() if col.name == name],
                      key=lambda col: col.offset)

    def test_the_array_places_the_inner_base_at_the_virtual_one(self):
        primary = self.rows("D")[0]
        self.assertEqual([(bcd.name, bcd.pmd, bcd.nb_cbs) for bcd in primary.bases],
                         [("D", "(0,-1,0)", 3), ("V1", "(0,8,0)", 0),
                          ("V2", "(0,8,4)", 1), ("P", "(24,-1,0)", 0)])

    def test_no_vftable_of_the_class_is_left_without_a_path(self):
        for col in self.rows("D"):
            self.assertTrue(col.get_paths_by_offset(), hex(col.offset))
            self.assertTrue(self.report.hierarchy_summary(col, self.result),
                            hex(col.offset))
        self.assertNotIn("paths list", self.output)

    def test_the_virtual_base_keeps_the_vftable_of_its_subobject(self):
        primary, virtual1, virtual2 = self.rows("D")
        self.assertEqual(primary.get_owner_name(self.result), "D")
        self.assertEqual(virtual1.get_owner_name(self.result), "V1")
        self.assertEqual(virtual2.get_owner_name(self.result), "V2")
        self.assertEqual(self.ann.subobject_name(virtual1), "V1 at +0x10")
        self.assertEqual(self.ann.subobject_name(virtual2), "V2 at +0x18")

    def test_the_path_below_a_virtual_base_belongs_to_that_base(self):
        primary, virtual1, virtual2 = self.rows("D")
        self.assertEqual(primary.get_hierarchy_order(),
                         "D (0,-1,0) -> V1 (0,8,0), "
                         "D (0,-1,0) -> V2 (0,8,4) -> P (24,-1,0)")
        self.assertEqual(virtual1.get_hierarchy_order(), "D (0,-1,0) -> V1 (0,8,0)")
        self.assertEqual(virtual2.get_hierarchy_order(),
                         "D (0,-1,0) -> V2 (0,8,4) -> P (24,-1,0)")

    def test_the_class_names_every_class_of_the_object(self):
        primary = self.rows("D")[0]
        self.assertEqual(self.report.hierarchy_summary(primary, self.result),
                         "D: V1, V2, P")
        self.assertEqual(self.report.hierarchy_summary(self.rows("D")[1], self.result),
                         "V1")
        self.assertEqual(self.report.hierarchy_summary(self.rows("D")[2], self.result),
                         "V2: P")

    def test_the_dump_names_the_virtual_base_of_the_subobject(self):
        text = self.msvc_rtti.rtti_parser.render(self.result)
        for offset, name in ((0x10, "V1"), (0x18, "V2")):
            vtable = [ea for ea, col in self.result.items()
                      if col.name == "D" and col.offset == offset][0]
            self.assertIn("vftable 0x{:x} (D +0x{:x}, vftable of {})".format(
                vtable, offset, name), text)
        self.assertIn("hierarchy: D (0,-1,0) -> V2 (0,8,4) -> P (24,-1,0)", text)

    def test_the_fixture_writes_the_offset_a_virtual_base_never_states(self):
        """The numbers above come from the image, not from the test."""
        info = self.expected["classes"]["D"]
        bcds = [self.img.img.read_uint(ea + 8, 4) for ea in info["bcds"]]
        pdisp = [self.img.img.read_uint(ea + 12, 4) for ea in info["bcds"]]
        vdisp = [self.img.img.read_uint(ea + 16, 4) for ea in info["bcds"]]
        self.assertEqual(bcds, [0, 0, 0, 0x18])
        self.assertEqual(pdisp, [0xFFFFFFFF, 8, 8, 0xFFFFFFFF])
        self.assertEqual(vdisp, [0, 0, 4, 0])


class TestAVirtualBaseWithTwoVftables(unittest.TestCase):
    """``V2 : A, B`` in ``D : virtual V1, virtual V2``: two hops, four vftables.

    The object ends with ``V1``'s subobject at ``+0x10`` and ``V2``'s at
    ``+0x18``, and ``V2``'s holds two vftables: ``A``'s at ``+0x18`` (which is
    ``V2``'s own) and ``B``'s at ``+0x20``.  The rule of round 275 counted one
    vftable per hop and gave the last two to the hops in order, so ``V1``'s row
    kept no path (the parser printed its "paths list ... is empty" warning),
    ``+0x18`` was named ``V1`` and ``+0x20`` was named ``V2`` on every surface,
    while the array says ``A`` sits at ``+0x18`` and ``B`` at ``+0x20``
    (round 277).
    """

    def setUp(self):
        self.img, self.expected = harness.build(harness.VI_MULTI_CLASSES, x64=True)
        self.result, self.output = harness.capture_stdout(harness.parse, self.img)
        import pyclassinformer.msvc_rtti as msvc_rtti
        import pyclassinformer.pci_annotate as pci_annotate
        import pyclassinformer.pci_report as pci_report
        self.msvc_rtti = msvc_rtti
        self.ann = pci_annotate
        self.report = pci_report

    def rows(self, name):
        return sorted([col for col in self.result.values() if col.name == name],
                      key=lambda col: col.offset)

    def test_no_vftable_of_the_class_is_left_without_a_path(self):
        rows = self.rows("D")
        self.assertEqual(len(rows), 4)
        for col in rows:
            self.assertTrue(col.get_paths_by_offset(), hex(col.offset))
            self.assertTrue(self.report.hierarchy_summary(col, self.result),
                            hex(col.offset))
        self.assertNotIn("paths list", self.output)

    def test_the_array_places_both_bases_inside_the_virtual_one(self):
        primary = self.rows("D")[0]
        self.assertEqual([(bcd.name, bcd.pmd, bcd.nb_cbs) for bcd in primary.bases],
                         [("D", "(0,-1,0)", 4), ("V1", "(0,8,0)", 0),
                          ("V2", "(0,8,4)", 2), ("A", "(24,-1,0)", 0),
                          ("B", "(32,-1,0)", 0)])

    def test_the_virtual_base_keeps_the_vftable_of_its_subobject(self):
        rows = self.rows("D")
        self.assertEqual([col.get_owner_name(self.result) for col in rows],
                         ["D", "V1", "V2", "B"])
        self.assertEqual([self.ann.subobject_name(col) for col in rows],
                         ["", "V1 at +0x10", "V2 at +0x18", "B at +0x20"])

    def test_the_path_below_a_virtual_base_belongs_to_that_base(self):
        self.assertEqual([col.get_hierarchy_order() for col in self.rows("D")], [
            "D (0,-1,0) -> V1 (0,8,0), D (0,-1,0) -> V2 (0,8,4) -> A (24,-1,0), "
            "D (0,-1,0) -> V2 (0,8,4) -> B (32,-1,0)",
            "D (0,-1,0) -> V1 (0,8,0)",
            "D (0,-1,0) -> V2 (0,8,4) -> A (24,-1,0)",
            "D (0,-1,0) -> V2 (0,8,4) -> B (32,-1,0)"])

    def test_the_class_names_every_class_of_the_object(self):
        self.assertEqual([self.report.hierarchy_summary(col, self.result)
                          for col in self.rows("D")],
                         ["D: V1, V2, A, B", "V1", "V2: A", "B"])

    def test_the_dump_names_each_subobject(self):
        text = self.msvc_rtti.rtti_parser.render(self.result)
        for offset, name in ((0x10, "V1"), (0x18, "V2"), (0x20, "B")):
            vtable = [ea for ea, col in self.result.items()
                      if col.name == "D" and col.offset == offset][0]
            self.assertIn("vftable 0x{:x} (D +0x{:x}, vftable of {})".format(
                vtable, offset, name), text)

    def test_the_fixture_writes_the_two_offsets_the_hops_do_not_state(self):
        """The numbers above come from the image, not from the test."""
        info = self.expected["classes"]["D"]
        bcds = [self.img.img.read_uint(ea + 8, 4) for ea in info["bcds"]]
        pdisp = [self.img.img.read_uint(ea + 12, 4) for ea in info["bcds"]]
        vdisp = [self.img.img.read_uint(ea + 16, 4) for ea in info["bcds"]]
        self.assertEqual(bcds, [0, 0, 0, 0x18, 0x20])
        self.assertEqual(pdisp, [0xFFFFFFFF, 8, 8, 0xFFFFFFFF, 0xFFFFFFFF])
        self.assertEqual(vdisp, [0, 0, 4, 0, 0])


class TestAVirtualBaseThatStartsWithAnEmptyBase(unittest.TestCase):
    """``V2 : A, B`` with ``A`` empty, inside ``D : virtual V2``: no vftable at the start.

    ``A`` occupies the first bytes of ``V2``'s subobject and declares no virtual
    method, so the subobject's only vftable is ``B``'s at ``+0x18`` and ``V2``
    has none of its own -- the class has two vftables, not three, and the second
    row is ``B``'s.  Until round 278 the table of the hops gave ``B``'s vftable
    to ``V2``: the hop took the first vftable its contents *claimed* without
    asking whether its subobject starts with one, so the dump titled the row
    ``vftable of V2``, the list read ``V2: A, B``, the CSV and the JSON said
    ``V2``, the tree wrote ``vtable__D for V2 (+0x18)`` and the comment said
    ``V2 at +0x18`` -- while ``A``'s path, which no vftable of the class should
    carry, joined the row as well.
    """

    def setUp(self):
        self.img, self.expected = harness.build(harness.VI_EMPTY_BASE_CLASSES, x64=True)
        self.result, self.output = harness.capture_stdout(harness.parse, self.img)
        import pyclassinformer.msvc_rtti as msvc_rtti
        import pyclassinformer.pci_annotate as pci_annotate
        import pyclassinformer.pci_report as pci_report
        self.msvc_rtti = msvc_rtti
        self.ann = pci_annotate
        self.report = pci_report

    def rows(self, name):
        return sorted([col for col in self.result.values() if col.name == name],
                      key=lambda col: col.offset)

    def test_the_class_has_two_vftables_and_the_second_is_the_inner_base_s(self):
        self.assertEqual([col.offset for col in self.rows("D")], [0, 0x18])
        self.assertEqual([col.get_owner_name(self.result) for col in self.rows("D")],
                         ["D", "B"])
        self.assertEqual([self.ann.subobject_name(col) for col in self.rows("D")],
                         ["", "B at +0x18"])

    def test_the_empty_base_keeps_no_path_of_its_own(self):
        """``A`` is at ``+0x10`` and nothing of the class is a vftable there."""
        self.assertEqual([col.get_hierarchy_order() for col in self.rows("D")], [
            "D (0,-1,0) -> V2 (0,8,0) -> A (16,-1,0), "
            "D (0,-1,0) -> V2 (0,8,0) -> B (24,-1,0)",
            "D (0,-1,0) -> V2 (0,8,0) -> B (24,-1,0)"])
        self.assertEqual([len(col.get_paths_by_offset()) for col in self.rows("D")],
                         [2, 1])
        self.assertNotIn("paths list", self.output)

    def test_the_class_names_the_empty_base_all_the_same(self):
        self.assertEqual([self.report.hierarchy_summary(col, self.result)
                          for col in self.rows("D")], ["D: V2, A, B", "B"])

    def test_the_dump_names_the_row_after_the_base_that_states_it(self):
        text = self.msvc_rtti.rtti_parser.render(self.result)
        vtable = self.rows("D")[1].vftable
        self.assertIn("vftable 0x{:x} (D +0x18, vftable of B)".format(vtable), text)
        self.assertIn("hierarchy: D (0,-1,0) -> V2 (0,8,0) -> B (24,-1,0)", text)

    def test_the_fixture_writes_the_empty_base_at_the_start(self):
        """The numbers above come from the image, not from the test."""
        info = self.expected["classes"]["D"]
        bcds = [self.img.img.read_uint(ea + 8, 4) for ea in info["bcds"]]
        pdisp = [self.img.img.read_uint(ea + 12, 4) for ea in info["bcds"]]
        vdisp = [self.img.img.read_uint(ea + 16, 4) for ea in info["bcds"]]
        self.assertEqual(bcds, [0, 0, 0x10, 0x18])
        self.assertEqual(pdisp, [0xFFFFFFFF, 8, 0xFFFFFFFF, 0xFFFFFFFF])
        self.assertEqual(vdisp, [0, 0, 0, 0])

    def test_the_other_width_answers_the_same(self):
        img, _expected = harness.build(harness.VI_EMPTY_BASE_CLASSES, x64=False)
        result = harness.quiet(harness.parse, img)
        rows = sorted([col for col in result.values() if col.name == "D"],
                      key=lambda col: col.offset)
        self.assertEqual([col.offset for col in rows], [0, 0x18])
        self.assertEqual([col.get_owner_name(result) for col in rows], ["D", "B"])
        self.assertEqual([self.ann.subobject_name(col) for col in rows],
                         ["", "B at +0x18"])


class TestAVirtualBaseInsideAVirtualBase(unittest.TestCase):
    """``V2 : virtual W`` in ``D : virtual V2``: one path, two hops, three rows.

    ``V2``'s subobject starts at ``+0x10`` and holds its own vftable there, its
    vbtable at ``+0x18`` and ``W`` at ``+0x20``, so the class has three vftables
    and the array two hops -- one for ``V2``, one for ``W`` -- while the class
    has a single path, ``[D, V2, W]``, which crosses both.  Until round 279 the
    path was offered to the vftable of the *deepest* hop alone: ``V2``'s row kept
    no path at all, so its column, the CSV's ``Owner``, the JSON and the tree
    named ``D``, the comment read ``D at +0x10``, and the parser warned that it
    was dispatching paths it could not place.
    """

    def setUp(self):
        self.img, self.expected = harness.build(harness.VI_NESTED_CLASSES, x64=True)
        self.result, self.output = harness.capture_stdout(harness.parse, self.img)
        import pyclassinformer.msvc_rtti as msvc_rtti
        import pyclassinformer.pci_annotate as pci_annotate
        import pyclassinformer.pci_report as pci_report
        self.msvc_rtti = msvc_rtti
        self.ann = pci_annotate
        self.report = pci_report

    def rows(self, name):
        return sorted([col for col in self.result.values() if col.name == name],
                      key=lambda col: col.offset)

    def test_the_class_has_three_vftables_one_per_row(self):
        self.assertEqual([col.offset for col in self.rows("D")], [0, 0x10, 0x20])
        self.assertEqual([col.get_owner_name(self.result) for col in self.rows("D")],
                         ["D", "V2", "W"])
        self.assertEqual([self.ann.subobject_name(col) for col in self.rows("D")],
                         ["", "V2 at +0x10", "W at +0x20"])

    def test_the_single_path_of_the_class_joins_both_hops(self):
        self.assertEqual([col.get_hierarchy_order() for col in self.rows("D")], [
            "D (0,-1,0) -> V2 (0,8,0) -> W (16,8,0)"] * 3)
        self.assertEqual([len(col.get_paths_by_offset()) for col in self.rows("D")],
                         [1, 1, 1])
        self.assertNotIn("paths list", self.output)

    def test_the_column_of_each_row_starts_at_its_own_subobject(self):
        self.assertEqual([self.report.hierarchy_summary(col, self.result)
                          for col in self.rows("D")], ["D: V2, W", "V2: W", "W"])

    def test_the_dump_names_the_row_after_the_hop_it_starts_in(self):
        text = self.msvc_rtti.rtti_parser.render(self.result)
        rows = self.rows("D")
        self.assertIn("vftable 0x{:x} (D +0x10, vftable of V2)".format(rows[1].vftable),
                      text)
        self.assertIn("vftable 0x{:x} (D +0x20, vftable of W)".format(rows[2].vftable),
                      text)

    def test_the_fixture_writes_two_hops_and_one_path(self):
        """The numbers above come from the image, not from the test."""
        info = self.expected["classes"]["D"]
        bcds = [self.img.img.read_uint(ea + 8, 4) for ea in info["bcds"]]
        pdisp = [self.img.img.read_uint(ea + 12, 4) for ea in info["bcds"]]
        vdisp = [self.img.img.read_uint(ea + 16, 4) for ea in info["bcds"]]
        self.assertEqual(bcds, [0, 0, 0x10])
        self.assertEqual(pdisp, [0xFFFFFFFF, 8, 8])
        self.assertEqual(vdisp, [0, 0, 0])

    def test_the_other_width_answers_the_same(self):
        img, _expected = harness.build(harness.VI_NESTED_CLASSES, x64=False)
        result = harness.quiet(harness.parse, img)
        rows = sorted([col for col in result.values() if col.name == "D"],
                      key=lambda col: col.offset)
        self.assertEqual([col.offset for col in rows], [0, 0x10, 0x20])
        self.assertEqual([col.get_owner_name(result) for col in rows],
                         ["D", "V2", "W"])
        self.assertEqual([self.ann.subobject_name(col) for col in rows],
                         ["", "V2 at +0x10", "W at +0x20"])


class TestAClassWhoseOnlyVftableIsItsVirtualBases(unittest.TestCase):
    """``D : virtual V`` with ``D`` declaring nothing: one row, at ``+0x8``.

    ``D`` has no virtual method of its own, so its object starts with the vbtable
    and its *only* vftable -- at ``+0x8`` -- is the one ``V``'s subobject starts
    with.  ``M : D`` is the same object under a plain base.  Until round 280 the
    parser read such a vftable as the class's own and asked the array for an
    entry that states ``+0x8``: no entry does, a virtual base never states its
    own offset, so both rows kept no path.  The column, the CSV's ``Owner``, the
    JSON and the tree named the class, the comment read ``D at +0x8``, and the
    parser warned that it was dispatching a path it could not place.
    """

    def setUp(self):
        self.img, self.expected = harness.build(harness.VI_NO_OWN_VFTABLE_CLASSES, x64=True)
        self.result, self.output = harness.capture_stdout(harness.parse, self.img)
        import pyclassinformer.msvc_rtti as msvc_rtti
        import pyclassinformer.pci_annotate as pci_annotate
        import pyclassinformer.pci_report as pci_report
        self.msvc_rtti = msvc_rtti
        self.ann = pci_annotate
        self.report = pci_report

    def rows(self, name):
        return sorted([col for col in self.result.values() if col.name == name],
                      key=lambda col: col.offset)

    def test_the_class_has_one_row_at_the_offset_of_its_virtual_base(self):
        self.assertEqual([col.offset for col in self.rows("D")], [0x8])
        self.assertEqual([col.get_owner_name(self.result) for col in self.rows("D")],
                         ["V"])
        self.assertEqual([self.ann.subobject_name(col) for col in self.rows("D")],
                         ["V at +0x8"])

    def test_the_only_vftable_of_the_class_carries_its_path(self):
        self.assertEqual([col.get_hierarchy_order() for col in self.rows("D")],
                         ["D (0,-1,0) -> V (0,0,0)"])
        self.assertEqual([len(col.get_paths_by_offset()) for col in self.rows("D")],
                         [1])
        self.assertNotIn("paths list", self.output)

    def test_the_column_of_the_row_starts_at_the_subobject(self):
        self.assertEqual([self.report.hierarchy_summary(col, self.result)
                          for col in self.rows("D")], ["V"])

    def test_the_plain_derived_class_answers_the_same(self):
        self.assertEqual([col.offset for col in self.rows("M")], [0x8])
        self.assertEqual([col.get_owner_name(self.result) for col in self.rows("M")],
                         ["V"])
        self.assertEqual([self.ann.subobject_name(col) for col in self.rows("M")],
                         ["V at +0x8"])
        self.assertEqual([col.get_hierarchy_order() for col in self.rows("M")],
                         ["M (0,-1,0) -> D (0,-1,0) -> V (0,0,0)"])
        self.assertEqual([self.report.hierarchy_summary(col, self.result)
                          for col in self.rows("M")], ["V"])

    def test_the_dump_names_the_row_after_the_base(self):
        text = self.msvc_rtti.rtti_parser.render(self.result)
        for name in ("D", "M"):
            row = self.rows(name)[0]
            self.assertIn("vftable 0x{:x} ({} +0x8, vftable of V)".format(
                row.vftable, name), text)

    def test_the_fixture_writes_the_only_vftable_at_the_virtual_base(self):
        """The numbers above come from the image, not from the test."""
        entries = [entry for entry in self.expected["vftables"].values()
                   if entry["class"] in ("D", "M")]
        self.assertEqual(sorted(entry["offset"] for entry in entries), [8, 8])
        info = self.expected["classes"]["D"]
        bcds = [self.img.img.read_uint(ea + 8, 4) for ea in info["bcds"]]
        pdisp = [self.img.img.read_uint(ea + 12, 4) for ea in info["bcds"]]
        self.assertEqual(bcds, [0, 0])
        self.assertEqual(pdisp, [0xFFFFFFFF, 0])

    def test_the_other_width_answers_the_same(self):
        img, _expected = harness.build(harness.VI_NO_OWN_VFTABLE_CLASSES, x64=False)
        result = harness.quiet(harness.parse, img)
        for name in ("D", "M"):
            rows = sorted([col for col in result.values() if col.name == name],
                          key=lambda col: col.offset)
            self.assertEqual([col.offset for col in rows], [0x8])
            self.assertEqual([col.get_owner_name(result) for col in rows], ["V"])
            self.assertEqual([self.ann.subobject_name(col) for col in rows],
                             ["V at +0x8"])
            self.assertEqual([len(col.get_paths_by_offset()) for col in rows], [1])


class TestAClassWhoseVftablesAreItsVirtualBases(unittest.TestCase):
    """``D : virtual V1, virtual V2`` with ``D`` declaring nothing: two rows.

    The class has no virtual method of its own, so its object starts with the
    vbtable: ``V1``'s subobject -- with its vftable -- sits at ``+0x8`` and
    ``V2``'s at ``+0x10``, and the class has **no vftable at 0**.  Until round
    281 the rule that the class's own vftable carries every path read the lowest
    vftable as that one, so the row at ``+0x8`` carried the path of ``V2`` as
    well: its ``Hierarchy Order`` listed two paths, its ``Hierarchy`` cell read
    ``V1: V2`` -- a base class ``V1`` does not have -- and the CSV's ``Owner``,
    the JSON's ``owner`` and the tree's row agreed with both.
    """

    def setUp(self):
        self.img, self.expected = harness.build(harness.VI_ONLY_VIRTUAL_VFTABLES_CLASSES,
                                                x64=True)
        self.result, self.output = harness.capture_stdout(harness.parse, self.img)
        import pyclassinformer.msvc_rtti as msvc_rtti
        import pyclassinformer.pci_annotate as pci_annotate
        import pyclassinformer.pci_report as pci_report
        self.msvc_rtti = msvc_rtti
        self.ann = pci_annotate
        self.report = pci_report

    def rows(self, name):
        return sorted([col for col in self.result.values() if col.name == name],
                      key=lambda col: col.offset)

    def test_the_class_has_a_row_per_virtual_base(self):
        self.assertEqual([col.offset for col in self.rows("D")], [0x8, 0x10])
        self.assertEqual([col.get_owner_name(self.result) for col in self.rows("D")],
                         ["V1", "V2"])
        self.assertEqual([self.ann.subobject_name(col) for col in self.rows("D")],
                         ["V1 at +0x8", "V2 at +0x10"])

    def test_each_row_carries_its_own_path(self):
        self.assertEqual([[[b.name for b in path] for path in col.get_paths_by_offset()]
                          for col in self.rows("D")], [[["D", "V1"]], [["D", "V2"]]])
        self.assertEqual([col.get_hierarchy_order() for col in self.rows("D")],
                         ["D (0,-1,0) -> V1 (0,0,0)", "D (0,-1,0) -> V2 (0,0,4)"])
        self.assertNotIn("paths list", self.output)

    def test_the_column_names_only_the_subobjects_under_the_vftable(self):
        self.assertEqual([self.report.hierarchy_summary(col, self.result)
                          for col in self.rows("D")], ["V1", "V2"])

    def test_the_dump_names_each_row_after_its_hop(self):
        text = self.msvc_rtti.rtti_parser.render(self.result)
        for name, offset in (("V1", 0x8), ("V2", 0x10)):
            row = [col for col in self.rows("D") if col.offset == offset][0]
            self.assertIn("vftable 0x{:x} (D +0x{:x}, vftable of {})".format(
                row.vftable, offset, name), text)

    def test_the_fixture_writes_no_vftable_at_zero(self):
        """The numbers above come from the image, not from the test."""
        info = self.expected["classes"]["D"]
        bcds = [self.img.img.read_uint(ea + 8, 4) for ea in info["bcds"]]
        pdisp = [self.img.img.read_uint(ea + 12, 4) for ea in info["bcds"]]
        vdisp = [self.img.img.read_uint(ea + 16, 4) for ea in info["bcds"]]
        self.assertEqual(bcds, [0, 0, 0])
        self.assertEqual(pdisp, [0xFFFFFFFF, 0, 0])
        self.assertEqual(vdisp, [0, 0, 4])
        entries = [entry for entry in self.expected["vftables"].values()
                   if entry["class"] == "D"]
        self.assertEqual(sorted(entry["offset"] for entry in entries), [0x8, 0x10])

    def test_the_other_width_answers_the_same(self):
        img, _expected = harness.build(harness.VI_ONLY_VIRTUAL_VFTABLES_CLASSES,
                                       x64=False)
        result = harness.quiet(harness.parse, img)
        rows = sorted([col for col in result.values() if col.name == "D"],
                      key=lambda col: col.offset)
        self.assertEqual([col.offset for col in rows], [0x8, 0x10])
        self.assertEqual([col.get_owner_name(result) for col in rows], ["V1", "V2"])
        self.assertEqual([self.report.hierarchy_summary(col, result) for col in rows],
                         ["V1", "V2"])
        self.assertEqual([len(col.get_paths_by_offset()) for col in rows], [1, 1])


class TestAPlainBaseThatHasAVirtualBase(unittest.TestCase):
    """``D : B1, B2`` where ``B2 : virtual W``: the row at ``+0x10`` is B2's.

    The base class array states ``B2`` at ``+0x10`` (``mdisp`` 16) and ``W`` at
    ``+0x20`` (a hop), so ``D`` has three vftables: its own at 0, ``B2``'s at
    ``+0x10`` and ``W``'s at ``+0x20``.  Until round 282 the parser asked only
    the *leaf* of a path for its offset: ``B2`` is an entry in the middle of
    ``D -> B2 -> W``, so the row at ``+0x10`` kept no path.  Its ``Hierarchy``
    cell, the CSV's ``Owner``, the JSON's ``owner`` and the tree's row named
    ``D``, its comment read ``D at +0x10``, and the parse printed its
    "Dispatching class hierarchy paths" warning.
    """

    def setUp(self):
        self.img, self.expected = harness.build(harness.MI_VIRTUAL_BASE_CLASSES, x64=True)
        self.result, self.output = harness.capture_stdout(harness.parse, self.img)
        import pyclassinformer.msvc_rtti as msvc_rtti
        import pyclassinformer.pci_annotate as pci_annotate
        import pyclassinformer.pci_report as pci_report
        self.msvc_rtti = msvc_rtti
        self.ann = pci_annotate
        self.report = pci_report

    def rows(self, name):
        return sorted([col for col in self.result.values() if col.name == name],
                      key=lambda col: col.offset)

    def test_the_class_has_a_row_per_vftable(self):
        self.assertEqual([col.offset for col in self.rows("D")], [0, 0x10, 0x20])
        self.assertEqual([col.get_owner_name(self.result) for col in self.rows("D")],
                         ["D", "B2", "W"])
        self.assertEqual([self.ann.subobject_name(col) for col in self.rows("D")],
                         ["", "B2 at +0x10", "W at +0x20"])

    def test_the_base_that_states_the_offset_carries_its_hierarchy(self):
        primary, base2, virtual = self.rows("D")
        order = "D (0,-1,0) -> B2 (16,-1,0) -> W (32,8,0)"
        self.assertEqual(base2.get_hierarchy_order(), order)
        self.assertEqual(virtual.get_hierarchy_order(), order)
        self.assertEqual(primary.get_hierarchy_order(),
                         "D (0,-1,0) -> B1 (0,-1,0), " + order)
        self.assertNotIn("paths list", self.output)

    def test_the_column_of_each_row_starts_at_its_subobject(self):
        self.assertEqual([self.report.hierarchy_summary(col, self.result)
                          for col in self.rows("D")], ["D: B1, B2, W", "B2: W", "W"])

    def test_the_dump_names_each_row_after_its_subobject(self):
        text = self.msvc_rtti.rtti_parser.render(self.result)
        for offset, name in ((0x10, "B2"), (0x20, "W")):
            row = [col for col in self.rows("D") if col.offset == offset][0]
            self.assertIn("vftable 0x{:x} (D +0x{:x}, vftable of {})".format(
                row.vftable, offset, name), text)

    def test_the_fixture_places_the_base_and_the_virtual_base(self):
        """The numbers above come from the image, not from the test."""
        info = self.expected["classes"]["D"]
        bcds = [self.img.img.read_uint(ea + 8, 4) for ea in info["bcds"]]
        pdisp = [self.img.img.read_uint(ea + 12, 4) for ea in info["bcds"]]
        self.assertEqual(bcds, [0, 0, 16, 32])
        self.assertEqual(pdisp, [0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 8])
        entries = [entry for entry in self.expected["vftables"].values()
                   if entry["class"] == "D"]
        self.assertEqual(sorted(entry["offset"] for entry in entries), [0, 0x10, 0x20])

    def test_the_other_width_answers_the_same(self):
        img, _expected = harness.build(harness.MI_VIRTUAL_BASE_CLASSES, x64=False)
        result = harness.quiet(harness.parse, img)
        rows = sorted([col for col in result.values() if col.name == "D"],
                      key=lambda col: col.offset)
        self.assertEqual([col.offset for col in rows], [0, 0x10, 0x20])
        self.assertEqual([col.get_owner_name(result) for col in rows], ["D", "B2", "W"])
        self.assertEqual([self.report.hierarchy_summary(col, result) for col in rows],
                         ["D: B1, B2, W", "B2: W", "W"])


class TestAClassThatHasAVirtualBaseAndPlainOnes(unittest.TestCase):
    """``D : virtual V, B1, B2``: the class's own row names every base.

    ``harness.VI_AND_PLAIN_CLASSES``: the virtual base is declared first and
    laid out last, so ``B1`` takes the primary vftable at 0, ``B2`` has its own
    at ``+0x8`` and ``V``'s is at ``+0x10``.  Until round 283 the row at 0 read
    ``D: V, B1`` -- ``B2``'s path was answered with the offset of its own
    subobject before the rule that the vftable at 0 is the complete object's --
    so the class's own ``Hierarchy`` cell and ``Hierarchy Order`` left a direct
    base class out.
    """

    def setUp(self):
        self.img, self.expected = harness.build(harness.VI_AND_PLAIN_CLASSES, x64=True)
        self.result, self.output = harness.capture_stdout(harness.parse, self.img)
        import pyclassinformer.msvc_rtti as msvc_rtti
        import pyclassinformer.pci_annotate as pci_annotate
        import pyclassinformer.pci_report as pci_report
        self.msvc_rtti = msvc_rtti
        self.ann = pci_annotate
        self.report = pci_report

    def rows(self, name):
        return sorted([col for col in self.result.values() if col.name == name],
                      key=lambda col: col.offset)

    def test_the_class_has_a_row_per_vftable(self):
        self.assertEqual([col.offset for col in self.rows("D")], [0, 0x8, 0x10])
        self.assertEqual([col.get_owner_name(self.result) for col in self.rows("D")],
                         ["D", "B2", "V"])
        self.assertEqual([self.ann.subobject_name(col) for col in self.rows("D")],
                         ["", "B2 at +0x8", "V at +0x10"])

    def test_the_classs_own_row_names_every_base(self):
        primary, plain, virtual = self.rows("D")
        self.assertEqual(self.report.hierarchy_summary(primary, self.result),
                         "D: V, B1, B2")
        self.assertEqual(primary.get_hierarchy_order(),
                         "D (0,-1,0) -> V (16,8,0), D (0,-1,0) -> B1 (0,-1,0), "
                         "D (0,-1,0) -> B2 (8,-1,0)")
        self.assertEqual([self.report.hierarchy_summary(col, self.result)
                          for col in (plain, virtual)], ["B2", "V"])

    def test_the_dump_names_each_row_after_its_subobject(self):
        text = self.msvc_rtti.rtti_parser.render(self.result)
        for offset, name in ((0x8, "B2"), (0x10, "V")):
            row = [col for col in self.rows("D") if col.offset == offset][0]
            self.assertIn("vftable 0x{:x} (D +0x{:x}, vftable of {})".format(
                row.vftable, offset, name), text)
        self.assertIn("hierarchy: D (0,-1,0) -> V (16,8,0), "
                      "D (0,-1,0) -> B1 (0,-1,0), D (0,-1,0) -> B2 (8,-1,0)", text)

    def test_the_fixture_places_the_virtual_base_and_the_plain_ones(self):
        """The numbers above come from the image, not from the test."""
        info = self.expected["classes"]["D"]
        mdisp = [self.img.img.read_uint(ea + 8, 4) for ea in info["bcds"]]
        pdisp = [self.img.img.read_uint(ea + 12, 4) for ea in info["bcds"]]
        self.assertEqual(mdisp, [0, 16, 0, 8])
        self.assertEqual(pdisp, [0xFFFFFFFF, 8, 0xFFFFFFFF, 0xFFFFFFFF])
        entries = [entry for entry in self.expected["vftables"].values()
                   if entry["class"] == "D"]
        self.assertEqual(sorted(entry["offset"] for entry in entries), [0, 0x8, 0x10])
        self.assertNotIn("paths list", self.output)

    def test_the_other_width_answers_the_same(self):
        img, _expected = harness.build(harness.VI_AND_PLAIN_CLASSES, x64=False)
        result = harness.quiet(harness.parse, img)
        rows = sorted([col for col in result.values() if col.name == "D"],
                      key=lambda col: col.offset)
        self.assertEqual([col.offset for col in rows], [0, 0x8, 0x10])
        self.assertEqual([col.get_owner_name(result) for col in rows], ["D", "B2", "V"])
        self.assertEqual([self.report.hierarchy_summary(col, result) for col in rows],
                         ["D: V, B1, B2", "B2", "V"])


class TestAVirtualBaseSharedByTwoBases(unittest.TestCase):
    """``D : B1, B2`` where **both** derive from ``W`` virtually.

    ``harness.VI_SHARED_CLASSES``: ``W`` is one subobject of ``D``, so the
    array lists it once -- ``D, B1, W, B2`` -- while both bases derive from it.
    The builder could not write that array until round 284: it expanded each
    base's own hierarchy, so ``W`` came out twice and the only fixture of a
    shared virtual base was a shape no compiler writes.
    """

    def setUp(self):
        self.img, self.expected = harness.build(harness.VI_SHARED_CLASSES, x64=True)
        self.result, self.output = harness.capture_stdout(harness.parse, self.img)
        import pyclassinformer.msvc_rtti as msvc_rtti
        import pyclassinformer.pci_annotate as pci_annotate
        import pyclassinformer.pci_report as pci_report
        self.msvc_rtti = msvc_rtti
        self.ann = pci_annotate
        self.report = pci_report

    def rows(self, name):
        return sorted([col for col in self.result.values() if col.name == name],
                      key=lambda col: col.offset)

    def test_the_shared_base_is_listed_once(self):
        """The array, and the count of what each entry contains."""
        primary = self.rows("D")[0]
        self.assertEqual([(b.name, b.nb_cbs) for b in primary.bases],
                         [("D", 3), ("B1", 1), ("W", 0), ("B2", 0)])
        self.assertEqual(primary.nb_bases, 4)

    def test_each_base_keeps_its_own_hierarchy(self):
        """The dropping is per class: ``B1`` and ``B2`` still derive from ``W``."""
        for name in ("B1", "B2"):
            primary = self.rows(name)[0]
            self.assertEqual([(b.name, b.nb_cbs) for b in primary.bases],
                             [(name, 1), ("W", 0)])
            self.assertEqual(self.report.hierarchy_summary(primary, self.result),
                             "{}: W".format(name))

    def test_the_three_rows_of_the_object(self):
        self.assertEqual([col.offset for col in self.rows("D")], [0, 0x8, 0x10])
        self.assertEqual([col.get_owner_name(self.result) for col in self.rows("D")],
                         ["D", "B2", "W"])
        self.assertEqual([self.ann.subobject_name(col) for col in self.rows("D")],
                         ["", "B2 at +0x8", "W at +0x10"])
        self.assertEqual([self.report.hierarchy_summary(col, self.result)
                          for col in self.rows("D")], ["D: B1, W, B2", "B2", "W"])

    def test_each_row_carries_the_path_that_reaches_it(self):
        primary, plain, virtual = self.rows("D")
        self.assertEqual(primary.get_hierarchy_order(),
                         "D (0,-1,0) -> B1 (0,-1,0) -> W (16,8,0), "
                         "D (0,-1,0) -> B2 (8,-1,0)")
        self.assertEqual(plain.get_hierarchy_order(), "D (0,-1,0) -> B2 (8,-1,0)")
        self.assertEqual(virtual.get_hierarchy_order(),
                         "D (0,-1,0) -> B1 (0,-1,0) -> W (16,8,0)")
        self.assertNotIn("paths list", self.output)

    def test_the_tree_names_each_row_after_its_subobject(self):
        import pyclassinformer.mc_tree as mc_tree
        import pyclassinformer.method_classifier as method_classifier
        paths = method_classifier.get_base_classes(self.result)
        tree = mc_tree.show_mc_tree_t(self.result, paths)
        names = [name for folder, name in tree.dirspec.inodes if name.startswith("vtable__D")]
        self.assertEqual(sorted(names), ["vtable__D", "vtable__D for B2 (+0x8)",
                                         "vtable__D for W (+0x10)"])

    def test_the_fixture_writes_one_entry_for_the_shared_base(self):
        """The numbers above come from the image, not from the test."""
        info = self.expected["classes"]["D"]
        self.assertEqual(len(info["bcds"]), 4)
        self.assertEqual([self.img.img.read_uint(ea + 8, 4) for ea in info["bcds"]],
                         [0, 0, 16, 8])
        self.assertEqual([self.img.img.read_uint(ea + 12, 4) for ea in info["bcds"]],
                         [0xFFFFFFFF, 0xFFFFFFFF, 8, 0xFFFFFFFF])

    def test_the_other_width_answers_the_same(self):
        img, _expected = harness.build(harness.VI_SHARED_CLASSES, x64=False)
        result = harness.quiet(harness.parse, img)
        rows = sorted([col for col in result.values() if col.name == "D"],
                      key=lambda col: col.offset)
        self.assertEqual([col.get_owner_name(result) for col in rows], ["D", "B2", "W"])
        self.assertEqual([self.report.hierarchy_summary(col, result) for col in rows],
                         ["D: B1, W, B2", "B2", "W"])


class TestAnArrayWhoseCountsDisagree(unittest.TestCase):
    """``D : B1, B2`` where the counts of the base class array disagree.

    ``harness.VI_SHARED_CLASSES`` with one ``numContainedBases`` patched: ``D``
    claims one nested entry where the array holds three.  MSVC writes counts
    that add up, so such an array is damaged -- and until round 285 it took the
    whole hierarchy of the class with it.  The unwind that closes a path kept
    one counter per *count* instead of one per entry: ``D`` and ``B1`` of this
    array both claim 1, so popping ``B1`` deleted ``D``'s counter and the update
    of the new tail raised ``KeyError``.  ``parse_bca`` is a generator that the
    parse runs under one ``except``, so every vftable of ``D`` came back with no
    paths at all and the row said only "parsing the class hierarchy of D at
    0x... failed (1)".

    The counters belong to the entries now.  An entry that the array gives more
    entries than its own count claims is reported once per array; a count that is
    too large, or zero for the class itself, is not a contradiction the unwind
    can see -- the paths are then read from the array as it stands, which is what
    the tests below pin down.
    """

    def build(self, bad_counts, x64=True):
        """``VI_SHARED_CLASSES`` with ``D``'s counts patched, parsed."""
        classes = copy.deepcopy(harness.VI_SHARED_CLASSES)
        for cls in classes:
            if cls["name"] == "D":
                cls["bad_counts"] = bad_counts
        img, expected = harness.build(classes, x64=x64)
        result, output = harness.capture_stdout(harness.parse, img)
        return img, expected, result, output

    def rows(self, result, name="D"):
        return sorted([col for col in result.values() if col.name == name],
                      key=lambda col: col.offset)

    def cells(self, result):
        import pyclassinformer.pci_report as pci_report
        return [pci_report.hierarchy_summary(col, result)
                for col in self.rows(result)]

    def test_a_count_that_is_too_small_keeps_the_hierarchy(self):
        """The defect: the class used to lose every path it had."""
        _img, _expected, result, output = self.build({0: 1})
        rows = self.rows(result)
        self.assertEqual([col.offset for col in rows], [0, 0x8, 0x10])
        self.assertEqual([col.get_owner_name(result) for col in rows],
                         ["D", "B2", "W"])
        self.assertEqual(self.cells(result), ["D: B1, W, B2", "B2", "W"])
        # the array is read as it stands: the count that is too small does not
        # move a base class, so the paths are the ones of the undamaged array
        self.assertEqual([col.get_hierarchy_order() for col in rows], [
            "D (0,-1,0) -> B1 (0,-1,0) -> W (16,8,0), D (0,-1,0) -> B2 (8,-1,0)",
            "D (0,-1,0) -> B2 (8,-1,0)",
            "D (0,-1,0) -> B1 (0,-1,0) -> W (16,8,0)"])
        self.assertNotIn("failed", output)
        self.assertNotIn("paths list", output)

    def test_the_damaged_counts_are_reported_once(self):
        """One line names the entry, the array and the count it claims."""
        _img, _expected, _result, output = self.build({0: 1})
        lines = [line for line in output.splitlines()
                 if "RTTIBaseClassArray" in line]
        self.assertEqual(len(lines), 1, output)
        self.assertIn("the numContainedBases of D in the RTTIBaseClassArray at 0x140003148 is 1", lines[0])
        self.assertIn("the array gives it more entries than that", lines[0])
        self.assertIn("read from the array as it stands", lines[0])

    def test_a_count_that_is_too_large_is_read_as_it_stands(self):
        """The other direction: nothing contradicts the unwind, nothing is said.

        ``D`` claims five entries and the array holds three.  No entry is given
        more than it claims, so the paths are the ones of a whole array and the
        parse needs no word about it (the array is what the class has).
        """
        _img, _expected, result, output = self.build({0: 5})
        self.assertEqual([col.get_owner_name(result) for col in self.rows(result)],
                         ["D", "B2", "W"])
        self.assertEqual(self.cells(result), ["D: B1, W, B2", "B2", "W"])
        self.assertNotIn("numContainedBases", output)

    def test_a_count_that_moves_a_base_under_another_is_not_a_contradiction(self):
        """``B1`` claims two entries: the array then reads as one that adds up.

        ``D`` claims three entries below it and gets ``B1``, ``W`` and ``B2``, and
        ``B1`` claims the two that follow it, so the counts of this array do add
        up -- as the hierarchy ``D``: ``B1``: ``W``, ``B2``.  The paths follow the
        array and no warning is printed, because nothing in it is damaged enough
        to say so.
        """
        _img, _expected, result, output = self.build({1: 2})
        rows = self.rows(result)
        self.assertEqual(rows[1].get_hierarchy_order(),
                         "D (0,-1,0) -> B1 (0,-1,0) -> B2 (8,-1,0)")
        self.assertEqual(rows[2].get_hierarchy_order(),
                         "D (0,-1,0) -> B1 (0,-1,0) -> W (16,8,0)")
        self.assertNotIn("numContainedBases", output)

    def test_the_fixture_writes_the_damaged_count(self):
        """The numbers above come from the image, not from the test."""
        img, expected, _result, _output = self.build({0: 1})
        bcds = expected["classes"]["D"]["bcds"]
        self.assertEqual([img.img.read_uint(ea + 4, 4) for ea in bcds],
                         [1, 1, 0, 0])

    def test_the_other_width_answers_the_same(self):
        _img, _expected, result, output = self.build({0: 1}, x64=False)
        self.assertEqual([col.get_owner_name(result) for col in self.rows(result)],
                         ["D", "B2", "W"])
        self.assertEqual(self.cells(result), ["D: B1, W, B2", "B2", "W"])
        self.assertEqual(len([line for line in output.splitlines()
                              if "RTTIBaseClassArray" in line]), 1)


if __name__ == "__main__":
    unittest.main()
