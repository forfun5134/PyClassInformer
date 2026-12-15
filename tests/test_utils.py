"""Tests of the helper modules (ida_compat, pci_utils, qtutils, lib classes)."""

import json
import os
import re
import shutil
import sys
import tempfile
import types
import unittest

import harness


class TestIDACompat(unittest.TestCase):

    def setUp(self):
        harness.reset_modules()

    def test_version(self):
        import pyclassinformer.ida_compat as ida_compat
        self.assertEqual(ida_compat.IDA_VERSION, (9, 5))
        self.assertTrue(ida_compat.IS_IDA_9_OR_LATER)
        # the mock does not ship ida_struct, exactly like IDA 9.x
        self.assertFalse(ida_compat.HAS_IDA_STRUCT)

    def test_an_ida_without_ida_pro_still_answers_for_itself(self):
        """``get_sdk_version()`` asks two modules, and either may be missing.

        ``pro.h:36`` exports the macro from ``ida_pro``; a few builds kept it in
        ``ida_idaapi``.  A module that cannot be imported is skipped, and the
        answer then comes from the kernel version string instead of a number
        that is not there (round 158: the ``continue`` never ran).
        """
        import pyclassinformer.ida_compat as ida_compat
        self.assertEqual(ida_compat.get_sdk_version(), 950)
        saved = sys.modules.get("ida_pro")
        sys.modules["ida_pro"] = None        # ``import ida_pro`` now raises
        try:
            self.assertEqual(ida_compat.get_sdk_version(), 0)
        finally:
            if saved is None:
                del sys.modules["ida_pro"]
            else:
                sys.modules["ida_pro"] = saved
        self.assertEqual(ida_compat.get_sdk_version(), 950)

    def test_has_module_answers_false_for_a_module_that_is_not_there(self):
        """The plugin asks this before it imports an optional module."""
        import pyclassinformer.ida_compat as ida_compat
        self.assertTrue(ida_compat.has_module("ida_bytes"))
        self.assertFalse(ida_compat.has_module("ida_enum"))       # removed in 9.0
        self.assertFalse(ida_compat.has_module("ida_not_a_module"))

    def test_xref_exact_flag_is_used_when_available(self):
        import pyclassinformer.ida_compat as ida_compat
        import ida_xref
        self.assertEqual(ida_compat.XREF_EXACT, ida_xref.XREF_EXACT)
        self.assertEqual(ida_compat.xref_flags(0), ida_xref.XREF_EXACT)
        self.assertEqual(ida_compat.xref_flags(1), 1 | ida_xref.XREF_EXACT)
        self.assertEqual(ida_compat.xref_flags(0, exact=False), 0)

    def test_as_text_accepts_bytes_and_str(self):
        """IDA 9.0 made the string getters return str; older ones return bytes."""
        import pyclassinformer.ida_compat as ida_compat
        self.assertEqual(ida_compat.as_text(b"CODE"), "CODE")
        self.assertEqual(ida_compat.as_text("CODE"), "CODE")
        self.assertEqual(ida_compat.as_text(None), "")
        self.assertEqual(ida_compat.as_text(None, "x"), "x")
        self.assertEqual(ida_compat.as_text(7), "7")

    def test_struct_layouts_for_both_bitnesses(self):
        import pyclassinformer.msvc_rtti as msvc_rtti
        import pyclassinformer.ida_compat as ida_compat

        expectations = [
            (msvc_rtti.TD_MEMBERS, True, 16),
            (msvc_rtti.TD_MEMBERS, False, 8),
            (msvc_rtti.CHD_MEMBERS, True, 16),
            (msvc_rtti.CHD_MEMBERS, False, 16),
            (msvc_rtti.BCD_MEMBERS, True, 28),
            (msvc_rtti.BCD_MEMBERS, False, 28),
            (msvc_rtti.COL_MEMBERS, True, 20),
            (msvc_rtti.COL_MEMBERS, False, 20),
            (msvc_rtti.COL_MEMBERS_X64, True, 24),
        ]
        for members, x64, size in expectations:
            offsets, computed = ida_compat.compute_layout(members, x64)
            self.assertEqual(computed, size, (members[0]["name"], x64))
            self.assertEqual(sorted(offsets), sorted(m["name"] for m in members))

    def test_create_struct_creates_the_named_type(self):
        import pyclassinformer.msvc_rtti as msvc_rtti
        import pyclassinformer.ida_compat as ida_compat
        import structstore

        for prefer_legacy in (True, False):
            structstore.reset()
            ida_compat.PREFER_LEGACY_STRUCT_API = prefer_legacy
            info = ida_compat.create_struct(msvc_rtti.COL_NAME, msvc_rtti.COL_MEMBERS_X64, True)
            self.assertTrue(info.applied)
            self.assertEqual(info.size, 24)
            self.assertEqual(info.offset("offset"), 4)
            self.assertNotEqual(structstore.get_by_name(msvc_rtti.COL_NAME), None)
            self.assertEqual(structstore.struct_size(msvc_rtti.COL_NAME), 24)

    def test_default_backend_follows_the_documented_guidance(self):
        """tinfo_t.create_udt()/add_udm() from IDA 9.0 on, idc wrappers before."""
        import pyclassinformer.msvc_rtti as msvc_rtti
        import pyclassinformer.ida_compat as ida_compat
        import structstore

        ida_compat.PREFER_LEGACY_STRUCT_API = None
        structstore.reset()
        info = ida_compat.create_struct(msvc_rtti.COL_NAME, msvc_rtti.COL_MEMBERS_X64, True)
        self.assertEqual(info.backend, "typeinf")
        self.assertEqual(info.size, 24)

        # simulate IDA 8.4, where ida_struct still existed and was preferred
        saved = (ida_compat.IS_IDA_9_OR_LATER, ida_compat.IDA_VERSION)
        try:
            ida_compat.IS_IDA_9_OR_LATER = False
            ida_compat.IDA_VERSION = (8, 4)
            structstore.reset()
            info = ida_compat.create_struct(msvc_rtti.COL_NAME, msvc_rtti.COL_MEMBERS_X64, True)
            self.assertEqual(info.backend, "legacy")
            self.assertEqual(info.size, 24)
        finally:
            ida_compat.IS_IDA_9_OR_LATER, ida_compat.IDA_VERSION = saved

    def test_a_compatible_type_is_reused(self):
        import pyclassinformer.msvc_rtti as msvc_rtti
        import pyclassinformer.ida_compat as ida_compat

        first = ida_compat.create_struct(msvc_rtti.BCD_NAME, msvc_rtti.BCD_MEMBERS, True)
        second = ida_compat.create_struct(msvc_rtti.BCD_NAME, msvc_rtti.BCD_MEMBERS, True)
        self.assertEqual(first.tid, second.tid)
        self.assertEqual(second.backend, "existing")

    def test_a_type_with_another_layout_is_left_alone(self):
        """A PDB (or the user) may already define a type with our name."""
        import pyclassinformer.msvc_rtti as msvc_rtti
        import pyclassinformer.ida_compat as ida_compat
        import structstore

        # a foreign RTTICompleteObjectLocator: four bytes, one member
        ida_compat.create_struct(msvc_rtti.COL_NAME,
                                 [{"name": "signature", "kind": ida_compat.MEMBER_DWORD}],
                                 True)
        self.assertEqual(structstore.struct_size(msvc_rtti.COL_NAME), 4)

        info, output = harness.capture_stdout(
            lambda: ida_compat.create_struct(msvc_rtti.COL_NAME,
                                             msvc_rtti.COL_MEMBERS_X64, True))
        self.assertEqual(info.backend, "conflict")
        self.assertFalse(info.applied)
        # the offsets still come from the spec, so parsing can proceed
        self.assertEqual(info.size, 24)
        self.assertEqual(info.offset("pClassDescriptor"), 16)
        # ... and the foreign type was not replaced
        self.assertEqual(structstore.struct_size(msvc_rtti.COL_NAME), 4)
        self.assertIn("the type {} is already defined in this database with a "
                      "different layout".format(msvc_rtti.COL_NAME), output)
        self.assertIn("was left unchanged", output)

    def test_the_note_is_printed_once_per_database(self):
        import pyclassinformer.msvc_rtti as msvc_rtti
        import pyclassinformer.ida_compat as ida_compat

        ida_compat.create_struct(msvc_rtti.CHD_NAME,
                                 [{"name": "signature", "kind": ida_compat.MEMBER_DWORD}],
                                 True)
        _, first = harness.capture_stdout(
            lambda: ida_compat.create_struct(msvc_rtti.CHD_NAME, msvc_rtti.CHD_MEMBERS, True))
        _, second = harness.capture_stdout(
            lambda: ida_compat.create_struct(msvc_rtti.CHD_NAME, msvc_rtti.CHD_MEMBERS, True))
        self.assertIn("is already defined", first)
        self.assertEqual(second, "")
        # a new database is a new situation: say it again
        ida_compat.reset_cache()
        _, third = harness.capture_stdout(
            lambda: ida_compat.create_struct(msvc_rtti.CHD_NAME, msvc_rtti.CHD_MEMBERS, True))
        self.assertIn("is already defined", third)

    def test_foreign_type_means_the_bytes_are_not_typed(self):
        import pyclassinformer.msvc_rtti as msvc_rtti
        import pyclassinformer.ida_compat as ida_compat

        ida_compat.create_struct(msvc_rtti.TD_NAME,
                                 [{"name": "signature", "kind": ida_compat.MEMBER_DWORD}],
                                 True)
        info = harness.quiet(ida_compat.create_struct, msvc_rtti.TD_NAME,
                             msvc_rtti.TD_MEMBERS, True)
        self.assertFalse(info.applied)
        self.assertEqual(ida_compat.apply_struct(0x140003000, info.size, info), False)

    def test_the_parser_works_when_the_types_come_from_elsewhere(self):
        """The scan must not depend on the types it would have created."""
        import pyclassinformer.ida_compat as ida_compat
        import pyclassinformer.msvc_rtti as msvc_rtti
        import structstore

        def foreign_types(img):
            ida_compat.create_struct(msvc_rtti.COL_NAME,
                                     [{"name": "signature", "kind": ida_compat.MEMBER_DWORD}],
                                     True)

        img, expected = harness.build(harness.SI_CLASSES, x64=True,
                                      extra_setup=foreign_types)
        self.assertEqual(structstore.struct_size(msvc_rtti.COL_NAME), 4)
        result, output = harness.capture_stdout(harness.parse, img)
        self.assertEqual(sorted(col.name for col in result.values()), ["Animal", "Dog"])
        self.assertEqual(sorted(result), sorted(expected["vftables"]))
        self.assertIn("was left unchanged", output)
        # the foreign type is still the one in the database
        self.assertEqual(structstore.struct_size(msvc_rtti.COL_NAME), 4)

    def test_terr_ok(self):
        """terr_t values must not be read as booleans (TERR_OK == 0)."""
        import pyclassinformer.ida_compat as ida_compat
        self.assertTrue(ida_compat.terr_ok(True))
        self.assertFalse(ida_compat.terr_ok(False))
        self.assertTrue(ida_compat.terr_ok(0))     # TERR_OK
        self.assertFalse(ida_compat.terr_ok(1))    # an error

    def test_typeinf_backend_survives_a_terr_style_return(self):
        """IDA may return a terr_t (0 == OK) instead of a bool."""
        import pyclassinformer.msvc_rtti as msvc_rtti
        import pyclassinformer.ida_compat as ida_compat
        import ida_typeinf
        import structstore

        original = ida_typeinf.tinfo_t.set_named_type

        def terr_style(self, til, name, ntf_flags=0):
            original(self, til, name, ntf_flags)
            return 0     # TERR_OK

        try:
            ida_typeinf.tinfo_t.set_named_type = terr_style
            structstore.reset()
            ida_compat.PREFER_LEGACY_STRUCT_API = False
            info = ida_compat.create_struct(msvc_rtti.CHD_NAME, msvc_rtti.CHD_MEMBERS, True)
            self.assertEqual(info.backend, "typeinf")
            self.assertTrue(info.applied)
            self.assertEqual(structstore.struct_size(msvc_rtti.CHD_NAME), 16)
        finally:
            ida_typeinf.tinfo_t.set_named_type = original

    def test_get_struct_tid(self):
        import pyclassinformer.msvc_rtti as msvc_rtti
        import pyclassinformer.ida_compat as ida_compat
        info = ida_compat.create_struct(msvc_rtti.TD_NAME, msvc_rtti.TD_MEMBERS, True)
        self.assertEqual(ida_compat.get_struct_tid(msvc_rtti.TD_NAME), info.tid)
        self.assertEqual(ida_compat.get_struct_tid("does_not_exist"), ida_compat.ida_idaapi.BADADDR)

    def test_a_struct_info_says_what_it_is(self):
        """``StructInfo.__repr__`` (``ida_compat.py:257``) had never been called.

        Round 191 counted the definitions whose body no run has ever executed;
        this was one of the ten.  Nothing in the package calls it -- Python does
        it when a person prints an ``info`` while reading a traceback, which is
        exactly the moment it has to be right.
        """
        import pyclassinformer.ida_compat as ida_compat
        info = ida_compat.StructInfo("RTTITypeDescriptor", 16, {"a": 0},
                                     tid=ida_compat.ida_idaapi.BADADDR,
                                     backend="tinfo_t")
        self.assertEqual("<StructInfo RTTITypeDescriptor size=16 tid=%s "
                         "backend=tinfo_t>" % ida_compat.ida_idaapi.BADADDR,
                         repr(info))

    def test_apply_struct_ignores_invalid_info(self):
        import pyclassinformer.ida_compat as ida_compat
        info = ida_compat.StructInfo("nope", 4, {"a": 0})
        self.assertFalse(ida_compat.apply_struct(0x1000, 4, info))
        self.assertFalse(ida_compat.apply_struct(0x1000, 0, None))


class TestPCIUtils(unittest.TestCase):

    def setUp(self):
        self.img, self.expected = harness.build(harness.SI_CLASSES, x64=True)
        import pyclassinformer.pci_utils as pci_utils
        self.pci_utils = pci_utils
        self.u = pci_utils.utils.get(refresh=True)

    def test_get_strlit(self):
        info = list(self.expected["vftables"].values())[0]
        td_ea = info["td"] + 16
        self.assertEqual(self.u.get_strlit(td_ea), b".?AVAnimal@@")
        self.assertEqual(self.u.get_strlen(td_ea), len(b".?AVAnimal@@"))
        self.assertIsNone(self.u.get_strlit(0))

    def test_a_string_longer_than_the_limit_is_reported(self):
        """A class name the plugin could not read must not vanish silently."""
        info = list(self.expected["vftables"].values())[0]
        td_ea = info["td"] + 16
        value, output = harness.capture_stdout(self.u.get_strlit, td_ea, 4)
        self.assertIsNone(value)
        self.assertIn("the string at {:#x} is 12 bytes long".format(td_ea), output)
        self.assertIn("more than the 4 bytes", output)

    def test_the_byte_wise_fallback_reports_it_too(self):
        import ida_bytes
        info = list(self.expected["vftables"].values())[0]
        td_ea = info["td"] + 16
        original = ida_bytes.get_strlit_contents
        ida_bytes.get_strlit_contents = lambda *args, **kwargs: None
        try:
            value, output = harness.capture_stdout(self.u.get_strlit, td_ea, 4)
        finally:
            ida_bytes.get_strlit_contents = original
        self.assertIsNone(value)
        self.assertIn("longer than the 4 bytes", output)

    def test_the_byte_wise_scan_reads_no_byte_past_the_cap(self):
        """The cap bounds the *work*, not only the answer.

        A byte past the limit changes nothing a caller sees -- the string is
        refused as too long either way -- so the only witness is the read
        itself: the scan stops before ``addr + max_len``.  Moving its
        ``length < max_len`` to ``<=`` reads one byte more and nothing fails,
        which is how the bound could have been off by one for eight rounds.
        """
        import ida_bytes
        info = list(self.expected["vftables"].values())[0]
        td_ea = info["td"] + 16
        original_strlit = ida_bytes.get_strlit_contents
        original_byte = ida_bytes.get_byte
        reads = []

        def get_byte(addr):
            reads.append(addr)
            return ord("A")          # never the NUL that would end the scan

        ida_bytes.get_strlit_contents = lambda *a, **k: None
        ida_bytes.get_byte = get_byte
        try:
            value, output = harness.capture_stdout(self.u.get_strlit, td_ea, 4)
        finally:
            ida_bytes.get_strlit_contents = original_strlit
            ida_bytes.get_byte = original_byte
        self.assertIsNone(value)
        self.assertIn("longer than the 4 bytes", output)
        self.assertEqual([td_ea, td_ea + 1, td_ea + 2, td_ea + 3], reads)

    def test_a_string_that_fits_is_read_whole(self):
        info = list(self.expected["vftables"].values())[0]
        td_ea = info["td"] + 16
        self.assertEqual(self.u.get_strlit(td_ea, 12), b".?AVAnimal@@")

    def test_a_vftable_longer_than_the_cap_is_reported(self):
        ea = [ea for ea, info in self.expected["vftables"].items()
              if len(info["methods"]) >= 2][0]
        methods, output = harness.capture_stdout(
            lambda: list(self.pci_utils.get_vtbl_methods(ea, u=self.u, max_entries=1)))
        self.assertEqual(len(methods), 1)
        self.assertIn("the vftable at {:#x} is longer than the method walk "
                      "reads (max_entries = 1)".format(ea), output)

    def test_a_vftable_that_ends_at_the_cap_is_not_reported(self):
        ea = [ea for ea, info in self.expected["vftables"].items()
              if len(info["methods"]) == 2][0]
        methods, output = harness.capture_stdout(
            lambda: list(self.pci_utils.get_vtbl_methods(ea, u=self.u, max_entries=2)))
        self.assertEqual(len(methods), 2)
        self.assertNotIn("is longer than", output)

    def test_a_string_api_that_raises_still_reads_the_name(self):
        """``get_strlit_contents()`` raises: the byte-wise scan names the class.

        The scan is the fallback for bytes IDA has not typed; an IDA whose
        string API raises used to cost the whole class name, and the fallback
        makes the two failures one answer (round 158).
        """
        import ida_bytes
        info = list(self.expected["vftables"].values())[0]
        td_ea = info["td"] + 16
        saved = ida_bytes.get_strlit_contents
        ida_bytes.get_strlit_contents = lambda *args, **kwargs: (
            _ for _ in ()).throw(OSError("no string API"))
        try:
            self.assertEqual(self.u.get_strlit(td_ea), b".?AVAnimal@@")
        finally:
            ida_bytes.get_strlit_contents = saved

    def test_a_byte_read_that_raises_is_no_name(self):
        """The scan measured the length; the bytes themselves raise: nothing.

        - and not a half-read name, which would be a class no binary has.
        """
        import ida_bytes
        info = list(self.expected["vftables"].values())[0]
        td_ea = info["td"] + 16
        saved = ida_bytes.get_strlit_contents, ida_bytes.get_bytes
        ida_bytes.get_strlit_contents = lambda *args, **kwargs: None
        ida_bytes.get_bytes = lambda *args, **kwargs: (
            _ for _ in ()).throw(OSError("no bytes"))
        try:
            self.assertIsNone(self.u.get_strlit(td_ea))
            self.assertIsNone(self.u.get_strlen(td_ea))
        finally:
            ida_bytes.get_strlit_contents, ida_bytes.get_bytes = saved

    def test_a_member_offset_comes_from_soff_or_from_bits(self):
        """``udm_t`` keeps the offset in bits; ``soff`` is already bytes.

        ``get_moff_by_name()`` answers a byte offset either way, and -1 for a
        member the structure does not have -- not 0, which would read the
        vftable pointer out of the first member of the object (round 157: the
        two fallbacks were never executed).
        """
        class Soff(object):
            soff = 16

        class Bits(object):
            offset = 128

        saved = self.pci_utils.get_member_by_name
        try:
            for member, expected in ((None, -1), (Soff(), 16), (Bits(), 16)):
                self.pci_utils.get_member_by_name = (
                    lambda struc, name, member=member: member)
                self.assertEqual(
                    self.pci_utils.utils.get_moff_by_name(object(), "offset"),
                    expected,
                    "%r should be %d" % (member, expected))
        finally:
            self.pci_utils.get_member_by_name = saved

    def test_utils_instance_is_cached_per_database(self):
        self.assertIs(self.pci_utils.utils.get(), self.u)
        other, _ = harness.build(harness.SI_CLASSES, x64=False)
        u2 = self.pci_utils.utils.get()
        self.assertIsNot(u2, self.u)
        self.assertFalse(u2.x64)

    def test_is_vtable(self):
        for ea, info in self.expected["vftables"].items():
            self.assertTrue(self.u.is_vtable(ea))
            # the RTTI pointer slot in front of the vftable is not a vftable
            self.assertFalse(self.u.is_vtable(info["col_ptr"]))
            # an address inside the vftable is not the vftable start
            self.assertFalse(self.u.is_vtable(ea + self.u.PTR_SIZE))

    def test_a_misaligned_rtti_pointer_is_not_a_vftable(self):
        """The locator pointer is dword aligned; a stray one is not a vftable."""
        def misalign(img):
            for info in img.expected["vftables"].values():
                img.img.write_uint(info["col_ptr"], info["col"] | 2, img.ptr_size)

        img, expected = harness.build(harness.SI_CLASSES, x64=True,
                                      extra_setup=misalign)
        u = self.pci_utils.utils.get(refresh=True)
        for ea in expected["vftables"]:
            self.assertFalse(u.is_vtable(ea))
        self.assertEqual(harness.quiet(harness.parse, img), {})

    def test_the_alignment_mask_is_the_two_low_bits(self):
        """The locator pointer is dword aligned -- two bits, not three.

        A COL is a struct, so its address is a multiple of four; on a
        32-bit database (4-byte pointers) nothing makes it a multiple of
        eight.  The check in front of a vftable screens *that*: a stray
        pointer with the low bits set is refused, a 4-aligned one is not.
        The two inlined copies of these checks in the parser can only be
        exercised negatively -- a locator that moved by four bytes cannot
        be read -- so the mask itself is pinned here, both ways round.
        """
        for low_bits, wanted in ((4, True), (2, False), (1, False)):
            def write(img, low_bits=low_bits):
                for info in img.expected["vftables"].values():
                    img.img.write_uint(info["col_ptr"], info["col"] | low_bits,
                                       img.ptr_size)

            img, expected = harness.build(harness.SI_CLASSES, x64=True,
                                          extra_setup=write)
            u = self.pci_utils.utils.get(refresh=True)
            for ea in expected["vftables"]:
                self.assertEqual(
                    wanted, u.is_vtable(ea),
                    "a locator pointer ending in %02x should %s a vftable "
                    "(%#x)" % (low_bits, "make" if wanted else "not make", ea))

    def test_a_rtti_pointer_into_code_is_not_a_vftable(self):
        def into_text(img):
            for info in img.expected["vftables"].values():
                img.img.write_uint(info["col_ptr"], img.text.start_ea, img.ptr_size)

        img, expected = harness.build(harness.SI_CLASSES, x64=True,
                                      extra_setup=into_text)
        u = self.pci_utils.utils.get(refresh=True)
        for ea in expected["vftables"]:
            self.assertFalse(u.is_vtable(ea))
        self.assertEqual(harness.quiet(harness.parse, img), {})

    def test_a_slot_that_points_to_data_is_not_a_vftable(self):
        def to_data(img):
            # every slot now points at the first descriptor, which is data
            for ea in img.expected["vftables"]:
                img.img.write_uint(ea, img.rdata.start_ea, img.ptr_size)

        img, expected = harness.build(harness.SI_CLASSES, x64=True,
                                      extra_setup=to_data)
        u = self.pci_utils.utils.get(refresh=True)
        result = harness.quiet(harness.parse, img)
        for ea in expected["vftables"]:
            self.assertFalse(u.is_vtable(ea))
            self.assertNotIn(ea, result)

    def test_an_aligned_rtti_pointer_is_accepted_by_both(self):
        """The strict and the fast check agree on a real vftable."""
        img, expected = harness.build(harness.SI_CLASSES, x64=True)
        u = self.pci_utils.utils.get(refresh=True)
        result = harness.quiet(harness.parse, img)
        for ea, info in expected["vftables"].items():
            self.assertEqual(info["col"] & 3, 0)
            self.assertTrue(u.is_vtable(ea))
            self.assertIn(ea, result)

    def test_an_address_before_the_image_is_not_a_vftable(self):
        self.assertFalse(self.u.is_vtable(self.u.PTR_SIZE - 1))
        self.assertFalse(self.u.is_vtable(0))

    def test_get_vtbl_methods_stops_at_non_code(self):
        classes = [{"name": "Weird", "bases": [], "vftables": [
            {"offset": 0, "methods": ["Weird::a", "@data", "Weird::b"]}]}]
        img, expected = harness.build(classes, x64=True)
        u = self.pci_utils.utils.get(refresh=True)
        ea = list(expected["vftables"])[0]
        self.assertEqual(list(self.pci_utils.get_vtbl_methods(ea, u=u)),
                         [img.func_eas["Weird::a"]])

    def test_thumb_bit_is_cleared_on_arm32(self):
        self.u.is_arm32 = True
        self.assertEqual(self.u.normalize_code_ptr(0x1001), 0x1000)
        self.assertEqual(self.u.normalize_code_ptr(0x1000), 0x1000)
        self.u.is_arm32 = False
        self.assertEqual(self.u.normalize_code_ptr(0x1001), 0x1001)

    def test_to_signed32(self):
        self.assertEqual(self.u.to_signed32(0xFFFFFFFF), -1)
        self.assertEqual(self.u.to_signed32(0x80000000), -0x80000000)
        self.assertEqual(self.u.to_signed32(8), 8)

    def test_in_text_and_valid_ptr(self):
        self.assertTrue(self.u.in_text(self.img.text.start_ea))
        self.assertFalse(self.u.in_text(self.img.rdata.start_ea))
        self.assertTrue(self.u.valid_ptr(self.img.rdata.start_ea))
        self.assertFalse(self.u.valid_ptr(0))
        self.assertFalse(self.u.valid_ptr(0xFFFFFFFFFFFFFFFF))



class TestTheOffsetOfALocatorWithoutALayout(unittest.TestCase):
    """``get_col_offs_by_cols()``: three answers, in the order of their warrant.

    The offset of a vftable inside its object is the ``offset`` member of the
    complete object locator.  The parser knows the member's position from the
    layout spec, then asks the structure itself, and finally falls back to where
    the header puts it -- one dword after the signature -- so a database whose
    type of the locator is unknown still reads the right field.  The last answer
    was never taken before round 158, and a wrong one would put every base
    subobject of a multiple-inheritance class at offset 0.
    """

    def setUp(self):
        self.img, self.expected = harness.build(harness.MI_CLASSES, x64=True)
        self.result = harness.quiet(harness.parse, self.img)
        import pyclassinformer.pci_utils as pci_utils
        self.u = pci_utils.utils.get(refresh=True)

    def test_the_layout_spec_is_the_first_answer(self):
        col = [c for c in self.result.values() if c.offset][0]
        self.assertEqual(col.offsets.get("offset"), 4)
        self.assertEqual(self.u.get_col_offs_by_cols([col]), [col.offset])

    def test_a_locator_with_no_layout_at_all_is_read_at_the_documented_offset(self):
        subobjects = [c for c in self.result.values() if c.offset]
        self.assertTrue(subobjects, "the fixture should build a base subobject")
        for col in subobjects:
            class NoLayout(object):
                ea = col.ea
                struc = None
                offsets = None      # ``.get()`` raises, as an absent spec does

            self.assertEqual(self.u.get_col_offs_by_cols([NoLayout()]),
                             [col.offset],
                             "the fallback read the wrong dword of {:#x}".format(col.ea))


class TestTheUtilsWhenTheDatabaseWillNotAnswer(unittest.TestCase):
    """The per-database context: three answers that are defaults, not errors.

    ``utils()`` decides the pointer width, the reference type and whether the
    target is 32-bit ARM when it is built.  A processor IDA cannot name, a
    vftable object without RTTI descriptors during a grouping, and an xref walk
    that raises are all "unknown" -- and each has to leave the run with a usable
    context instead of a traceback (round 158: none of the three handlers had
    ever run).
    """

    def setUp(self):
        self.img, self.expected = harness.build(harness.SI_CLASSES, x64=True)
        self.result = harness.quiet(harness.parse, self.img)
        import pyclassinformer.pci_utils as pci_utils
        self.pci_utils = pci_utils
        self.u = pci_utils.utils.get(refresh=True)

    def tearDown(self):
        # the patched processor must not outlive the test: every later test
        # builds its context from the database that is open
        self.pci_utils.utils.get(refresh=True)

    def test_a_processor_that_cannot_be_named_is_not_arm(self):
        """``ida_idp.ph.id`` raises: the target is not known to be ARM."""
        import ida_idp

        class NoProcessor(object):
            def __getattr__(self, name):
                raise RuntimeError("no processor")

        saved = ida_idp.ph
        ida_idp.ph = NoProcessor()
        try:
            u = self.pci_utils.utils.get(refresh=True)
        finally:
            ida_idp.ph = saved
        self.assertFalse(u.is_arm32)
        self.assertTrue(self.pci_utils.utils.get(refresh=True).x64)

    def test_a_vftable_with_no_descriptor_has_nothing_to_group_by(self):
        """No type descriptor and no hierarchy descriptor: the class is itself."""
        import types
        symbol = types.SimpleNamespace(ea=0x7000, tdea=None, chdea=None,
                                       offset=0, tid=0, name="Dog")
        grouped = self.u.get_cols_by_col(symbol, {symbol.ea: symbol})
        self.assertEqual([col.ea for col in grouped], [symbol.ea])

    def test_an_object_without_descriptors_is_skipped_in_the_grouping(self):
        """One descriptor known: the others are compared, and an object that has
        neither is skipped instead of ending the grouping."""
        import types
        half = types.SimpleNamespace(ea=0x7000, tdea=0x140003000, chdea=None,
                                     offset=0, tid=0, name="Dog")
        same = types.SimpleNamespace(ea=0x7100, tdea=0x140003000, chdea=None,
                                     offset=0, tid=0, name="Dog")
        plain = types.SimpleNamespace(ea=0x999)
        grouped = self.u.get_cols_by_col(
            half, {half.ea: half, same.ea: same, plain.ea: plain})
        self.assertEqual(sorted(col.ea for col in grouped), [half.ea, same.ea])

    def test_an_xref_that_both_descriptors_point_at_adds_the_locator(self):
        """The xref check adds what the descriptors did not find."""
        import types
        half = types.SimpleNamespace(ea=0x7000, tdea=0x140003000, chdea=None,
                                     offset=0, tid=0, name="Dog")
        elsewhere = types.SimpleNamespace(ea=0x7200, tdea=0x140004000,
                                          chdea=None, offset=0, tid=0, name="Cat")
        saved = self.u.get_refs_to
        # both the type descriptor and the tid are only referenced from 0x7200
        self.u.get_refs_to = lambda ea, exact=True: [elsewhere.ea]
        try:
            grouped = self.u.get_cols_by_col(
                half, {half.ea: half, elsewhere.ea: elsewhere})
        finally:
            self.u.get_refs_to = saved
        self.assertEqual(sorted(col.ea for col in grouped),
                         [half.ea, elsewhere.ea])

    def test_an_xref_walk_that_raises_keeps_the_grouping_it_has(self):
        """The xref check is the last chance; it must not take the answer away."""
        import types
        half = types.SimpleNamespace(ea=0x7000, tdea=0x140003000, chdea=None,
                                     offset=0, tid=0, name="Dog")
        saved = self.u.get_refs_to
        self.u.get_refs_to = lambda ea, exact=True: (
            _ for _ in ()).throw(RuntimeError("no xrefs"))
        try:
            grouped = self.u.get_cols_by_col(half, {half.ea: half})
        finally:
            self.u.get_refs_to = saved
        self.assertEqual([col.ea for col in grouped], [half.ea])

class TestBytesTolerance(unittest.TestCase):
    """The plugin must not depend on str vs bytes of the string getters."""

    def setUp(self):
        self.img, self.expected = harness.build(harness.SI_CLASSES, x64=True)

    def test_bytes_segment_class_is_understood(self):
        import ida_segment
        import pyclassinformer.pci_utils as pci_utils
        u = pci_utils.utils.get()
        orig = ida_segment.get_segm_class
        ida_segment.get_segm_class = lambda seg: orig(seg).encode("ascii")
        try:
            self.assertTrue(list(u.get_data_segments()))
            self.assertIsNotNone(u._get_code_segment())
        finally:
            ida_segment.get_segm_class = orig

    def test_bytes_procname_gives_the_architecture(self):
        import ida_ida
        import pyclassinformer.pci_report as pci_report
        orig = ida_ida.inf_get_procname
        ida_ida.inf_get_procname = lambda: b"metapc"
        try:
            self.assertEqual(pci_report.architecture(), "x64")
        finally:
            ida_ida.inf_get_procname = orig


class TestQTUils(unittest.TestCase):

    def test_no_qt_available(self):
        # the test environment has no Qt bindings: every helper must degrade
        # gracefully instead of raising ImportError
        import pyclassinformer.qtutils as qtutils
        self.assertFalse(qtutils.can_use_qt())
        self.assertEqual(qtutils.get_qver(), (0, 0))
        self.assertIsNone(qtutils.get_widget(None))
        self.assertIsNone(qtutils.get_widget(0x1234))
        self.assertIsNone(qtutils.get_qmain_window(None))
        self.assertIsNone(qtutils.find_toolbar(None, "x"))
        self.assertFalse(qtutils.set_toobar_visible(None, "x"))
        self.assertFalse(qtutils.dark_mode_checker_t.is_dark_mode())
        self.assertIsNone(qtutils.dark_mode_checker_t.get_main_window())
        self.assertEqual(qtutils.dark_mode_checker_t.get_bgcolor(w=None), -1)
        self.assertTrue(qtutils.dark_mode_checker_t._is_dark_mode(0x00202020))
        self.assertFalse(qtutils.dark_mode_checker_t._is_dark_mode(0x00F0F0F0))

    def test_binding_order_follows_the_ida_version(self):
        # IDA 9.2+ is built with PySide6, older versions use PyQt5.  The
        # matching binding must win, otherwise wrapping an IDA widget breaks.
        import pyclassinformer.qtutils as qtutils
        self.assertEqual(qtutils.ida_sdk_version(), 950)
        self.assertIsNone(qtutils._import_qt())

        calls = []
        original_pyside, original_pyqt5, original_sdk = (
            qtutils._import_pyside6, qtutils._import_pyqt5, qtutils.ida_sdk_version)

        def fake_pyside():
            calls.append("pyside6")
            return ("pyside6",)

        def fake_pyqt5():
            calls.append("pyqt5")
            return ("pyqt5",)

        try:
            qtutils._import_pyside6 = fake_pyside
            qtutils._import_pyqt5 = fake_pyqt5
            qtutils.ida_sdk_version = lambda: 950
            self.assertEqual(qtutils._import_qt(), ("pyside6",))
            qtutils.ida_sdk_version = lambda: 910
            self.assertEqual(qtutils._import_qt(), ("pyqt5",))
            # the other binding is only used when the preferred one is missing
            qtutils._import_pyside6 = lambda: (_ for _ in ()).throw(ImportError())
            self.assertEqual(qtutils._import_qt(), ("pyqt5",))
        finally:
            qtutils._import_pyside6 = original_pyside
            qtutils._import_pyqt5 = original_pyqt5
            qtutils.ida_sdk_version = original_sdk


class TestLibClasses(unittest.TestCase):

    def setUp(self):
        harness.reset_modules()
        import pyclassinformer.lib_classes_checker as libchk
        self.libchk = libchk
        self.checker = libchk.get_checker()

    def test_known_classes(self):
        self.assertTrue(self.checker.is_class_lib("std::vector<int>"))
        self.assertTrue(self.checker.is_class_lib("std::"))
        self.assertTrue(self.checker.is_class_lib("CWinApp"))
        self.assertTrue(self.checker.is_class_lib("ATL::CImage"))
        self.assertFalse(self.checker.is_class_lib("CSimpleTextApp"))
        self.assertFalse(self.checker.is_class_lib(""))
        self.assertFalse(self.checker.is_class_lib(None))

    def test_template_arguments_are_ignored(self):
        # the base name is checked as well, so an entry of the "=" list also
        # matches when it is instantiated with template arguments
        self.assertTrue(self.checker.is_class_lib("CWinApp<Foo>"))

    def test_rules_are_loaded_once(self):
        self.assertIs(self.libchk.get_checker(), self.checker)

    def test_set_libflag(self):
        img, expected = harness.build(harness.SI_CLASSES, x64=True)
        result = harness.quiet(harness.parse, img)
        self.libchk.set_libflag(result)
        for col in result.values():
            self.assertEqual(col.libflag, col.LIBNOTLIB)

    def test_missing_rules_file(self):
        checker = self.libchk.lib_classes_checker_t("/does/not/exist.json")
        self.assertFalse(checker.is_class_lib("CWinApp"))


class TestGetFuncColors(unittest.TestCase):

    def test_default_colors(self):
        harness.reset_modules()
        import pyclassinformer.get_func_colors as gfc
        gen, lib = gfc.get_gen_lib_func_colors()
        self.assertIsInstance(gen, int)
        self.assertIsInstance(lib, int)
        self.assertNotEqual(gen, lib)


class TestOptions(unittest.TestCase):
    """The options of a run: the defaults, the form and the documentation."""

    def setUp(self):
        harness.reset_modules()
        import pyclassinformer.pci_config as pci_config
        import pyclassinformer.pci_config_form as pci_config_form
        self.config = pci_config
        self.form_mod = pci_config_form
        # the dialog reads the answers of the last run from a file; a test must
        # never read the one of the machine it runs on
        self.tmpdir = tempfile.mkdtemp(prefix="pci_options_")
        self.missing = os.path.join(self.tmpdir, "none.json")
        self.addCleanup(shutil.rmtree, self.tmpdir, True)

    @staticmethod
    def _option_names():
        import pyclassinformer.pci_config as pci_config
        names = set()
        import inspect
        for name in inspect.signature(pci_config.pci_config.__init__).parameters:
            if name != "self":
                names.add(name)
        return names

    def test_the_form_defaults_are_the_config_defaults(self):
        config = self.config.pci_config()
        form = self.form_mod.pci_form_t(dirtree=True)
        form.OnFormChange(0)                   # fills the defaults once
        for name in sorted(self._option_names() - {"alldata"}):
            self.assertEqual(getattr(form, name).checked, getattr(config, name), name)
        self.assertEqual(form.alldata.selected, config.alldata)
        self.assertEqual(form.rdata.selected, not config.alldata)

    def test_the_search_area_is_the_answer_and_not_the_other_radio(self):
        """A radio item has no "off" (round 154).

        The SDK's setter writes the item's own position into the group and
        ignores the value (py_kernwin_askform.py:387-393), so writing both
        radios selects the one written last: for the default answer the dialog
        used to open on "All data sections".
        """
        for alldata in (False, True):
            form = self.form_mod.pci_form_t(
                dirtree=True, defaults=self.config.pci_config(alldata=alldata))
            self.assertEqual(int(alldata), form.search_area.value, alldata)
            self.assertEqual(alldata, form.alldata.selected, alldata)
            self.assertEqual(not alldata, form.rdata.selected, alldata)

    def test_the_class_defaults_are_the_initializer_defaults(self):
        """``pci_config.alldata`` used to be True while ``pci_config()`` gave
        False: the class attribute is the documented default."""
        config = self.config.pci_config()
        for name in sorted(self._option_names()):
            self.assertEqual(getattr(config, name), getattr(self.config.pci_config, name), name)

    def test_every_option_reaches_the_form(self):
        """A new option that nobody adds to the form would be silent."""
        form = self.form_mod.pci_form_t(dirtree=True)
        # a group control and the change callback are attributes of the form
        # too (round 154), and the second radio of the search area is not an
        # option either
        not_options = {"FormChangeCb", "rdata", "search_area", "acts"}
        self.assertEqual(sorted(set(form.fields) - not_options),
                         sorted(self._option_names()))

    def test_the_docstring_of_saved_counts_the_checkboxes(self):
        """``saved()`` says "the same thirteen boxes"; the dialog has thirteen.

        Round 202: the sentence said thirteen where ``OPTIONS`` has fourteen --
        both true, because the fourteenth is the other radio of the search area,
        which the sentence did not name.  A reader counting the options found
        one more than the docstring and had no way to tell which was wrong.  The
        word is now said to be the checkboxes, and held to them: ``OPTIONS``
        less the one radio that is an option.
        """
        words = {"nine": 9, "ten": 10, "eleven": 11, "twelve": 12,
                 "thirteen": 13, "fourteen": 14, "fifteen": 15}
        flat = " ".join(self.config.saved.__doc__.split())
        match = re.search(r"the same ([\w-]+) boxes", flat)
        self.assertIsNotNone(match, "saved() no longer says how many boxes")
        self.assertEqual(len(self.config.OPTIONS) - 1,
                         words[match.group(1)])
        self.assertIn("choosing the search area again", flat)

    def test_without_a_dirtree_the_folder_options_are_off(self):
        form = self.form_mod.pci_form_t(dirtree=False)
        form.OnFormChange(0)
        for name in ("exana", "mvvm", "mvcd"):
            self.assertFalse(getattr(form, name).checked, name)

    def test_cancelling_the_dialog_returns_nothing_and_disposes_it(self):
        import ida_kernwin
        self.form_mod.pci_form_t.show()          # Execute() answers 0 = cancel
        self.assertEqual(len(ida_kernwin.Form.FREED), 1)
        self.assertEqual(len(ida_kernwin.Form.EXECUTED), 1)

    def test_pressing_ok_returns_the_search_area_the_dialog_showed(self):
        """The dialog of a plain run says "only .rdata", so OK means that
        (round 154: it used to open -- and return -- "all data")."""
        import ida_kernwin
        original = ida_kernwin.Form.MOCK_EXECUTE_RESULT
        ida_kernwin.Form.MOCK_EXECUTE_RESULT = 1
        try:
            config = self.form_mod.pci_form_t.show(saved_path=self.missing)
        finally:
            ida_kernwin.Form.MOCK_EXECUTE_RESULT = original
        self.assertIsNotNone(config)
        self.assertFalse(config.alldata)

    def test_the_dialog_returns_the_options_of_the_user(self):
        import ida_kernwin
        original = ida_kernwin.Form.MOCK_EXECUTE_RESULT
        ida_kernwin.Form.MOCK_EXECUTE_RESULT = 1
        try:
            # the dialog is filled by OnFormChange(); "show" reads the controls
            form_cls = self.form_mod.pci_form_t
            options = {}

            def fake_form(dirtree=True, defaults=None):
                form = form_cls(dirtree=dirtree, defaults=defaults)
                form.OnFormChange(0)
                form.SetControlValue(form.alldata, True)     # search all data
                form.SetControlValue(form.verbose, True)     # verbose output
                form.SetControlValue(form.annotate, False)   # no comments
                form.SetControlValue(form.export_report, True)
                options["form"] = form
                return form

            self.form_mod.pci_form_t = fake_form      # show() builds the dialog
            try:
                config = form_cls.show(saved_path=self.missing)
            finally:
                self.form_mod.pci_form_t = form_cls
        finally:
            ida_kernwin.Form.MOCK_EXECUTE_RESULT = original
        self.assertIsNotNone(config)
        self.assertTrue(config.alldata)
        self.assertTrue(config.verbose)
        self.assertFalse(config.annotate)
        self.assertTrue(config.export_report)
        # the options the user did not touch keep the defaults
        self.assertTrue(config.rtti)
        self.assertTrue(config.rnvm)
        # ... and the form was disposed
        self.assertEqual(len(ida_kernwin.Form.FREED), 1)

    def test_the_dialog_is_disposed_when_reading_the_controls_fails(self):
        import ida_kernwin
        original = ida_kernwin.Form.MOCK_EXECUTE_RESULT
        ida_kernwin.Form.MOCK_EXECUTE_RESULT = 1
        try:
            form_cls = self.form_mod.pci_form_t

            def broken_form(dirtree=True, defaults=None):
                form = form_cls(dirtree=dirtree, defaults=defaults)
                del form.annotate            # a control the dialog does not have
                return form

            self.form_mod.pci_form_t = broken_form
            try:
                with self.assertRaises(AttributeError):
                    form_cls.show(saved_path=self.missing)
            finally:
                self.form_mod.pci_form_t = form_cls
        finally:
            ida_kernwin.Form.MOCK_EXECUTE_RESULT = original
        self.assertEqual(len(ida_kernwin.Form.FREED), 1)

    def test_every_control_reaches_the_config(self):
        """A control the dialog shows and ``show()`` forgets is a silent option.

        The form is built from the options and the options are built from the
        form, and both halves are checked one by one: a control missing from the
        ``pci_config(...)`` call of ``show()`` would look like a checkbox that
        does nothing (round 120).
        """
        import ida_kernwin
        original = ida_kernwin.Form.MOCK_EXECUTE_RESULT
        ida_kernwin.Form.MOCK_EXECUTE_RESULT = 1
        options = sorted(self._option_names() - {"alldata"})
        wanted = {}
        for name in options:
            wanted[name] = not getattr(self.config.pci_config, name)
        form_cls = self.form_mod.pci_form_t

        def filled(dirtree=True, defaults=None):
            form = form_cls(dirtree=dirtree, defaults=defaults)
            form.OnFormChange(0)
            form.SetControlValue(form.alldata, True)
            for name in options:
                form.SetControlValue(getattr(form, name), wanted[name])
            return form

        self.form_mod.pci_form_t = filled
        try:
            config = form_cls.show(saved_path=self.missing)
        finally:
            self.form_mod.pci_form_t = form_cls
            ida_kernwin.Form.MOCK_EXECUTE_RESULT = original
        self.assertIsNotNone(config)
        self.assertTrue(config.alldata)
        for name in options:
            self.assertEqual(getattr(config, name), wanted[name], name)

    def test_every_option_has_a_test_that_leaves_its_default(self):
        """An option only ever seen at its default has one path untested."""
        import ast
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        seen = {}
        for name in sorted(os.listdir(os.path.join(root, "tests"))):
            if not name.startswith("test_") or not name.endswith(".py"):
                continue
            path = os.path.join(root, "tests", name)
            with open(path, encoding="utf-8") as f:
                tree = ast.parse(f.read())
            # every keyword argument a test passes, whatever it passes it to:
            # the options also travel through helpers (``self._run(pdbsyms=False)``)
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                for keyword in node.keywords:
                    if keyword.arg is None:
                        continue
                    value = (keyword.value.value
                             if isinstance(keyword.value, ast.Constant) else None)
                    seen.setdefault(keyword.arg, set()).add(value)
        for name in sorted(self._option_names()):
            self.assertIn(name, seen, "no test sets %s at all" % name)
            self.assertIn(not getattr(self.config.pci_config, name), seen[name],
                          "no test sets %s to its non-default value" % name)

    def test_the_options_are_the_parameters(self):
        """``OPTIONS`` and the constructor are two lists of the same options.

        ``save()``, ``saved()`` and the dialog's fill loop walk ``OPTIONS``; the
        constructor, the README table and the tests that walk the options use
        the signature.  A name added to one and not the other is an option that
        is never written to ``pci_options.json`` and never filled in the dialog,
        and nothing compared the two lists (round 187).  ``dirtree`` is a class
        attribute and not an option: it says whether this IDA has the API, and
        ``show()`` reads it from the saved answers (round 154).
        """
        self.assertEqual(sorted(self.config.OPTIONS), sorted(self._option_names()))
        self.assertNotIn("dirtree", self.config.OPTIONS)
        self.assertFalse(callable(getattr(self.config.OPTIONS, "append", None)))

    def test_the_dialog_form_has_no_dead_state(self):
        form = self.form_mod.pci_form_t(dirtree=True)
        self.assertFalse(hasattr(form, "invert"))

    def test_the_documentation_lists_every_option(self):
        """The options table is the documentation: every option, and only the
        options, one row each."""
        names = self._documented_options()
        self.assertEqual(sorted(names), sorted(self._option_names()))

    def _documented_options(self):
        import re
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(root, "README.md"), encoding="utf-8") as f:
            readme = f.read()
        start = readme.index("### Options")
        end = readme.index("\nThe three folder options", start)
        names = set()
        rows = 0
        for line in readme[start:end].splitlines():
            if not line.startswith("|") or "`" not in line:
                continue
            cells = [cell.strip() for cell in line.strip("|").split("|")]
            self.assertEqual(len(cells), 4, line)
            found = re.findall(r"`([^`]+)`", cells[1])
            self.assertEqual(len(found), 1, line)      # one attribute per row
            names.add(found[0])
            rows += 1
        self.assertEqual(rows, len(names))
        return names


class TestTheDefaultsTheDocumentationStates(unittest.TestCase):
    """The options table's third column: every option's default, in words.

    Round 202: the table says `on` or `off` for each of the fourteen, and the
    only reader of that table (`TestOptions._documented_options`) took the
    option's name and counted the rows -- the column that tells a user what the
    plugin does when they change nothing was read by nobody.  It is right today;
    nothing would have said so if it were wrong, and a default changed in the
    class attribute would have left it wrong in silence.
    """

    def setUp(self):
        import pyclassinformer.pci_config as pci_config
        self.config = pci_config

    def _documented_defaults(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(root, "README.md"), encoding="utf-8") as handle:
            readme = handle.read()
        start = readme.index("### Options")
        end = readme.index("\nThe three folder options", start)
        defaults = {}
        for line in readme[start:end].splitlines():
            if not line.startswith("|") or "`" not in line:
                continue
            cells = [cell.strip() for cell in line.strip("|").split("|")]
            name = re.findall(r"`([^`]+)`", cells[1])[0]
            # ``off (only ``.rdata``)`` is one word and its parenthesis
            word = cells[2].split(" (")[0].strip()
            self.assertIn(word, ("on", "off"), line)
            defaults[name] = word == "on"
        return defaults

    def test_every_default_the_table_states_is_the_one_the_class_has(self):
        defaults = self._documented_defaults()
        self.assertEqual(sorted(defaults), sorted(self.config.OPTIONS))
        for name in self.config.OPTIONS:
            self.assertEqual(getattr(self.config.pci_config, name), defaults[name],
                             "the README says %s is %s" % (name, defaults[name]))


class TestTheFormText(unittest.TestCase):
    """The format string IDA compiles, not only the controls of the dialog.

    A form whose text IDA cannot parse does not open: IDA answers with a
    warning box that says ``form: error at %/`` and shows the format string
    under it, so the options of the plugin are out of reach (round 150).  The
    rules are those of ``kernwin.hpp:7802-8055`` and of the wrapper that
    compiles ``{name}`` into them, ``py_kernwin_askform.py:1005-1130``.
    """

    def setUp(self):
        harness.reset_modules()
        import pyclassinformer.pci_config_form as pci_config_form
        self.form_mod = pci_config_form

    @staticmethod
    def _form(text, controls):
        import ida_kernwin
        return ida_kernwin.Form(text, controls)

    @staticmethod
    def _callback():
        import ida_kernwin
        return ida_kernwin.Form.FormChangeCb(lambda fid: 1)

    def test_a_form_has_no_controls_before_it_is_compiled(self):
        """The SDK's constructor only *remembers* the controls (round 156).

        ``Compile()`` is what gives the form its attributes
        (py_kernwin_askform.py:1203), which is why the dialog compiles before
        it writes a single default: set them first and there is nothing to
        write to, in IDA and in the model.
        """
        import ida_kernwin
        controls = {"FormChangeCb": self._callback(),
                    "acts": ida_kernwin.Form.ChkGroupControl(("rtti",))}
        form = self._form("T\n\n{FormChangeCb}\n<A:{rtti}>{acts}>\n", controls)
        self.assertFalse(hasattr(form, "rtti"))
        self.assertEqual({}, form.fields)
        form.Compile()
        self.assertTrue(form.rtti.checked is False)
        self.assertIn("rtti", form.fields)

    def test_the_form_takes_the_two_arguments_the_sdk_takes(self):
        """``Form(form, controls)``: two, and IDA raises on anything else.

        The model's constructor was ``*args, **kwargs``, so ``Form()`` built a
        form here and a ``TypeError`` in IDA.  It was found when the
        `signatures` check began reading the SDK's Python *classes* and put the
        model next to ``py_kernwin_askform.py:881`` (round 207).
        """
        import ida_kernwin
        with self.assertRaises(TypeError):
            ida_kernwin.Form()

    def test_enable_field_wants_the_control_and_the_answer(self):
        """``EnableField(ctrl, enable)`` (``py_kernwin_askform.py:1251``).

        One argument was enough while the model took ``*args``; IDA raises.
        """
        import ida_kernwin
        controls = {"FormChangeCb": self._callback(),
                    "acts": ida_kernwin.Form.ChkGroupControl(("rtti",))}
        form = self._form("T\n\n{FormChangeCb}\n<A:{rtti}>{acts}>\n", controls)
        form.Compile()
        with self.assertRaises(TypeError):
            form.EnableField(form.rtti)
        self.assertTrue(form.EnableField(form.rtti, False))

    def test_the_value_of_a_control_is_the_control_s(self):
        """``GetControlValue(ctrl)`` answered ``0`` for every control.

        The hard answer could not tell a ticked box from an unticked one, and
        the parameter was not even named (round 207).
        """
        form = self.form_mod.pci_form_t(dirtree=True)
        #: the dialog opens with the two options pci_config defaults on, so the
        #: answer has to be the control's and not a constant
        self.assertEqual(1, form.GetControlValue(form.rtti))
        form.SetControlValue(form.rtti, False)
        self.assertEqual(0, form.GetControlValue(form.rtti))
        self.assertEqual(0, form.GetControlValue(form.alldata))
        form.SetControlValue(form.alldata, True)
        self.assertEqual(1, form.GetControlValue(form.alldata))

    def test_the_options_form_gives_each_group_its_field_id_once(self):
        """``<label:C>ID>``: the id closes the group's last item, so it is
        given once per group -- three times, IDA refuses the whole form."""
        text = self.form_mod.pci_form_t(dirtree=True).args[0]
        for name in ("search_area", "acts"):
            self.assertEqual(text.count("{%s}" % name), 1, name)

    def test_the_checkbox_group_is_the_one_that_ran_for_years(self):
        """One group, one id, one title: the shape of the text that worked.

        A second group would have given "Report only" a frame of its own, but
        no example of the SDK has two checkbox groups with the same type, and
        a dialog is not the place to try one (round 151).
        """
        controls = self.form_mod.pci_form_t(dirtree=True).args[1]
        self.assertEqual(sorted(controls), ["FormChangeCb", "acts",
                                            "search_area"])
        self.assertEqual(len(controls["acts"].names), 13)
        self.assertEqual(controls["acts"].names[0], "report_only")
        # ... and it is *the* group: the thirteen checkboxes and the second
        # radio are the fourteen options, no more and no less (round 187 --
        # the list of ids and ``OPTIONS`` were two lists that could drift, one
        # of them without a reader, and this is the test that binds them)
        import pyclassinformer.pci_config as pci_config
        self.assertEqual(sorted(controls["acts"].names),
                         sorted(set(pci_config.OPTIONS) - {"alldata"}))
        self.assertEqual(tuple(controls["search_area"].names), ("rdata", "alldata"))

    def test_the_compiled_text_is_what_ida_parses(self):
        """The string IDA gets, not the one Python writes: one ``%/``, ids that
        no two fields share, and no colon in a label (round 151)."""
        import ida_kernwin
        dialog = self.form_mod.pci_form_t(dirtree=True)
        compiled = ida_kernwin.Form.MOCK_compile(dialog.args[0],
                                                 dialog.args[1])
        self.assertEqual(compiled.count("%"), 1)
        self.assertIn("%/", compiled)
        ids = re.findall(r"[CR](\d+)", compiled)
        self.assertEqual(len(ids), len(set(ids)), "two fields share an id")
        # and the rest of what IDA needs: no colon in a label, no stray '%'
        ida_kernwin.Form.MOCK_check_compiled(compiled)

    def test_the_text_of_round_one_still_passes(self):
        """The calibration: the text that ran in the field, unchanged.

        It is ``git show 9954ecd:pyclassinformer/pci_config_form.py`` without
        the options added since; if the checks refuse *this*, the checks are
        wrong and not the text (round 151).
        """
        import ida_kernwin
        controls = {
            "FormChangeCb": ida_kernwin.Form.FormChangeCb(lambda fid: 1),
            "search_area": ida_kernwin.Form.RadGroupControl(("rdata",
                                                             "alldata")),
            "acts": ida_kernwin.Form.ChkGroupControl((
                "rtti", "summary", "verbose", "exana", "mvvm", "mvcd", "rnvm",
                "rncd", "annotate", "export_report")),
        }
        text = (
            "PyClassInformer Options\n\n{FormChangeCb}\n\n"
            "<##Search area##Only .rdata section:{rdata}>"
            " <##All data sections:{alldata}>{search_area}>\n\n"
            "<##Actions##Display RTTI parsed results on the Output"
            " window:{rtti}>\n"
            "<##Print a summary of the parsed RTTI data:{summary}>\n"
            "<##Also list virtual methods and vftable referrers in the Output"
            " window (verbose):{verbose}>\n"
            "<##Display extra analysis result (IDA 7.7 or later):{exana}>\n"
            "<##Create folders for classes and move virtual methods to them in"
            " Functions and Names subviews (IDA 7.7 or later):{mvvm}>\n"
            "<##Move functions refer vftables to \"possible ctors or dtors\""
            " folder under each class folder in Functions and Names subviews"
            " (IDA 7.7 or later):{mvcd}>\n"
            "<##Rename virtual methods:{rnvm}>\n"
            "<##Rename possible constructors and destructors:{rncd}>\n"
            "<##Add comments to the vftable, the ctors/dtors (visible in the"
            " pseudocode) and the RTTI structures:{annotate}>\n"
            "<##Export a JSON report after parsing:{export_report}>{acts}>\n")
        ida_kernwin.Form(text, controls)                    # must not raise
        compiled = ida_kernwin.Form.MOCK_compile(text, controls)
        self.assertEqual(compiled.count("%"), 1)
        ids = re.findall(r"[CR](\d+)", compiled)
        self.assertEqual(len(ids), len(set(ids)), "a field id is used twice")

    def test_a_second_change_callback_is_refused(self):
        """``%/`` is one callback: kernwin.hpp:7918 -- "There can be only one
        such callback".  The compiled text is checked directly, because no
        text of this plugin can reach the state any other way."""
        import ida_kernwin
        with self.assertRaises(ValueError) as caught:
            ida_kernwin.Form.MOCK_check_compiled("T\n\n%/\n<A:C3>2>\n%/\n")
        self.assertIn("not the change callback", str(caught.exception))

    def test_a_label_with_a_colon_is_refused(self):
        """The second thing round 149's text got wrong: a field starts its type
        at the first colon, so "Report only: ..." had no type at all."""
        import ida_kernwin
        text = ("T\n\n{FormChangeCb}\n"
                "<##Box##Report only: do not change it:{a}>{g}>\n")
        controls = {"FormChangeCb": self._callback(),
                    "g": ida_kernwin.Form.ChkGroupControl(("a",))}
        with self.assertRaises(ValueError) as caught:
            self._form(text, controls)
        self.assertIn("holds a colon", str(caught.exception))

    def test_a_group_field_id_given_twice_is_refused(self):
        import ida_kernwin
        text = "T\n\n{FormChangeCb}\n<A:{a}>{g}>\n<B:{b}>{g}>\n"
        controls = {"FormChangeCb": self._callback(),
                    "g": ida_kernwin.Form.ChkGroupControl(("a", "b"))}
        with self.assertRaises(ValueError) as caught:
            self._form(text, controls)
        self.assertIn("the field id of group 'g' is given 2 times",
                      str(caught.exception))

    def test_a_group_box_title_on_a_later_item_is_refused(self):
        import ida_kernwin
        text = "T\n\n{FormChangeCb}\n<A:{a}><##Box##B:{b}>{g}>\n"
        controls = {"FormChangeCb": self._callback(),
                    "g": ida_kernwin.Form.ChkGroupControl(("a", "b"))}
        with self.assertRaises(ValueError) as caught:
            self._form(text, controls)
        self.assertIn("not on the first item of group 'g'",
                      str(caught.exception))

    def test_the_change_callback_must_be_the_first_control(self):
        import ida_kernwin
        text = "T\n\n<A:{a}>{g}>\n{FormChangeCb}\n"
        controls = {"FormChangeCb": self._callback(),
                    "g": ida_kernwin.Form.ChkGroupControl(("a",))}
        with self.assertRaises(ValueError) as caught:
            self._form(text, controls)
        self.assertIn("should be the first control", str(caught.exception))

    def test_a_name_that_is_not_a_control_is_refused(self):
        text = "T\n\n{FormChangeCb}\n<A:{nope}>\n"
        with self.assertRaises(ValueError) as caught:
            self._form(text, {"FormChangeCb": self._callback()})
        self.assertIn("No matching control 'nope'", str(caught.exception))


class TestLibraryClasses(unittest.TestCase):
    """The rules that decide what counts as a library class."""

    def setUp(self):
        harness.reset_modules()
        import pyclassinformer.lib_classes_checker as libchk
        self.libchk = libchk

    def _write(self, rules):
        import json
        import tempfile
        path = os.path.join(tempfile.mkdtemp(prefix="pci_rules_"), "rules.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(rules, f)
        return path

    def test_the_shipped_rules_file_is_usable(self):
        import json
        import re
        with open(self.libchk.DEFAULT_RULES, encoding="utf-8") as f:
            data = json.load(f)
        self.assertTrue(set(data) <= set(self.libchk.RULES), sorted(data))
        self.assertTrue(any(data.get(key) for key in self.libchk.RULES))
        for key, values in data.items():
            self.assertIsInstance(values, list, key)
            for value in values:
                self.assertIsInstance(value, str, key)
                # a rule with a space at either end can never match a class
                # name: the shipped file had ``"_AFX_COLOR_STATE "`` and this
                # only asked whether the entry was all whitespace (round 182)
                self.assertEqual(value, value.strip(), key)
            self.assertEqual(len(values), len(set(values)), key)
        for pattern in data.get("regex", []):
            re.compile(pattern)               # a broken rule would never match

    def test_a_rule_with_a_space_at_its_end_can_never_match(self):
        """Why the check above is about padding and not only about emptiness.

        A class name comes from a mangled name: it has no space at either end.
        A rule written with one therefore matches nothing at all -- the shipped
        file had ``"_AFX_COLOR_STATE "``, next to the entry it was meant to be,
        and the check that was supposed to catch it asked only whether the rule
        was all whitespace (round 182).
        """
        checker = self.libchk.lib_classes_checker_t(self._write(
            {"=": ["_AFX_COLOR_STATE ", "CWinApp"], "startswith": [], "regex": []}))
        self.assertFalse(checker.is_class_lib("_AFX_COLOR_STATE"))
        self.assertTrue(checker.is_class_lib("_AFX_COLOR_STATE "))
        self.assertTrue(checker.is_class_lib("CWinApp"))

    def test_an_empty_rule_names_no_class(self):
        """``""`` is a prefix of every name and a pattern that matches them all.

        The rules file is one a person edits, and one stray ``""`` in
        ``startswith`` or ``regex`` made **every** class of a database library
        code: the colours, the *Lib* column and the port file's ``library``
        field all read that one answer.  The rule is dropped and the file is
        named, like a broken regular expression is (round 241).
        """
        for key in ("startswith", "regex"):
            checker, output = harness.capture_stdout(
                self.libchk.lib_classes_checker_t, self._write({key: [""]}))
            self.assertFalse(checker.is_class_lib("Dog"), key)
            self.assertFalse(checker.is_class_lib("CWinApp"), key)
            self.assertIn("an empty prefix or pattern names every class", output, key)
            self.assertIn("is not used", output, key)

    def test_an_empty_exact_rule_is_dropped_without_the_wider_claim(self):
        """An empty ``=`` rule names the empty name, not every name."""
        checker, output = harness.capture_stdout(
            self.libchk.lib_classes_checker_t,
            self._write({"=": ["", "CWinApp"]}))
        self.assertTrue(checker.is_class_lib("CWinApp"))
        self.assertIn("an empty rule names the empty name", output)
        self.assertNotIn("names every class", output)

    def test_a_key_nobody_reads_is_said_once(self):
        """``"startwith"`` is not ``"startswith"``: the whole list did nothing.

        The file's keys were read one by one and an unknown one was skipped in
        silence, so a typed-wrong list disabled a rule the analyst believed in
        (round 241).
        """
        checker, output = harness.capture_stdout(
            self.libchk.lib_classes_checker_t,
            self._write({"startwith": ["std::"], "=": ["CWinApp"]}))
        self.assertIn("a key this plugin does not read ('startwith')", output)
        self.assertIn("the keys are '=', 'startswith', 'regex'", output)
        self.assertTrue(checker.is_class_lib("CWinApp"))
        self.assertFalse(checker.is_class_lib("std::vector<int>"))

    def test_the_rules_this_repository_ships_say_nothing(self):
        """A file with no empty rule and no unknown key is read in silence."""
        checker, output = harness.capture_stdout(self.libchk.lib_classes_checker_t)
        self.assertEqual("", output)
        self.assertTrue(checker.is_class_lib("std::vector<int>"))

    def test_the_default_rules_recognize_stl_and_mfc(self):
        checker = self.libchk.lib_classes_checker_t()
        self.assertTrue(checker.is_class_lib("std::vector<int>"))
        self.assertTrue(checker.is_class_lib("CWinApp"))
        self.assertFalse(checker.is_class_lib("CSimpleTextApp"))
        self.assertFalse(checker.is_class_lib(""))
        self.assertFalse(checker.is_class_lib(None))

    def test_a_custom_rules_file_is_honoured(self):
        path = self._write({"=": ["Exact"], "startswith": ["PFX::"],
                            "regex": ["^Rx[0-9]+$"]})
        checker = self.libchk.lib_classes_checker_t(rules=path)
        self.assertTrue(checker.is_class_lib("Exact"))
        self.assertTrue(checker.is_class_lib("PFX::Thing"))
        self.assertTrue(checker.is_class_lib("PFX::Thing<int>"))
        self.assertTrue(checker.is_class_lib("Rx12"))
        self.assertFalse(checker.is_class_lib("Rx12a"))
        self.assertFalse(checker.is_class_lib("other"))

    def test_a_broken_pattern_is_reported_and_the_others_still_work(self):
        path = self._write({"regex": ["(unclosed", "^ok$"]})
        checker, output = harness.capture_stdout(self.libchk.lib_classes_checker_t,
                                                 rules=path)
        self.assertIn("ignoring the class rule", output)
        self.assertTrue(checker.is_class_lib("ok"))
        self.assertFalse(checker.is_class_lib("(unclosed"))

    def test_a_missing_file_is_reported_and_nothing_is_library(self):
        checker, output = harness.capture_stdout(self.libchk.lib_classes_checker_t,
                                                 rules="/nonexistent/rules.json")
        self.assertIn("could not load", output)
        self.assertFalse(checker.is_class_lib("CWinApp"))

    def test_rules_of_the_wrong_type_are_ignored(self):
        path = self._write({"=": ["Good", 5, None], "startswith": "not a list"})
        checker = self.libchk.lib_classes_checker_t(rules=path)
        self.assertEqual(checker.lib_class_ptns["="], ["Good"])
        self.assertEqual(checker.lib_class_ptns["startswith"], [])
        self.assertTrue(checker.is_class_lib("Good"))
        self.assertFalse(checker.is_class_lib("5"))

    def test_the_template_arguments_are_dropped_for_the_exact_rules(self):
        path = self._write({"=": ["PFX::Thing"]})
        checker = self.libchk.lib_classes_checker_t(rules=path)
        self.assertTrue(checker.is_class_lib("PFX::Thing"))
        self.assertTrue(checker.is_class_lib("PFX::Thing<int, int>"))
        self.assertFalse(checker.is_class_lib("PFX::ThingElse<int>"))

    def test_a_document_that_is_not_an_object_is_harmless(self):
        import json
        import tempfile
        path = os.path.join(tempfile.mkdtemp(prefix="pci_rules_"), "list.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(["CWinApp"], f)
        checker = self.libchk.lib_classes_checker_t(rules=path)
        self.assertFalse(checker.is_class_lib("CWinApp"))
        self.assertEqual(checker.lib_class_ptns, {key: [] for key in self.libchk.RULES})

    def test_a_rules_file_with_a_byte_order_mark_is_read(self):
        """A Windows editor's mark is not a broken rules file.

        ``json.load`` on a utf-8 stream refuses the mark with "Unexpected UTF-8
        BOM", and the plugin then reports the rules as unloadable and calls
        nothing library code -- for a file whose only fault is a byte the editor
        wrote (round 96).
        """
        import codecs
        import json
        import tempfile
        path = os.path.join(tempfile.mkdtemp(prefix="pci_rules_"), "rules.json")
        with open(path, "wb") as f:
            f.write(codecs.BOM_UTF8 + json.dumps({"startswith": ["PFX::"]}).encode("utf-8"))
        checker, output = harness.capture_stdout(self.libchk.lib_classes_checker_t,
                                                 rules=path)
        self.assertEqual("", output)
        self.assertTrue(checker.is_class_lib("PFX::Thing"))

    def test_a_rules_file_with_a_name_that_is_not_ascii(self):
        """The file is UTF-8: a name outside ASCII is a name, not a failure."""
        import json
        import tempfile
        path = os.path.join(tempfile.mkdtemp(prefix="pci_rules_"), "rules.json")
        with open(path, "wb") as f:
            f.write(json.dumps({"=": ["測試"]}).encode("utf-8"))
        checker, output = harness.capture_stdout(self.libchk.lib_classes_checker_t,
                                                 rules=path)
        self.assertEqual("", output)
        self.assertTrue(checker.is_class_lib("測試"))

    def test_a_broken_file_is_reported_once(self):
        import tempfile
        path = os.path.join(tempfile.mkdtemp(prefix="pci_rules_"), "broken.json")
        with open(path, "w", encoding="utf-8") as f:
            f.write("{not json")
        checker, output = harness.capture_stdout(self.libchk.lib_classes_checker_t,
                                                 rules=path)
        self.assertEqual(output.count("could not load"), 1)
        self.assertFalse(checker.is_class_lib("CWinApp"))

    def test_the_checker_is_parsed_once(self):
        import pyclassinformer.lib_classes_checker as libchk
        first = libchk.get_checker()
        self.assertIs(first, libchk.get_checker())


class TestEnsureDir(unittest.TestCase):
    """Creating a folder also creates the levels above it."""

    def setUp(self):
        import pyclassinformer.dirtree_utils as dirtree_utils
        # a folder that cannot be made is said once per answer for the session,
        # so a test that reads the sentence has to start from none
        dirtree_utils._MKDIR_SAID.clear()

    def _tree(self):
        import ida_dirtree
        return ida_dirtree.dirtree_t(ida_dirtree.dirspec_t())

    def test_every_level_is_created(self):
        import pyclassinformer.dirtree_utils as dirtree_utils
        tree = self._tree()
        path = dirtree_utils.ensure_dir(tree, "/classes/A/virtual methods/")
        self.assertEqual(path, "/classes/A/virtual methods/")
        for level in ("/classes", "/classes/A", "/classes/A/virtual methods"):
            self.assertIn(level, tree.dirs)
        self.assertNotIn("/classes/A/virtual methods/virtual methods", tree.dirs)

    def test_the_path_is_normalized(self):
        import pyclassinformer.dirtree_utils as dirtree_utils
        tree = self._tree()
        self.assertEqual(dirtree_utils.ensure_dir(tree, "classes/A"),
                         "/classes/A/")
        self.assertEqual(dirtree_utils.ensure_dir(tree, "/classes//A//"),
                         "/classes/A/")

    def test_a_backslash_is_a_character_and_not_a_separator(self):
        """The tree's separator is ``/`` whatever the host calls it.

        ``dirtree.hpp`` is a namespace of its own, not a filesystem: the path
        parser splits on ``/`` -- "nullptr or \"/\" means root" is how
        ``fold_common_prefix()`` documents it (``dirtree.hpp:533-535``), and the
        folded separator ``DIRTREE_FOLDED_SEP`` is explicitly *not* split
        (``dirtree.hpp:532``) --
        so ``os.sep`` plays no part on any platform.  A backslash is a
        character, and ``mc_tree.sanitize_name()`` folds it before a name ever
        reaches here, so a class name cannot open a level of its own.
        """
        import pyclassinformer.dirtree_utils as dirtree_utils
        tree = self._tree()
        path = dirtree_utils.ensure_dir(tree, "classes\\A\\methods")
        self.assertEqual(path, "/classes\\A\\methods/")
        self.assertIn("/classes\\A\\methods", tree.dirs)
        self.assertNotIn("/classes", tree.dirs)

    def test_the_root_needs_nothing(self):
        import pyclassinformer.dirtree_utils as dirtree_utils
        tree = self._tree()
        self.assertEqual(dirtree_utils.ensure_dir(tree, ""), "/")
        self.assertEqual(dirtree_utils.ensure_dir(tree, "/"), "/")
        self.assertEqual(dirtree_utils.ensure_dir(tree, None), "/")
        self.assertEqual(tree.dirs, {"/"})

    def test_a_known_folder_is_not_asked_for_again(self):
        import pyclassinformer.dirtree_utils as dirtree_utils
        tree = self._tree()
        asked = []
        original = tree.mkdir

        def counting(path):
            asked.append(path)
            return original(path)

        tree.mkdir = counting
        created = set()
        dirtree_utils.ensure_dir(tree, "/classes/A/virtual methods/", created)
        dirtree_utils.ensure_dir(tree, "/classes/A/virtual methods", created)
        dirtree_utils.ensure_dir(tree, "/classes/B/vftable/", created)
        # "/classes" and "/classes/A" were asked for once, the rest once each
        self.assertEqual(sorted(asked), ["/classes/", "/classes/A/",
                                         "/classes/A/virtual methods/",
                                         "/classes/B/", "/classes/B/vftable/"])

    def test_a_folder_that_cannot_be_made_says_so(self):
        """``mkdir()`` answers a ``dterr_t``, and a failure is not silent.

        The two answers that mean "the folder is there" are ``DTE_OK`` and
        ``DTE_ALREADY_EXISTS`` (dirtree.hpp:214-215); every other one is a tree
        the caller cannot fill, and the run says it once, not once per class
        (round 135).
        """
        import contextlib
        import io
        import ida_dirtree
        import pyclassinformer.dirtree_utils as dirtree_utils
        tree = self._tree()
        tree.mkdir = lambda path: ida_dirtree.DTE_MAX_DIR
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            # the path is still answered: the caller links into its own folders,
            # and one folder that failed does not abort the walk
            self.assertEqual(dirtree_utils.ensure_dir(tree, "/a/b"), "/a/b/")
        output = out.getvalue()
        self.assertIn("could not be made (DTE_MAX_DIR), so the entries that belong "
                      "in it are not in the tree", output)
        # "/a/" and "/a/b/" both failed, and the answer was said once
        self.assertEqual(output.count("could not be made"), 1)

    def test_a_folder_that_is_there_is_not_a_failure(self):
        import contextlib
        import io
        import pyclassinformer.dirtree_utils as dirtree_utils
        tree = self._tree()
        dirtree_utils.ensure_dir(tree, "/classes/A")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            # every level answers DTE_ALREADY_EXISTS the second time round, and
            # that answer is the folder being there, not a failure
            dirtree_utils.ensure_dir(tree, "/classes/A/vftable")
        self.assertEqual(out.getvalue(), "")
        self.assertIn("/classes/A/vftable", tree.dirs)

    def test_a_mkdir_that_raises_is_a_sentence(self):
        import contextlib
        import io
        import pyclassinformer.dirtree_utils as dirtree_utils
        tree = self._tree()

        def boom(path):
            raise OSError("disk full")

        tree.mkdir = boom
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(dirtree_utils.ensure_dir(tree, "/a/b"), "/a/b/")
        output = out.getvalue()
        self.assertIn("could not be made (IDA raised OSError: disk full), so the "
                      "entries that belong in it are not in the tree", output)
        # "/a/" and "/a/b/" both raised the same way, and it was said once
        self.assertEqual(output.count("IDA raised"), 1)

    def test_the_answer_is_named(self):
        import ida_dirtree
        import pyclassinformer.dirtree_utils as dirtree_utils
        self.assertEqual(dirtree_utils.dterr_name(ida_dirtree.DTE_NOT_DIRECTORY),
                         "DTE_NOT_DIRECTORY")
        self.assertEqual(dirtree_utils.dterr_name(ida_dirtree.DTE_ALREADY_EXISTS),
                         "DTE_ALREADY_EXISTS")
        self.assertEqual(dirtree_utils.dterr_name(99), "99")


class TestWhatIsSaidOnce(unittest.TestCase):
    """A "say it once" line is once per *database*, not once per session.

    The flags were module-level sets, so the second database of a session said
    nothing about a failure the first one had already printed (round 137).  What
    decides is ``database_key()``, which asks ``get_path()`` for the
    "full path of IDB file" (loader.hpp:1064, :1069-1072).
    """

    def setUp(self):
        import ida_loader
        import pyclassinformer.ida_compat as ida_compat
        self.loader = ida_loader
        self.compat = ida_compat
        self.saved = ida_loader.IDB_PATH
        ida_loader.IDB_PATH = "/tmp/one.i64"

    def tearDown(self):
        self.loader.IDB_PATH = self.saved

    def test_the_path_of_the_database_is_the_key(self):
        self.assertEqual(self.compat.database_key(), "/tmp/one.i64")
        self.loader.IDB_PATH = "/tmp/two.i64"
        self.assertEqual(self.compat.database_key(), "/tmp/two.i64")
        self.loader.IDB_PATH = ""
        self.assertEqual(self.compat.database_key(), "")

    def test_a_key_that_cannot_be_asked_is_one_session(self):
        saved = self.loader.get_path

        def refuse(_pt):
            raise RuntimeError("no loader")

        self.loader.get_path = refuse
        try:
            self.assertEqual(self.compat.database_key(), "")
            said = self.compat.SaidOnce()
            said.add("x")
            self.assertIn("x", said)
        finally:
            self.loader.get_path = saved

    def test_a_said_once_can_be_counted(self):
        """``SaidOnce.__len__`` (``ida_compat.py:94``) had never been called.

        It is what ``len()`` of a "said once" bucket answers -- the package reads
        the bucket with ``in`` only -- so a session cannot say how many lines it
        has kept quiet without it.
        """
        said = self.compat.SaidOnce()
        self.assertEqual(0, len(said))
        said.add("x")
        said.add("y")
        self.assertEqual(2, len(said))
        self.loader.IDB_PATH = "/tmp/two.i64"
        self.assertEqual(0, len(said))

    def test_what_was_said_is_forgotten_when_the_database_changes(self):
        said = self.compat.SaidOnce()
        self.assertNotIn("x", said)
        said.add("x")
        self.assertIn("x", said)
        self.assertIn("x", said)            # said again, same database: silent
        self.loader.IDB_PATH = "/tmp/two.i64"
        self.assertNotIn("x", said)         # another database says its own
        said.add("x")
        self.assertIn("x", said)
        self.loader.IDB_PATH = "/tmp/one.i64"
        self.assertNotIn("x", said)         # forgetting is one-way
        said.add("y")                       # and clear() is what a reset uses
        self.assertIn("y", said)
        said.clear()
        self.assertNotIn("y", said)

    def test_a_folder_that_cannot_be_made_is_said_in_the_next_database(self):
        import contextlib
        import io
        import ida_dirtree
        import pyclassinformer.dirtree_utils as dirtree_utils
        dirtree_utils._MKDIR_SAID.clear()
        tree = ida_dirtree.dirtree_t(ida_dirtree.dirspec_t())
        tree.mkdir = lambda path: ida_dirtree.DTE_MAX_DIR
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            dirtree_utils.ensure_dir(tree, "/a/")
            dirtree_utils.ensure_dir(tree, "/b/")
            self.loader.IDB_PATH = "/tmp/two.i64"
            dirtree_utils.ensure_dir(tree, "/c/")
        self.assertEqual(out.getvalue().count("could not be made"), 2)

    def test_a_name_check_that_cannot_be_asked_is_said_in_the_next_database(self):
        import contextlib
        import io
        import ida_name
        import pyclassinformer.pci_port as pci_port
        saved = ida_name.is_ident

        def refuse(_name):
            raise RuntimeError("no ida.cfg")

        ida_name.is_ident = refuse
        pci_port._IDENT_SAID.clear()
        out = io.StringIO()
        try:
            with contextlib.redirect_stdout(out):
                pci_port.name_ida_can_keep("Dog::speak")
                pci_port.name_ida_can_keep("Dog::bark")
                self.loader.IDB_PATH = "/tmp/two.i64"
                pci_port.name_ida_can_keep("Dog::run")
        finally:
            ida_name.is_ident = saved
            pci_port._IDENT_SAID.clear()
        self.assertEqual(out.getvalue().count("could not answer whether the"), 2)

    def test_a_jump_that_cannot_move_is_said_in_the_next_database(self):
        import contextlib
        import io
        import pyclassinformer.ida_compat as ida_compat
        import pyclassinformer.mc_tree as mc_tree
        saved = self.compat.jump_to
        self.compat.jump_to = lambda _ea: False
        ida_compat.JUMP_SAID.clear()
        out = io.StringIO()
        try:
            with contextlib.redirect_stdout(out):
                mc_tree._jump(0x140003020)
                self.assertFalse(mc_tree._jump(0x140003020))
                self.loader.IDB_PATH = "/tmp/two.i64"
                self.assertFalse(mc_tree._jump(0x140003020))
        finally:
            self.compat.jump_to = saved
            ida_compat.JUMP_SAID.clear()
        self.assertEqual(out.getvalue().count("could not jump to"), 2)


class TestDirtreeUtils(unittest.TestCase):
    """The dirtree helpers must survive cursors the tree cannot resolve."""

    class FakeTree(object):
        """A tree whose pattern decides which cursors come back."""

        def __init__(self, items, resolve):
            self.items = items                  # {pattern: [cursor, ...]}
            self._resolve = resolve
            self._current = []
            self._index = 0

        def findfirst(self, iterator, pattern):
            self._current = list(self.items.get(pattern, []))
            self._index = 0
            return self._seek(iterator)

        def findnext(self, iterator):
            self._index += 1
            return self._seek(iterator)

        def _seek(self, iterator):
            if self._index >= len(self._current):
                return False
            iterator.cursor = self._current[self._index]
            return True

        def resolve_cursor(self, cursor):
            return self._resolve(cursor)

        def get_abspath(self, cursor):
            return cursor or "/"

        def get_parent_cursor(self, cursor):
            return "/".join(cursor.split("/")[:-1]) or "/"

        def find_entry(self, de):
            return de.path

    @staticmethod
    def _entry(isdir=False):
        import types
        return types.SimpleNamespace(isdir=isdir)

    def test_an_unresolved_entry_is_skipped(self):
        import pyclassinformer.dirtree_utils as dirtree_utils
        tree = self.FakeTree({"/*": ["/a", "/b", "/c"]},
                             resolve=lambda cursor: None if cursor == "/b" else self._entry())
        self.assertEqual([path for path, _, _ in
                          dirtree_utils.get_full_paths(tree)], ["/a", "/c"])

    def test_directories_are_walked_only_when_asked(self):
        import pyclassinformer.dirtree_utils as dirtree_utils
        tree = self.FakeTree({"/*": ["/a", "/d"], "/d/*": ["/d/x"]},
                             resolve=lambda cursor: self._entry(isdir=(cursor == "/d")))
        self.assertEqual([path for path, _, _ in dirtree_utils.get_full_paths(tree)],
                         ["/a"])
        self.assertEqual([path for path, _, _ in
                          dirtree_utils.get_full_paths(tree, recurse=True)],
                         ["/a", "/d/x"])

    def test_an_unknown_inode_gives_no_path(self):
        import pyclassinformer.dirtree_utils as dirtree_utils
        import types
        tree = types.SimpleNamespace(find_entry=lambda de: None,
                                     get_abspath=lambda cursor: "/x",
                                     get_parent_cursor=lambda cursor: "/")
        self.assertEqual(dirtree_utils.get_abs_path_by_inode(tree, 0x1234), "")
        self.assertEqual(dirtree_utils.get_parent_dir_by_inode(tree, 0x1234), "")


class TestPluginEntry(unittest.TestCase):

    def setUp(self):
        harness.reset_modules()
        import importlib
        import sys
        root = harness.ROOT
        if root not in sys.path:
            sys.path.insert(0, root)
        self.plugin = importlib.import_module("pyclassinformer_plugin")

    def test_plugin_can_be_created(self):
        plugin = self.plugin.PLUGIN_ENTRY()
        self.assertEqual(plugin.wanted_name, "PyClassInformer")
        flags = plugin.init()
        self.assertIsNotNone(flags)
        import ida_kernwin
        self.assertIn("pyclassinformer:execute", ida_kernwin.ACTIONS)
        self.assertIn("PyClassInformer/", [m[0] for m in ida_kernwin.MENU_ATTACHMENTS])
        plugin.term()

    def test_the_menu_entry_reads_the_answers(self):
        """The plugin's only menu entry: a refused registration is said.

        ``register_action()`` answers "``\\return`` success" (kernwin.hpp:5645)
        and the answer used to be thrown away, so an IDA that refused the action
        left the plugin with no menu entry and no word about it (round 89).
        """
        import ida_kernwin
        self.entry = self.plugin.PLUGIN_ENTRY()
        saved = ida_kernwin.register_action
        ida_kernwin.register_action = lambda desc: False
        try:
            _, out = harness.capture_stdout(self.entry.init)
        finally:
            ida_kernwin.register_action = saved
        messages = "".join(ida_kernwin.MESSAGES)
        self.assertIn("the menu entry could not be added", messages)
        self.assertIn("another action may already be using that name", messages)
        self.assertNotIn("pyclassinformer:execute", ida_kernwin.ACTIONS)
        # the export and port actions were refused in the same run: their own
        # warnings are the ones init() does not catch
        self.assertIn("could not be registered", out)

    def test_a_menu_entry_that_cannot_be_added_is_named_and_undone(self):
        """The SDK's cleanup, applied to the plugin's own entry (:5821-5827)."""
        import ida_kernwin
        self.entry = self.plugin.PLUGIN_ENTRY()
        saved = ida_kernwin.attach_action_to_menu
        ida_kernwin.attach_action_to_menu = lambda path, name, flags=0: False
        try:
            _, _out = harness.capture_stdout(self.entry.init)
            still_there = "pyclassinformer:execute" in ida_kernwin.ACTIONS
        finally:
            ida_kernwin.attach_action_to_menu = saved
        self.assertIn("its menu entry could not be added", "".join(ida_kernwin.MESSAGES))
        self.assertFalse(still_there)     # an action without its entry is only a name

    def test_the_action_carries_the_icon_it_loaded(self):
        """``action_desc_t``'s icon is "an optional icon ID to use" (:5072)."""
        import ida_kernwin
        self.entry = self.plugin.PLUGIN_ENTRY()
        self.entry.init()
        desc = ida_kernwin.ACTIONS["pyclassinformer:execute"]
        self.assertEqual(desc.icon, self.plugin.pci_plugin_t.act_icon)
        # the label is the *menu* text, which is grouped with the six others
        # under "PyClassInformer: ..." (round 104); the plugin's comment is what
        # IDA's own plugin list shows
        self.assertEqual(desc.label, self.plugin.pci_plugin_t.menu_label)
        self.assertEqual(desc.label, "PyClassInformer: Yet Another RTTI Parser")
        self.assertEqual(desc.tooltip, self.plugin.pci_plugin_t.wanted_name)
        self.entry.term()

    def test_term_without_init_is_harmless(self):
        """IDA deletes the plugin object even when the load failed.

        The absence of an exception was the whole test until round 188: it
        says nothing about *what* ``term()`` did to a plugin that never
        loaded, and a ``term()`` that unregistered half the menu and printed a
        page of it would still not raise.
        """
        import ida_kernwin
        before = dict(ida_kernwin.MENUS)
        plugin = self.plugin.PLUGIN_ENTRY()
        _, out = harness.capture_stdout(plugin.term)   # nothing was registered yet
        self.assertEqual("", out)
        self.assertEqual(before, dict(ida_kernwin.MENUS))

    def test_menu_icon_is_updated_by_action_name(self):
        """update_action_icon() takes the action name, not the menu path."""
        import ida_kernwin
        hook = self.plugin.pci_plugin_t.register_icon()
        del ida_kernwin.UPDATED_ICONS[:]
        hook.updated_actions()
        self.assertEqual(ida_kernwin.UPDATED_ICONS, [("pyclassinformer:execute",
                                                       self.plugin.pci_plugin_t.act_icon)])

    def test_double_term_is_harmless(self):
        """The second ``term()`` finds nothing left to remove, and says nothing
        about it (round 188: the exception was the only assertion)."""
        plugin = self.plugin.PLUGIN_ENTRY()
        plugin.init()
        harness.capture_stdout(plugin.term)
        _, out = harness.capture_stdout(plugin.term)
        self.assertEqual("", out)

    def test_a_second_load_of_the_actions_says_nothing(self):
        """The path a plugin reload takes: require (and reload) then register.

        ``_load_port_actions()`` requires ``pci_port``, which requires
        ``ida_compat``: the record of what this session registered is
        re-executed, while the actions of the previous load are still in IDA.
        Reporting them as somebody else's would be false -- they are the same
        three entries, still in the menu (round 89).
        """
        import ida_kernwin
        self.entry = self.plugin.PLUGIN_ENTRY()
        self.entry.init()
        before = sorted(ida_kernwin.MENU_ATTACHMENTS)
        _, out = harness.capture_stdout(self.plugin._load_export_actions)
        _, out2 = harness.capture_stdout(self.plugin._load_port_actions)
        self.assertEqual((out, out2), ("", ""))
        self.assertEqual(sorted(ida_kernwin.MENU_ATTACHMENTS), before)
        import pyclassinformer.pci_port as pci_port
        for name, _label, _what in pci_port.PORT_ACTIONS:
            self.assertIn(name, ida_kernwin.ACTIONS, name)
        self.entry.term()

    def test_plugin_can_be_reloaded(self):
        plugin = self.plugin.PLUGIN_ENTRY()
        plugin.init()
        plugin.term()
        plugin2 = self.plugin.PLUGIN_ENTRY()
        self.assertIsNotNone(plugin2.init())
        import ida_kernwin
        # the action is registered exactly once after a reload
        self.assertEqual(
            [a for a in ida_kernwin.ACTIONS if a == "pyclassinformer:execute"],
            ["pyclassinformer:execute"])
        self.assertEqual(
            len([m for m in ida_kernwin.MENU_ATTACHMENTS
                 if m[1] == "pyclassinformer:execute"]), 1)
        plugin2.term()


class TestAMethodListCutAtTheLimit(unittest.TestCase):
    """The 8192-slot cap is the other way a list can be short (round 49).

    A method walk that hits the cap used to say so only in the output window:
    the row's `Methods` cell said 8192 and the reports said nothing.  It is
    recorded like the slot-that-is-not-code stop, with its own reason, and every
    surface says which of the two happened.
    """

    def setUp(self):
        harness.reset_modules()

    def test_the_cap_is_recorded_and_said(self):
        import pyclassinformer.pci_utils as pci_utils
        img, expected = harness.build(harness.SI_CLASSES, x64=True)
        ea = min(expected["vftables"])
        u = pci_utils.utils.get(refresh=True)
        found, out = harness.capture_stdout(
            lambda: list(pci_utils.get_vtbl_methods(ea, u=u, max_entries=1)))
        self.assertEqual(len(found), 1)
        self.assertIn("Warning: the vftable at {:#x} is longer than the method "
                      "walk reads (max_entries = 1)".format(ea), out)
        record = u.truncated_slots[ea]
        self.assertEqual(record["reason"], "limit")
        self.assertEqual(record["max_entries"], 1)
        self.assertEqual(record["slot"], ea + img.ptr_size)
        self.assertEqual(record["value"], expected["vftables"][ea]["methods"][1])

    def test_a_complete_list_records_nothing(self):
        import pyclassinformer.pci_utils as pci_utils
        img, expected = harness.build(harness.SI_CLASSES, x64=True)
        ea = min(expected["vftables"])
        u = pci_utils.utils.get(refresh=True)
        found = list(pci_utils.get_vtbl_methods(ea, u=u))
        self.assertEqual(len(found), 2)
        self.assertNotIn(ea, u.truncated_slots)

    def test_the_words_of_the_two_reasons_differ(self):
        import pyclassinformer.msvc_rtti as msvc_rtti
        img, expected = harness.build(harness.SI_CLASSES, x64=True)
        ea = min(expected["vftables"])
        fake = types.SimpleNamespace(truncated_slots={
            ea: {"slot": 0x1400030e8, "value": 0x140001800, "reason": "no_code",
                 "max_entries": None}})
        self.assertEqual(msvc_rtti.walk_stopped_short(ea, u=fake),
                         "walk stopped at 0x1400030e8")
        self.assertEqual(msvc_rtti.walk_stopped_text(ea, u=fake),
                         "method walk stopped at 0x1400030e8 (the slot holds "
                         "0x140001800, which IDA has not made code)")
        fake.truncated_slots[ea] = {"slot": 0x1400031c0, "value": 0x140001020,
                                    "reason": "limit", "max_entries": 8192}
        self.assertEqual(msvc_rtti.walk_stopped_short(ea, u=fake), "cut at 8192 slots")
        self.assertEqual(msvc_rtti.walk_stopped_text(ea, u=fake),
                         "method list cut at 8192 slots (the vftable has more)")
        self.assertIsNone(msvc_rtti.walk_stopped(0xdead, u=fake))
        self.assertEqual(msvc_rtti.walk_stopped_short(0xdead, u=fake), "")
        self.assertEqual(msvc_rtti.walk_stopped_text(0xdead, u=fake), "")


class TestTheEndOfTheVftableCannotBeChecked(unittest.TestCase):
    """`ida_bytes.is_struct()` failing must not make a list silently too long.

    The walk stops at the beginning of a typed structure (the slot in front of
    the next vftable is one).  If that check raises, the walk keeps going, so
    the list may include slots of the next structure -- the opposite of round
    45's short list, and just as invisible.  Round 47: it says so, once.
    """

    def setUp(self):
        harness.reset_modules()

    def methods(self, img, ea, patched=True):
        import ida_bytes
        import pyclassinformer.pci_utils as pci_utils
        u = pci_utils.utils.get(refresh=True)
        if not patched:
            return list(pci_utils.get_vtbl_methods(ea, u=u)), ""
        saved = ida_bytes.is_struct

        def boom(flags):
            raise ValueError("no structure information")

        ida_bytes.is_struct = boom
        try:
            return harness.capture_stdout(
                lambda: [list(pci_utils.get_vtbl_methods(ea, u=u)) for ea in
                         sorted(self.expected["vftables"])])
        finally:
            ida_bytes.is_struct = saved

    def test_the_note_names_the_cause_once(self):
        img, expected = harness.build(harness.SI_CLASSES, x64=True)
        self.expected = expected
        lists, out = self.methods(img, None)
        self.assertEqual(len(lists), len(expected["vftables"]))
        self.assertEqual(out.count("[PyClassInformer]"), 1)
        self.assertIn("could not be checked against the structure types "
                      "(ValueError: no structure information)", out)
        self.assertIn("A method list may include slots that belong to the next "
                      "structure.", out)

    def test_the_note_survives_a_second_run(self):
        """The flag is per run (utils is rebuilt by prepare()), not per database."""
        img, _ = harness.build(harness.SI_CLASSES, x64=True)
        import ida_bytes
        saved = ida_bytes.is_struct

        def boom(flags):
            raise ValueError("no structure information")

        ida_bytes.is_struct = boom
        try:
            _, first = harness.capture_stdout(harness.parse, img)
            _, second = harness.capture_stdout(harness.parse, img)
        finally:
            ida_bytes.is_struct = saved
        self.assertEqual(first.count("could not be checked"), 1)
        self.assertEqual(second.count("could not be checked"), 1)

    def test_the_report_says_the_check_failed(self):
        """A file on its own has to say that the method lists may be too long."""
        import json
        import ida_bytes
        import pyclassinformer.pci_report as pci_report
        img, _ = harness.build(harness.SI_CLASSES, x64=True)
        saved = ida_bytes.is_struct

        def boom(flags):
            raise ValueError("no structure information")

        ida_bytes.is_struct = boom
        try:
            result = harness.quiet(harness.parse, img)
        finally:
            ida_bytes.is_struct = saved
        doc = json.loads(pci_report.build_json(result))
        self.assertTrue(doc["structure_check_failed"])

    def test_the_record_names_the_vftable_and_the_first_slot(self):
        """Once per run is the *note*; the record is per vftable (round 51)."""
        import pyclassinformer.pci_utils as pci_utils
        img, expected = harness.build(harness.SI_CLASSES, x64=True)
        self.expected = expected
        lists, out = self.methods(img, None)
        u = pci_utils.utils.get()
        records = u.unchecked_ends
        self.assertEqual(sorted(records), sorted(expected["vftables"]))
        for vtable in sorted(records):
            # the slot in front of the next structure: one slot past the end of
            # this vftable's method run, and inside this vftable's segment
            slot = records[vtable]["slot"]
            self.assertGreater(slot, vtable)
            self.assertEqual(records[vtable]["error"],
                             "ValueError: no structure information")
        # the note is still printed once for all of them
        self.assertEqual(out.count("could not be checked against the structure "
                                   "types"), 1)

    def test_the_record_keeps_the_first_slot_the_check_raised_on(self):
        """The walk raises on every slot it tries: the record says where the
        doubt *starts*, and the note of the run names the same address."""
        import pyclassinformer.pci_utils as pci_utils
        img, expected = harness.build(harness.SI_CLASSES, x64=True)
        self.expected = expected
        _, out = self.methods(img, None)
        u = pci_utils.utils.get()
        vftables = sorted(expected["vftables"])
        for vtable in vftables:
            # the first slot after the first method: the check can only raise
            # on a slot that follows a method
            self.assertEqual(u.unchecked_ends[vtable]["slot"],
                             vtable + u.PTR_SIZE)
        # the note is printed once, for the vftable the run met first, and it
        # names the same address as that vftable's record
        self.assertEqual(out.count("could not be checked against the structure "
                                   "types"), 1)
        self.assertIn("the vftable at {:#x} could not be checked".format(
            u.unchecked_ends[vftables[0]]["slot"]), out)

    def test_a_working_check_records_nothing(self):
        import pyclassinformer.pci_utils as pci_utils
        img, expected = harness.build(harness.SI_CLASSES, x64=True)
        u = pci_utils.utils.get(refresh=True)
        for vtable in sorted(expected["vftables"]):
            list(pci_utils.get_vtbl_methods(vtable, u=u))
        self.assertEqual(u.unchecked_ends, {})

    def test_a_working_check_says_nothing(self):
        img, _ = harness.build(harness.SI_CLASSES, x64=True)
        result, out = harness.capture_stdout(harness.parse, img)
        self.assertTrue(result)
        self.assertNotIn("could not be checked", out)


class TestAMethodSlotThatIsNotCode(unittest.TestCase):
    """A slot that holds a code address IDA has not analysed (round 45).

    The method walk ends at the first slot that does not point to code, which is
    the end of the vftable in every layout a compiler produces.  A slot that
    holds an address inside the code segment that IDA has not made code is a
    method: stopping there drops it and every later method of that vftable, so
    the walk has to say that it stopped -- a short list must not look complete.
    """

    def setUp(self):
        harness.reset_modules()

    def build(self, patch=True):
        """Build ``SI_CLASSES``; ``patch`` makes slot 1 of every vftable
        hold ``.text``+0x800, an address IDA has not turned into code."""
        def unexplored(img):
            for ea in img.expected["vftables"]:
                slot = ea + img.ptr_size
                target = img.text.start_ea + 0x800
                img.img.write_uint(slot, target, img.ptr_size)
                img._define_offset(slot, target)

        img, expected = harness.build(harness.SI_CLASSES, x64=True,
                                      extra_setup=unexplored if patch else None)
        return img, expected

    def methods(self, img, ea):
        import pyclassinformer.pci_utils as pci_utils
        u = pci_utils.utils.get(refresh=True)
        return list(pci_utils.get_vtbl_methods(ea, u=u))

    def test_the_walk_reports_where_it_stopped(self):
        import pyclassinformer.pci_utils as pci_utils
        img, expected = self.build()
        ea = max(expected["vftables"])
        slot = ea + img.ptr_size
        u = pci_utils.utils.get(refresh=True)
        found, out = harness.capture_stdout(
            lambda: list(pci_utils.get_vtbl_methods(ea, u=u)))
        # the real list is two slots long; only the first one is reported
        self.assertEqual(len(found), 1)
        self.assertIn("Note: the method walk of the vftable at {:#x} stopped at "
                      "{:#x}".format(ea, slot), out)
        self.assertIn("{:#x}".format(img.text.start_ea + 0x800), out)

    def test_the_note_is_written_once_per_slot(self):
        """The list, the dump and the report all walk the same vftable."""
        import pyclassinformer.pci_utils as pci_utils
        img, expected = self.build()
        ea = max(expected["vftables"])
        u = pci_utils.utils.get(refresh=True)
        _, out = harness.capture_stdout(
            lambda: [list(pci_utils.get_vtbl_methods(ea, u=u)) for _ in range(3)])
        self.assertEqual(out.count("[PyClassInformer]"), 1)

    def test_a_slot_that_points_to_data_is_the_normal_end(self):
        """The previous slot holds the locator pointer of the next vftable."""
        img, expected = self.build(patch=False)
        for ea in expected["vftables"]:
            self.assertEqual(len(self.methods(img, ea)), 2)
        # ... and a slot that holds a data pointer where the walk stops
        from pyclassinformer import pci_utils
        u = pci_utils.utils.get(refresh=True)
        slot = max(expected["vftables"]) + img.ptr_size
        img.img.write_uint(slot, img.rdata.start_ea, img.ptr_size)
        img._define_offset(slot, img.rdata.start_ea)
        found, out = harness.capture_stdout(
            lambda: list(pci_utils.get_vtbl_methods(max(expected["vftables"]), u=u)))
        self.assertEqual(len(found), 1)
        self.assertNotIn("[PyClassInformer]", out)

    def test_a_zero_slot_is_the_normal_end(self):
        img, expected = self.build(patch=False)
        import pyclassinformer.pci_utils as pci_utils
        ea = max(expected["vftables"])
        slot = ea + img.ptr_size
        img.img.write_uint(slot, 0, img.ptr_size)
        u = pci_utils.utils.get(refresh=True)
        found, out = harness.capture_stdout(
            lambda: list(pci_utils.get_vtbl_methods(ea, u=u)))
        self.assertEqual(found, expected["vftables"][ea]["methods"][:1])
        self.assertNotIn("[PyClassInformer]", out)

    def test_a_parse_says_it_too(self):
        """The user sees the note, not only a caller of the walk."""
        img, expected = self.build()
        result, out = harness.capture_stdout(harness.parse, img)
        self.assertIn("has not made code", out)
        self.assertEqual(out.count("[PyClassInformer]"), len(expected["vftables"]))
        # the class is still reported, with the methods before the stop
        methods = [len(info.vfeas) for info in result.values() if info.vfeas]
        self.assertTrue(methods)
        self.assertTrue(all(n == 1 for n in methods))

    def test_a_second_run_in_the_same_database_says_it_again(self):
        img, expected = self.build()
        _, first = harness.capture_stdout(harness.parse, img)
        _, second = harness.capture_stdout(harness.parse, img)
        self.assertEqual(first.count("[PyClassInformer]"), second.count("[PyClassInformer]"))



class TestTheExportedFolder(unittest.TestCase):
    """:mod:`pyclassinformer.pci_config` remembers where the last export went.

    The export dialog asks for a *file name* only, so every export started in
    whatever folder IDA had last used and a second export had to be navigated
    to the same place again (round 125).  The folder is recorded in
    ``pci_export.json``, a file of its own: it is written after every export,
    while the options file is written only when the user asked for it.
    """

    def setUp(self):
        harness.reset_modules()
        import pyclassinformer.pci_config as pci_config
        self.config = pci_config
        self.tmpdir = tempfile.mkdtemp(prefix="pci_export_")
        self.addCleanup(shutil.rmtree, self.tmpdir, True)
        self.path = os.path.join(self.tmpdir, "pci_export.json")
        self.folder = os.path.join(self.tmpdir, "reports")
        os.mkdir(self.folder)

    def write(self, text):
        with open(self.path, "w", encoding="utf-8") as handle:
            handle.write(text)

    def test_a_missing_record_is_silent(self):
        """The first run has no export behind it, and nothing to say."""
        value, out = harness.capture_stdout(self.config.export_dir, self.path)
        self.assertEqual("", value)
        self.assertEqual("", out)

    def test_the_folder_is_remembered_and_read_back(self):
        file_path = os.path.join(self.folder, "sample_pci.json")
        self.assertEqual(self.folder, self.config.remember_export(file_path,
                                                                  self.path))
        self.assertEqual(self.folder, self.config.export_dir(self.path))

    def test_the_record_says_what_it_is(self):
        self.config.remember_export(os.path.join(self.folder, "a.json"), self.path)
        with open(self.path, encoding="utf-8") as handle:
            document = json.load(handle)
        self.assertEqual("pyclassinformer-export", document["format"])
        self.assertEqual(1, document["format_version"])
        self.assertEqual(self.folder, document["last_dir"])
        self.assertTrue(os.path.isabs(document["last_dir"]))

    def test_the_record_ends_with_a_newline(self):
        self.config.remember_export(os.path.join(self.folder, "a.json"), self.path)
        with open(self.path, "rb") as handle:
            self.assertTrue(handle.read().endswith(b"\n"))

    def test_a_damaged_record_says_so_once(self):
        self.write("{not json")
        value, out = harness.capture_stdout(self.config.export_dir, self.path)
        self.assertEqual("", value)
        self.assertEqual(1, out.count("Warning:"))
        self.assertIn("the last export folder in {} could not be read (".format(self.path),
                      out)
        self.assertIn("starts where IDA puts it", out)

    def test_a_record_of_another_kind_says_so(self):
        self.write('{"format": "pyclassinformer-options", "last_dir": "/tmp"}')
        value, out = harness.capture_stdout(self.config.export_dir, self.path)
        self.assertEqual("", value)
        self.assertIn("(it is not a file of an export folder)", out)

    def test_a_record_without_a_folder_says_so(self):
        self.write('{"format": "pyclassinformer-export", "format_version": 1, '
                   '"last_dir": 5}')
        value, out = harness.capture_stdout(self.config.export_dir, self.path)
        self.assertEqual("", value)
        self.assertIn("(it holds no folder)", out)

    def test_a_record_of_another_version_is_refused(self):
        """The record declares a version; the reader used to ignore it.

        A newer plugin on the same folder writes what a newer version means
        (round 183).
        """
        self.write('{"format": "pyclassinformer-export", "format_version": 2, '
                   '"last_dir": "/tmp"}')
        value, out = harness.capture_stdout(self.config.export_dir, self.path)
        self.assertEqual("", value)
        self.assertIn("(it is format_version 2, and this plugin reads 1)", out)

    def test_a_record_without_a_version_is_refused(self):
        self.write('{"format": "pyclassinformer-export", "last_dir": "/tmp"}')
        value, out = harness.capture_stdout(self.config.export_dir, self.path)
        self.assertEqual("", value)
        self.assertIn("(it has no format_version)", out)

    def test_a_folder_that_is_gone_is_silent(self):
        """The record is right and the disk changed: nothing to warn about."""
        gone = os.path.join(self.tmpdir, "deleted")
        os.mkdir(gone)
        self.config.remember_export(os.path.join(gone, "a.json"), self.path)
        os.rmdir(gone)
        value, out = harness.capture_stdout(self.config.export_dir, self.path)
        self.assertEqual("", value)
        self.assertEqual("", out)

    def test_a_record_that_cannot_be_written_says_so(self):
        path = os.path.join(self.tmpdir, "no", "such", "folder", "pci_export.json")
        value, out = harness.capture_stdout(
            self.config.remember_export, os.path.join(self.folder, "a.json"), path)
        self.assertEqual("", value)
        self.assertEqual(1, out.count("Warning:"))
        self.assertIn("the last export folder could not be saved to {}".format(path), out)

    def test_a_bare_name_is_the_current_folder(self):
        """A script that exports "report.json" exported it where it ran."""
        self.assertEqual(os.getcwd(),
                         self.config.remember_export("report.json", self.path))
        self.assertEqual(os.getcwd(), self.config.export_dir(self.path))

    def test_nothing_to_remember_is_silent(self):
        value, out = harness.capture_stdout(self.config.remember_export, "",
                                            self.path)
        self.assertEqual("", value)
        self.assertEqual("", out)
        self.assertFalse(os.path.exists(self.path))

    def test_a_second_broken_record_is_silent(self):
        """Exporting three reports into a read-only folder says one line, not three."""
        self.write("{not json")
        first = harness.capture_stdout(self.config.export_dir, self.path)[1]
        second = harness.capture_stdout(self.config.export_dir, self.path)[1]
        third = harness.capture_stdout(self.config.export_dir, self.path)[1]
        self.assertEqual(1, first.count("Warning:"))
        self.assertEqual("", second)
        self.assertEqual("", third)

    def test_a_second_record_of_the_wrong_kind_is_silent(self):
        """A file that parses and is not an export record says one line, not three.

        ``export_dir()`` has two ways to refuse a file: the read that fails
        (``pci_config.py:278-283``) and the file that reads and is not an
        export record of this version (``:290-295``).  The first was tested
        twice; the second's "said once" had never been reached, so a version
        that said the line per call -- the behaviour round 125 removed -- would
        have passed the suite.  Round 265 found it in §10's half-taken
        branches.
        """
        self.write('{"format": "something else", "format_version": 1}')
        first = harness.capture_stdout(self.config.export_dir, self.path)[1]
        second = harness.capture_stdout(self.config.export_dir, self.path)[1]
        self.assertEqual(1, first.count("Warning:"), first)
        self.assertIn("it is not a file of an export folder", first)
        self.assertEqual("", second)

    def test_a_second_failed_write_is_silent(self):
        path = os.path.join(self.tmpdir, "no", "such", "folder", "pci_export.json")
        file_path = os.path.join(self.folder, "a.json")
        first = harness.capture_stdout(self.config.remember_export, file_path, path)[1]
        second = harness.capture_stdout(self.config.remember_export, file_path, path)[1]
        self.assertEqual(1, first.count("Warning:"))
        self.assertEqual("", second)

    def test_a_different_path_says_its_own_warning(self):
        """Once per file, not once per session: another path is another thing."""
        broken = os.path.join(self.tmpdir, "one.json")
        other = os.path.join(self.tmpdir, "two.json")
        for path in (broken, other):
            with open(path, "w", encoding="utf-8") as handle:
                handle.write("{not json")
        first = harness.capture_stdout(self.config.export_dir, broken)[1]
        second = harness.capture_stdout(self.config.export_dir, other)[1]
        self.assertEqual(1, first.count("Warning:"))
        self.assertEqual(1, second.count("Warning:"))

    def test_the_two_files_of_the_machine_are_not_the_checkout(self):
        """A test may never write next to the module (rounds 124, 125)."""
        package = os.path.dirname(os.path.abspath(self.config.__file__))
        for path in (self.config.PATH, self.config.EXPORT_PATH):
            self.assertNotEqual(package, os.path.dirname(path), path)
        self.assertEqual(os.path.dirname(self.config.PATH),
                         os.path.dirname(self.config.EXPORT_PATH))
        self.assertNotEqual(self.config.PATH, self.config.EXPORT_PATH)


class TestReportOnly(unittest.TestCase):
    """"Do not change the database", as one option (round 126).

    The five options that write -- a name, a comment, a folder -- are tedious to
    untick one by one and easy to miss; ``report_only`` is the whole of them
    turned off, and the dialog shows the same plan (the boxes are unticked and
    greyed out) so the user can see it before the run.
    """

    def setUp(self):
        harness.reset_modules()
        import pyclassinformer.pci_config as pci_config
        import pyclassinformer.pci_config_form as pci_config_form
        self.config = pci_config
        self.form_mod = pci_config_form

    def test_the_five_are_the_writing_options(self):
        self.assertEqual(("annotate", "rnvm", "rncd", "mvvm", "mvcd"),
                         self.config.WRITES)
        for name in self.config.WRITES:
            self.assertIn(name, self.config.OPTIONS)
        # every option that writes is on the list: the others must not be there
        self.assertFalse({"alldata", "rtti", "summary", "verbose", "exana",
                          "pdbsyms", "report_only", "export_report",
                          "remember"} & set(self.config.WRITES))

    def test_report_only_turns_the_five_off(self):
        config = self.config.pci_config(report_only=True)
        for name in self.config.WRITES:
            self.assertFalse(getattr(config, name), name)
        # ... and leaves everything else alone
        self.assertFalse(config.alldata)
        self.assertTrue(config.rtti)
        self.assertTrue(config.summary)
        self.assertTrue(config.exana)          # a tree, not a change to the .idb
        self.assertTrue(config.pdbsyms)

    def test_report_only_wins_over_an_explicit_option(self):
        """``annotate=True`` and ``report_only=True`` is one plan, not two."""
        config = self.config.pci_config(report_only=True, annotate=True,
                                        rnvm=True)
        self.assertFalse(config.annotate)
        self.assertFalse(config.rnvm)

    def test_a_positional_call_still_means_what_it_did(self):
        """The new option is the last parameter: ``pci_config(True, False)`` is
        still "all data, no RTTI dump" and not "all data, report only"."""
        config = self.config.pci_config(True, False)
        self.assertTrue(config.alldata)
        self.assertFalse(config.rtti)
        self.assertFalse(config.report_only)

    def test_report_only_is_off_by_default(self):
        config = self.config.pci_config()
        self.assertFalse(config.report_only)
        self.assertTrue(config.annotate)

    def form_with(self, **kwargs):
        config = self.config.pci_config(**kwargs)
        form = self.form_mod.pci_form_t(dirtree=True, defaults=config)
        form.OnFormChange(0)
        return form

    def test_ticking_it_greys_the_five_out(self):
        import ida_kernwin
        form = self.form_with()
        form.SetControlValue(form.report_only, True)
        form.OnFormChange(0)
        for name in self.config.WRITES:
            self.assertFalse(getattr(form, name).checked, name)
            self.assertIn(getattr(form, name), ida_kernwin.Form.DISABLED, name)

    def test_unticking_it_gives_the_five_back(self):
        import ida_kernwin
        form = self.form_with()
        form.SetControlValue(form.report_only, True)
        form.OnFormChange(0)
        form.SetControlValue(form.report_only, False)
        form.OnFormChange(0)
        for name in self.config.WRITES:
            self.assertTrue(getattr(form, name).checked, name)
            self.assertNotIn(getattr(form, name), ida_kernwin.Form.DISABLED, name)

    def test_without_a_dirtree_the_three_stay_off(self):
        """The dirtree note owns exana/mvvm/mvcd: unticking report_only must not
        give them back on an IDA that has no ida_dirtree."""
        import ida_kernwin
        form = self.form_mod.pci_form_t(dirtree=False)
        form.OnFormChange(0)
        for name in ("exana", "mvvm", "mvcd"):
            self.assertIn(getattr(form, name), ida_kernwin.Form.DISABLED, name)
        form.SetControlValue(form.report_only, True)
        form.OnFormChange(0)
        form.SetControlValue(form.report_only, False)
        form.OnFormChange(0)
        for name in ("exana", "mvvm", "mvcd"):
            self.assertIn(getattr(form, name), ida_kernwin.Form.DISABLED, name)
            self.assertFalse(getattr(form, name).checked, name)
        # ... and the other two come back, because they were never the note's
        for name in ("annotate", "rnvm", "rncd"):
            self.assertNotIn(getattr(form, name), ida_kernwin.Form.DISABLED, name)
            self.assertTrue(getattr(form, name).checked, name)

    def test_a_dialog_that_opens_read_only_shows_it(self):
        import ida_kernwin
        form = self.form_with(report_only=True)
        self.assertTrue(form.report_only.checked)
        for name in self.config.WRITES:
            self.assertFalse(getattr(form, name).checked, name)
            self.assertIn(getattr(form, name), ida_kernwin.Form.DISABLED, name)

    def test_the_dialog_returns_report_only(self):
        import ida_kernwin
        original = ida_kernwin.Form.MOCK_EXECUTE_RESULT
        ida_kernwin.Form.MOCK_EXECUTE_RESULT = 1
        form_cls = self.form_mod.pci_form_t

        def fake_form(dirtree=True, defaults=None):
            form = form_cls(dirtree=dirtree, defaults=defaults)
            form.OnFormChange(0)
            form.SetControlValue(form.report_only, True)
            form.OnFormChange(0)
            return form

        self.form_mod.pci_form_t = fake_form
        try:
            config = form_cls.show(saved_path=os.path.join(
                tempfile.mkdtemp(prefix="pci_ro_"), "none.json"))
        finally:
            self.form_mod.pci_form_t = form_cls
            ida_kernwin.Form.MOCK_EXECUTE_RESULT = original
        self.assertTrue(config.report_only)
        for name in self.config.WRITES:
            self.assertFalse(getattr(config, name), name)

    def test_a_saved_read_only_answer_is_greyed_again(self):
        """The remembered answers include this one: the file says the plan."""
        tmpdir = tempfile.mkdtemp(prefix="pci_ro_")
        self.addCleanup(shutil.rmtree, tmpdir, True)
        path = os.path.join(tmpdir, "pci_options.json")
        self.config.save(self.config.pci_config(report_only=True), path)
        saved = self.config.saved(path)
        self.assertTrue(saved.report_only)
        form = self.form_mod.pci_form_t(dirtree=True, defaults=saved)
        form.OnFormChange(0)
        for name in self.config.WRITES:
            self.assertFalse(getattr(form, name).checked, name)


class TestTheSavedOptions(unittest.TestCase):
    """:mod:`pyclassinformer.pci_config` remembers the answers (round 124).

    The dialog used to start from the defaults every time: twelve boxes, and an
    analyst who wanted the same three of them re-ticked them on every run.  The
    answers are written to a small JSON next to the module -- no registry, no
    database -- and read back by the next dialog.
    """

    def setUp(self):
        harness.reset_modules()
        import pyclassinformer.pci_config as pci_config
        import pyclassinformer.pci_config_form as pci_config_form
        self.config = pci_config
        self.form_mod = pci_config_form
        self.tmpdir = tempfile.mkdtemp(prefix="pci_saved_")
        self.path = os.path.join(self.tmpdir, "pci_options.json")
        self.addCleanup(shutil.rmtree, self.tmpdir, True)

    def write(self, text):
        with open(self.path, "w", encoding="utf-8") as handle:
            handle.write(text)

    def test_a_run_writes_and_the_next_one_reads(self):
        config = self.config.pci_config(verbose=True, annotate=False, alldata=True,
                                        export_report=True, remember=False)
        self.assertEqual(self.path, self.config.save(config, self.path))
        back = self.config.saved(self.path)
        self.assertIsNotNone(back)
        for name in self.config.OPTIONS:
            self.assertEqual(getattr(back, name), getattr(config, name), name)

    def test_the_file_says_what_it_is(self):
        """A marker and a version, like every file this plugin writes."""
        self.config.save(self.config.pci_config(), self.path)
        with open(self.path, encoding="utf-8") as handle:
            document = json.load(handle)
        self.assertEqual("pyclassinformer-options", document["format"])
        self.assertEqual(1, document["format_version"])
        self.assertEqual(sorted(self.config.OPTIONS), sorted(document["options"]))

    def test_the_file_ends_with_a_newline(self):
        self.config.save(self.config.pci_config(), self.path)
        with open(self.path, "rb") as handle:
            self.assertTrue(handle.read().endswith(b"\n"))

    def test_a_key_of_a_later_version_is_ignored(self):
        self.write('{"format": "pyclassinformer-options", "format_version": 1, '
                   '"options": {"verbose": true, "from_the_future": true}}')
        config = self.config.saved(self.path)
        self.assertTrue(config.verbose)
        self.assertFalse(hasattr(config, "from_the_future"))

    def test_a_value_of_the_wrong_type_is_ignored(self):
        self.write('{"format": "pyclassinformer-options", "format_version": 1, '
                   '"options": {"verbose": "yes", "summary": false}}')
        config = self.config.saved(self.path)
        self.assertFalse(config.verbose)          # not "yes"
        self.assertFalse(config.summary)          # a real answer

    def test_a_key_nobody_reads_is_said_with_the_options_that_are_read(self):
        """The other half of round 124's promise (round 244).

        A key of a later version is ignored instead of refusing the file -- that
        stays -- but it is said now, with the names this version does read: a
        misspelled ``report_only`` is the option that makes a run read-only, and
        a file that says it while nothing reads it is a run that writes.
        """
        self.write('{"format": "pyclassinformer-options", "format_version": 1, '
                   '"options": {"verbose": true, "report_ony": true}}')
        config, out = harness.capture_stdout(self.config.saved, self.path)
        self.assertTrue(config.verbose)            # the keys it does read work
        self.assertIn("have a key this version does not read ('report_ony')", out)
        self.assertIn("the options are alldata, report_only, rtti", out)

    def test_a_value_that_is_not_a_flag_says_what_is_used_instead(self):
        """``"report_only": "yes"`` is a read-only file that writes (round 244).

        ``json`` reads ``true`` and ``false`` and nothing else, so a hand-edited
        ``"yes"`` was dropped in silence -- and the default of ``report_only``
        is off, the opposite of what the file says.  One line names the value and
        the answer that is used.
        """
        self.write('{"format": "pyclassinformer-options", "format_version": 1, '
                   '"options": {"report_only": "yes"}}')
        config, out = harness.capture_stdout(self.config.saved, self.path)
        self.assertFalse(config.report_only)       # the default, now said
        self.assertIn("give 'report_only' the value 'yes'", out)
        self.assertIn("which is not true or false, so the default is used: "
                      "report_only is off", out)

    def test_the_file_this_plugin_writes_says_nothing(self):
        self.config.save(self.config.pci_config(verbose=True), self.path)
        config, out = harness.capture_stdout(self.config.saved, self.path)
        self.assertEqual("", out)
        self.assertTrue(config.verbose)

    def test_a_file_cannot_say_report_only_and_write_as_well(self):
        """The answers go through the constructor, so the file's "report only"
        means what the option means.  Set as attributes, ``report_only`` and
        ``annotate`` could both be on, and a remembered read-only run would
        write to the database (round 153)."""
        self.write('{"format": "pyclassinformer-options", "format_version": 1,'
                   ' "options": {"report_only": true, "annotate": true,'
                   ' "rnvm": true}}')
        config = self.config.saved(self.path)
        self.assertTrue(config.report_only)
        for name in self.config.WRITES:
            self.assertFalse(getattr(config, name), name)
        built = self.config.pci_config(report_only=True, annotate=True)
        for name in self.config.OPTIONS:
            self.assertEqual(getattr(config, name), getattr(built, name), name)

    def test_every_way_a_file_can_say_report_only_is_the_constructor(self):
        """Sixty-four files: ``report_only`` and the five writing options in
        every combination (round 153).

        Set on a blank config, most of them disagree with the constructor;
        handed to it, none can.
        """
        names = ("report_only",) + self.config.WRITES
        for number in range(2 ** len(names)):
            answers = {name: bool(number & (1 << bit))
                       for bit, name in enumerate(names)}
            self.write(json.dumps({"format": self.config.KIND,
                                   "format_version": self.config.FORMAT_VERSION,
                                   "options": answers}))
            config = self.config.saved(self.path)
            built = self.config.pci_config(**answers)
            for name in self.config.OPTIONS:
                self.assertEqual(getattr(config, name), getattr(built, name),
                                 (answers, name))

    def test_the_dialog_of_such_a_file_stays_read_only(self):
        """... and the dialog it opens says the same: the five are unticked and
        greyed out, which is what the user is shown before the run."""
        import ida_kernwin
        self.write('{"format": "pyclassinformer-options", "format_version": 1,'
                   ' "options": {"report_only": true, "annotate": true}}')
        form = self.form_mod.pci_form_t(
            dirtree=True, defaults=self.config.saved(self.path))
        form.OnFormChange(0)
        self.assertTrue(form.report_only.checked)
        for name in self.config.WRITES:
            self.assertFalse(getattr(form, name).checked, name)
            self.assertIn(getattr(form, name), ida_kernwin.Form.DISABLED, name)

    def test_the_saved_search_area_is_the_only_radio_selected(self):
        """The default answer is "only .rdata", and a file that says so has to
        survive the second radio (round 154)."""
        self.write('{"format": "pyclassinformer-options", "format_version": 1,'
                   ' "options": {"alldata": false}}')
        form = self.form_mod.pci_form_t(dirtree=True,
                                        defaults=self.config.saved(self.path))
        self.assertEqual(0, form.search_area.value)
        self.assertTrue(form.rdata.selected)
        self.assertFalse(form.alldata.selected)

    def test_no_file_is_silent(self):
        """The first run of this version has nothing to read and nothing to say."""
        value, out = harness.capture_stdout(self.config.saved, self.path)
        self.assertIsNone(value)
        self.assertEqual("", out)

    def test_a_damaged_file_says_so_once(self):
        self.write("{not json")
        value, out = harness.capture_stdout(self.config.saved, self.path)
        self.assertIsNone(value)
        self.assertIn("the saved options in {} could not be used (".format(self.path),
                      out)
        self.assertIn("so the defaults are used.", out)
        self.assertEqual(1, out.count("Warning:"))

    def test_a_file_of_another_kind_says_so(self):
        self.write('{"format": "pyclassinformer-port", "options": {}}')
        value, out = harness.capture_stdout(self.config.saved, self.path)
        self.assertIsNone(value)
        self.assertIn("(it is not a file of saved options)", out)

    def test_a_file_that_is_not_an_object_says_so(self):
        """The document itself may be a list: the reason names the file, not a
        traceback from ``.get()``."""
        self.write('[1, 2, 3]')
        value, out = harness.capture_stdout(self.config.saved, self.path)
        self.assertIsNone(value)
        self.assertIn("(it is not a file of saved options)", out)

    def test_a_path_that_cannot_be_read_says_so(self):
        """A directory where the file should be is an OSError, not a crash."""
        value, out = harness.capture_stdout(self.config.saved, self.tmpdir)
        self.assertIsNone(value)
        self.assertEqual(1, out.count("Warning:"))
        self.assertIn("the saved options in {} could not be used (".format(self.tmpdir),
                      out)

    def test_a_file_without_options_says_so(self):
        self.write('{"format": "pyclassinformer-options", "format_version": 1}')
        value, out = harness.capture_stdout(self.config.saved, self.path)
        self.assertIsNone(value)
        self.assertIn("(it holds no options)", out)

    def test_a_file_of_another_version_is_refused(self):
        """Both files declare a version, and both readers ignored it.

        Two machines, one plugin folder, one of them updated: the newer copy
        wrote ``pci_options.json`` with a version this copy does not know, and
        this copy applied it to its own option names as if they still meant the
        same thing (round 183).
        """
        self.write('{"format": "pyclassinformer-options", "format_version": 2, '
                   '"options": {"verbose": true}}')
        value, out = harness.capture_stdout(self.config.saved, self.path)
        self.assertIsNone(value)
        self.assertIn("(it is format_version 2, and this plugin reads 1)", out)
        self.assertEqual(1, out.count("Warning:"))

    def test_a_file_without_a_version_is_refused(self):
        self.write('{"format": "pyclassinformer-options", "options": {"verbose": true}}')
        value, out = harness.capture_stdout(self.config.saved, self.path)
        self.assertIsNone(value)
        self.assertIn("(it has no format_version)", out)

    def test_a_flag_is_not_a_version(self):
        """``True`` is an ``int`` and equals 1: the trap of round 180.

        A file that says ``"format_version": true`` says no version at all, and
        is refused rather than read as version 1.
        """
        self.write('{"format": "pyclassinformer-options", "format_version": true, '
                   '"options": {"verbose": true}}')
        value, out = harness.capture_stdout(self.config.saved, self.path)
        self.assertIsNone(value)
        self.assertIn("(it has no format_version)", out)

    def test_a_file_that_cannot_be_written_says_so(self):
        """A read-only plugin folder must not look like a saved setting."""
        path = os.path.join(self.tmpdir, "no", "such", "directory", "options.json")
        value, out = harness.capture_stdout(self.config.save,
                                            self.config.pci_config(), path)
        self.assertEqual("", value)
        self.assertIn("the options could not be saved to {}".format(path), out)
        self.assertIn("so the next run starts with the defaults.", out)

    def test_the_dialog_starts_with_the_saved_answers(self):
        self.config.save(self.config.pci_config(verbose=True, export_report=True),
                         self.path)
        form_cls = self.form_mod.pci_form_t
        seen = {}

        def fake_form(dirtree=True, defaults=None):
            seen["defaults"] = defaults
            form = form_cls(dirtree=dirtree, defaults=defaults)
            seen["form"] = form
            return form

        self.form_mod.pci_form_t = fake_form
        try:
            value = form_cls.show(saved_path=self.path)     # Execute() = 0: cancel
        finally:
            self.form_mod.pci_form_t = form_cls
        self.assertIsNone(value)
        self.assertTrue(seen["defaults"].verbose)
        form = seen["form"]
        form.OnFormChange(0)
        self.assertTrue(form.verbose.checked)
        self.assertTrue(form.export_report.checked)

    def test_the_search_area_is_the_saved_one(self):
        """The radio group is an option too: "all data" must survive a run."""
        config = self.config.pci_config(alldata=True)
        form = self.form_mod.pci_form_t(dirtree=False, defaults=config)
        form.OnFormChange(0)
        self.assertTrue(form.alldata.selected)
        self.assertFalse(form.rdata.selected)
        self.assertFalse(form.mvvm.checked)       # no dirtree: the note still wins

    def test_a_saved_answer_survives_the_dirtree_note(self):
        """The three folder options keep the saved answer, not "on"."""
        config = self.config.pci_config(exana=False, mvvm=False, mvcd=False)
        form = self.form_mod.pci_form_t(dirtree=True, defaults=config)
        form.OnFormChange(0)
        for name in ("exana", "mvvm", "mvcd"):
            self.assertFalse(getattr(form, name).checked, name)

    def test_the_dialog_returns_remember(self):
        import ida_kernwin
        original = ida_kernwin.Form.MOCK_EXECUTE_RESULT
        ida_kernwin.Form.MOCK_EXECUTE_RESULT = 1
        form_cls = self.form_mod.pci_form_t

        def fake_form(dirtree=True, defaults=None):
            form = form_cls(dirtree=dirtree, defaults=defaults)
            form.OnFormChange(0)
            form.SetControlValue(form.remember, False)
            return form

        self.form_mod.pci_form_t = fake_form
        try:
            config = form_cls.show(saved_path=os.path.join(self.tmpdir, "none.json"))
        finally:
            self.form_mod.pci_form_t = form_cls
            ida_kernwin.Form.MOCK_EXECUTE_RESULT = original
        self.assertFalse(config.remember)




class TestTheAnswersTheCorpusNeverAsks(unittest.TestCase):
    """``utils``' own refusals: a bad address, a database with no code segment.

    §12 of the inventory listed them as lines no run executes.  Each is a
    guard in a helper that a database with the usual three segments never
    reaches -- so each is a line a test reaches by asking the question the
    guard is there for (round 220).
    """

    def setUp(self):
        self.img, self.expected = harness.build(harness.SI_CLASSES, x64=True)

    def test_an_address_that_is_nowhere_normalizes_to_itself(self):
        import ida_idaapi
        import pyclassinformer.pci_utils as pci_utils
        u = pci_utils.utils.get()
        self.assertEqual(ida_idaapi.BADADDR, u.normalize_code_ptr(ida_idaapi.BADADDR))

    def test_no_address_is_no_string(self):
        import ida_idaapi
        import pyclassinformer.pci_utils as pci_utils
        u = pci_utils.utils.get()
        self.assertIsNone(u.get_strlit(None))
        self.assertIsNone(u.get_strlit(ida_idaapi.BADADDR))
        self.assertIsNone(u.get_strlen(None))

    def test_a_database_with_no_code_segment_accepts_every_address(self):
        """``in_text()`` answers True when there is nothing to compare with.

        A packed sample can rename or drop its sections; the parser then has no
        ``.text`` to bound the walk, and a bound it does not know must not
        refuse every address in the database.
        """
        import pyclassinformer.pci_utils as pci_utils
        u = object.__new__(pci_utils.utils)
        u.text = None
        self.assertTrue(u.in_text(0x401000))
        self.assertTrue(u.in_text(0))

    def test_a_method_walk_with_no_utils_instance_finds_the_one_of_the_database(self):
        """``get_vtbl_methods(ea)`` with no ``u`` uses the open database's."""
        import pyclassinformer.pci_utils as pci_utils
        vtable = sorted(self.result_keys())[0]
        methods = list(pci_utils.get_vtbl_methods(vtable))
        self.assertTrue(methods)
        self.assertTrue(all(isinstance(ea, int) for ea in methods))

    def test_a_vftable_outside_every_segment_has_no_methods(self):
        import pyclassinformer.pci_utils as pci_utils
        self.assertEqual([], list(pci_utils.get_vtbl_methods(0xDEAD0000)))

    def test_a_slot_that_points_at_code_is_not_reported_as_unexplored(self):
        """``_note_unexplored_slot()`` asks before it records (a second look).

        The walk calls it only after a slot failed to read as a method, and the
        caller's check is the one this repeats: a slot that *does* point at
        code must not be recorded as one IDA has not analysed.
        """
        import pyclassinformer.pci_utils as pci_utils
        u = pci_utils.utils.get()
        result = harness.quiet(harness.parse, self.img)
        vtable = sorted(result)[0]
        u.truncated_slots = {}
        pci_utils._note_unexplored_slot(vtable, vtable, u)
        self.assertEqual({}, u.truncated_slots)

    def test_a_structure_check_that_raises_is_recorded_once(self):
        """``_note_structure_check()`` fills its own dict when there is none."""
        import pyclassinformer.pci_utils as pci_utils
        u = object.__new__(pci_utils.utils)
        u.is_arm32 = False
        _, out = harness.capture_stdout(
            pci_utils._note_structure_check, 0x1000, 0x1010, ValueError("boom"), u)
        self.assertEqual({"slot": 0x1010, "error": "ValueError: boom"},
                         u.unchecked_ends[0x1000])
        self.assertTrue(u.structure_check_failed)
        self.assertIn("could not be checked", out)

    def test_a_walk_that_hits_the_cap_records_where_it_stopped(self):
        """The cap is not a silent cut: the slot after it is recorded."""
        import pyclassinformer.pci_utils as pci_utils
        u = object.__new__(pci_utils.utils)
        u.is_arm32 = False
        u.text = pci_utils.utils.get().text
        result = harness.quiet(harness.parse, self.img)
        vtable = sorted(result)[0]
        methods = list(pci_utils.get_vtbl_methods(vtable, u=u, max_entries=1))
        self.assertEqual(1, len(methods))
        self.assertEqual("limit", u.truncated_slots[vtable]["reason"])

    def test_a_pointer_slot_is_read_at_its_own_width(self):
        """A slot IDA typed as a qword/dword is read as one, without a hint.

        The parser always passes ``force_bitness=True`` (it reads vftables, and
        the segment says the width), so the branch that trusts the *flags* had
        no coverage: a caller reading a pointer it did not locate in a vftable
        has only the flags to go on.
        """
        import pyclassinformer.pci_utils as pci_utils
        result = harness.quiet(harness.parse, self.img)
        vtable = sorted(result)[0]
        self.assertEqual(pci_utils.utils.get().get_ptr(vtable),
                         pci_utils.get_offset_ptr(vtable))

    def test_a_pointer_slot_of_a_32_bit_image_is_read_as_a_dword(self):
        import pyclassinformer.pci_utils as pci_utils
        img, _expected = harness.build(harness.SI_CLASSES, x64=False)
        result = harness.quiet(harness.parse, img)
        vtable = sorted(result)[0]
        value = pci_utils.get_offset_ptr(vtable)
        self.assertTrue(0x400000 <= value < 0x500000)

    def test_a_note_makes_its_own_dict_when_the_object_has_none(self):
        """``_note_unexplored_slot()``'s ``slots is None``.

        §12 called it a second look at what ``utils.__init__`` already made.
        That is true of a ``utils`` of the database and not of the object the
        function is handed: the dict is made here when there is none, and a
        slot pointing into code IDA has not analysed is one way to ask
        (round 221).
        """
        import pyclassinformer.pci_utils as pci_utils
        img, _expected = harness.build(harness.SI_CLASSES, x64=True)
        vtable = min(img.expected["vftables"])
        slot = vtable + img.ptr_size
        img.img.write_uint(slot, img.text.start_ea + 0x800, img.ptr_size)
        img._define_offset(slot, img.text.start_ea + 0x800)
        u = pci_utils.utils.get()
        del u.truncated_slots
        _, out = harness.capture_stdout(
            pci_utils._note_unexplored_slot, vtable, slot, u)
        self.assertEqual("no_code", u.truncated_slots[vtable]["reason"])
        self.assertIn("IDA has not", out)

    def test_a_slot_whose_value_is_nowhere_has_no_function(self):
        """``get_offset_fptr()``: the value read is the bad address itself."""
        import ida_idaapi
        import pyclassinformer.pci_utils as pci_utils
        img, _expected = harness.build(harness.SI_CLASSES, x64=True)
        vtable = min(img.expected["vftables"])
        img.img.write_uint(vtable + img.ptr_size, ida_idaapi.BADADDR, img.ptr_size)
        self.assertEqual(ida_idaapi.BADADDR,
                         pci_utils.get_offset_fptr(vtable + img.ptr_size,
                                                   force_bitness=True))

    def test_a_vftable_in_the_last_slot_of_the_segment_stops_there(self):
        """The walk does not read past the end of the code segment."""
        import pyclassinformer.pci_utils as pci_utils
        img, _expected = harness.build(harness.SI_CLASSES, x64=True)
        last = img.text.end_ea - img.ptr_size
        img.img.write_uint(last, img.text.start_ea + 0x10, img.ptr_size)
        img._define_offset(last, img.text.start_ea + 0x10)
        methods = list(pci_utils.get_vtbl_methods(last))
        self.assertEqual([img.text.start_ea + 0x10], methods)

    def test_the_two_descriptors_group_a_class_three_ways(self):
        """``get_cols_by_col()``: the same TD, the same CHD, and one of each.

        A class with two vftables shares both descriptors; a database that lost
        one of them for a locator still says the class is the same, and the
        grouping has to answer with all three rows (round 221).
        """
        import pyclassinformer.pci_utils as pci_utils

        class Col(object):
            offset = 0

            def __init__(self, ea, tdea, chdea):
                self.ea = ea
                self.tdea = tdea
                self.chdea = chdea

        col = Col(1, 0x100, 0x200)
        same_td = Col(2, 0x100, None)
        same_chd = Col(3, None, 0x200)
        vftables = {other.ea: other for other in (col, same_td, same_chd)}
        u = pci_utils.utils.get()
        u._cols_cache = None
        self.assertEqual([1, 2, 3],
                         [other.ea for other in u.get_cols_by_col(col, vftables)])

    def test_the_xref_fallback_does_not_walk_every_vftable(self):
        """``get_cols_by_col()``: the locators are looked up, not walked.

        The xref fallback used to scan every vftable of the database for every
        locator, which is quadratic in the number of vftables (round 232).  It
        now looks the candidates up in a ``col.ea -> col`` index built once per
        result dictionary -- so the answers are the same and the number of
        passes over the dictionary does not follow the number of locators.
        """
        import pyclassinformer.pci_utils as pci_utils

        class Counting(dict):
            values_calls = 0

            def values(self):
                Counting.values_calls += 1
                return dict.values(self)

        img, _expected = harness.build(harness.MI_CLASSES, x64=True)
        result = harness.quiet(harness.parse, img)
        u = pci_utils.utils.get()
        u._cols_cache = None
        counting = Counting(result)
        answers = {ea: [col.ea for col in u.get_cols_by_col(col, counting)]
                   for ea, col in result.items()}
        self.assertEqual(4, len(answers))
        for eas in answers.values():
            self.assertTrue(eas)
        # one pass for the two lookups of the whole dictionary, not one per COL
        self.assertEqual(1, Counting.values_calls)
        u._cols_cache = None
        self.assertEqual(answers,
                         {ea: [col.ea for col in u.get_cols_by_col(col, result)]
                          for ea, col in result.items()})

    def test_a_virtual_base_is_in_the_path(self):
        """``get_col_bases()``: a base class descriptor with ``pdisp >= 0``.

        A class with a virtual base is one the corpus does not contain (no
        compiler emits one for these samples), so the branch that keeps such an
        entry had no coverage; the path is a structure of the database's own
        objects, and those can be handed in (round 221).
        """
        import pyclassinformer.pci_utils as pci_utils

        class Bcd(object):
            mdisp = 8
            pdisp = 0
            vdisp = 0

        class Bca(object):
            paths = {0: [[Bcd()]]}

        class Chd(object):
            bca = Bca()

        class Col(object):
            offset = 0

            def __init__(self, ea, tdea, chdea, chd=None):
                self.ea = ea
                self.tdea = tdea
                self.chdea = chdea
                self.chd = chd

        img, _expected = harness.build(harness.SI_CLASSES, x64=True)
        address = img.text.start_ea
        first = Col(address, 0x100, 0x200, Chd())
        second = Col(address + 16, 0x100, 0x200)
        u = pci_utils.utils.get()
        u._cols_cache = None
        bases = u.get_col_bases(first, {1: first, 2: second})
        self.assertEqual([8], [bcd.mdisp for bcd in bases])

    def test_a_damaged_array_leaves_every_path_whole(self):
        """``get_col_bases()``: a hop table that cannot be read.

        ``vi_offsets()`` reads the array, and an array whose base class
        descriptors are half mapped makes that read raise.  The paths are then
        handed on unsliced, which is what every surface did before round 277 --
        a class's base classes are worth more than the row that says which of
        them starts the subobject.
        """
        import pyclassinformer.pci_utils as pci_utils

        class Bcd(object):
            def __init__(self, name, mdisp):
                self.name = name
                self.mdisp = mdisp
                self.pdisp = -1
                self.vdisp = 0

        parent, inner = Bcd("D", 0), Bcd("B", 8)

        class Bca(object):
            #: the first path of the class is empty, which an array that lost an
            #: entry has: the entries it had are gone, the path is still listed
            paths = {0: [[], [parent, inner]], 8: [[parent, inner]]}

            def vi_offsets(self, col, col_offs):
                raise ValueError("the array is not mapped")

        class Col(object):
            def __init__(self, ea, offset):
                self.ea = ea
                self.tdea = 0x100
                self.chdea = 0x200
                self.offset = offset
                self.chd = type("Chd", (), {"bca": Bca()})()

        img, _expected = harness.build(harness.SI_CLASSES, x64=True)
        address = img.text.start_ea
        first = Col(address, 0)
        second = Col(address + 16, 8)
        u = pci_utils.utils.get()
        u._cols_cache = None
        bases = u.get_col_bases(first, {0: first, 8: second})
        self.assertEqual([0, 8], [bcd.mdisp for bcd in bases])

    def test_a_path_that_names_no_entry_at_the_offset_starts_at_the_class(self):
        """``_subobject_start()``: a path whose entries all sit somewhere else.

        A class whose first base has no vftable keeps its only vftable at that
        base's offset, and the paths of the class are handed on to the row --
        but a damaged array can list a path that names no entry at the offset at
        all.  Then the row starts at the class itself (round 278).
        """
        import pyclassinformer.pci_utils as pci_utils

        class Bcd(object):
            def __init__(self, name, mdisp):
                self.name = name
                self.mdisp = mdisp
                self.pdisp = -1
                self.vdisp = 0

        parent, inner = Bcd("D", 0), Bcd("A", 0)

        class Bca(object):
            paths = {0: [[parent, inner]], 8: [[parent, inner]]}

            def vi_offsets(self, col, col_offs):
                return []

        class Col(object):
            def __init__(self, ea, offset):
                self.ea = ea
                self.tdea = 0x100
                self.chdea = 0x200
                self.offset = offset
                self.chd = type("Chd", (), {"bca": Bca()})()

        img, _expected = harness.build(harness.SI_CLASSES, x64=True)
        address = img.text.start_ea
        first, second = Col(address, 0), Col(address + 16, 8)
        u = pci_utils.utils.get()
        u._cols_cache = None
        bases = u.get_col_bases(second, {0: first, 8: second})
        self.assertEqual(["D", "A"], [bcd.name for bcd in bases])

    def test_a_hop_list_that_cannot_be_read_falls_back_to_the_hop_table(self):
        """``_subobject_start()``: a hop list that raises is not a lost row.

        ``vi_hop_positions()`` is one reading of the array and ``vi_hop()``
        another; an array the database has half a mapping for makes the first
        raise, and the row still starts at the subobject the second names
        (round 279).
        """
        import pyclassinformer.pci_utils as pci_utils

        class Bcd(object):
            def __init__(self, name, mdisp=0, pdisp=-1):
                self.name = name
                self.mdisp = mdisp
                self.pdisp = pdisp
                self.vdisp = 0

        parent, hop, inner = Bcd("D"), Bcd("V2", pdisp=8), Bcd("A", mdisp=24)
        path = [parent, hop, inner]

        class Raising(object):
            paths = {0: [path], 24: [path]}

            def vi_offsets(self, col, col_offs):
                return [24]

            def vi_hop_positions(self, col, path):
                raise ValueError("the array is not mapped")

            def vi_hop(self, col, path):
                return 0, 1

        class OnlyHop(object):
            #: the same table without ``vi_hop_positions()``: what a stand-in
            #: written before round 279 has
            paths = {0: [path], 24: [path]}

            def vi_offsets(self, col, col_offs):
                return [24]

            def vi_hop(self, col, path):
                return 0, 1

        class Col(object):
            def __init__(self, ea, offset, bca):
                self.ea = ea
                self.tdea = 0x100
                self.chdea = 0x200
                self.offset = offset
                self.chd = type("Chd", (), {"bca": bca})()

        img, _expected = harness.build(harness.SI_CLASSES, x64=True)
        address = img.text.start_ea
        u = pci_utils.utils.get()
        for bca in (Raising(), OnlyHop()):
            first, second = Col(address, 0, bca), Col(address + 16, 24, bca)
            u._cols_cache = None
            bases = u.get_col_bases(second, {0: first, 24: second})
            self.assertEqual(["V2", "A"], [bcd.name for bcd in bases])

    def test_a_slot_below_the_first_address_is_not_a_vftable(self):
        """``is_vtable()``: a code segment that starts at the image's address 0.

        A loaded PE with no headers (or an imagebase of 0) has its text at 0,
        and then a slot in front of a vftable can be an address the database
        cannot hold a pointer at.  No corpus image has one, so the guard had no
        coverage; a ``utils`` of such a segment can be handed in (round 221).
        """
        import pyclassinformer.pci_utils as pci_utils

        class Seg(object):
            start_ea = 0
            end_ea = 0x1000

        u = object.__new__(pci_utils.utils)
        u.text = Seg()
        u.PTR_SIZE = 8
        u.is_arm32 = False
        u.get_ptr = lambda ea: 0x100        # a code address, inside the segment
        self.assertFalse(u.is_vtable(4))
        self.assertTrue(u.in_text(0x100))

    def result_keys(self):
        return harness.quiet(harness.parse, self.img)

if __name__ == "__main__":
    unittest.main()
