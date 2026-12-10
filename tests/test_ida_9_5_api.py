"""Every IDA API this plugin uses, checked against the official IDA 9.5 SDK.

The reference is the public SDK (``github.com/HexRaysSA/ida-sdk``, commit
"Updated SDK and IDAPython with IDA 9.5.0 release"): the headers in
``src/include``, the IDAPython sources in ``src/plugins/idapython`` (including
``api_contents.brief``, the list of everything the 9.5 modules export) and the
official examples.  The comments below name the file and line that documents the
behaviour each test pins, so the reasoning does not have to be rediscovered.

Three things came out of that comparison and are covered here:

  * ``modify_struct_member.py`` - the official example is about the very
    structure this plugin creates (``RTTICompleteObjectLocator``): a ``__ptr32``
    member in a 64 bit database is a 4 byte *RVA* offset, represented with
    ``FRB_OFFSET`` and ``REF_OFF64|REFINFO_RVAOFF``.  That is exactly what
    ``build_val_repr()`` does, and it had never been verified because the mock
    dropped the representation when it saved a type.
  * ``idc.add_struc()`` documents "-1 if can't define structure type" but the
    9.x implementation returns ``BADADDR`` (idc.py:4139 vs idc.py:4151), and
    ``add_struc_member()`` documents ``-1`` for "add at the end" and "typeid
    specifies the offset base" for an ``FF_0OFF`` member (idc.py:4184).
  * ``tinfo_t.find_udm()`` only promises "the index of the found member or -1"
    (typeinf.hpp:3724); whether it fills in the member it was given is not
    documented, so the member has to be read from ``get_udt_details()``.
"""

import unittest

import harness


class ApiCase(unittest.TestCase):
    """A database, the real (9.5 shaped) mocks, and the COL member list."""

    def setUp(self):
        harness.reset_modules()
        import pyclassinformer.ida_compat as ida_compat
        ida_compat.reset_cache()
        self.ida_compat = ida_compat
        #: RTTICompleteObjectLocator - signature, offset, cdOffset, three
        #: pointers (12 bytes of pointers in x64, so 24 bytes in total there)
        self.members = [
            {"name": "signature", "kind": ida_compat.MEMBER_DWORD},
            {"name": "offset", "kind": ida_compat.MEMBER_DWORD},
            {"name": "cdOffset", "kind": ida_compat.MEMBER_DWORD},
            {"name": "pTypeDescriptor", "kind": ida_compat.MEMBER_PTR,
             "target": "RTTITypeDescriptor"},
            {"name": "pClassDescriptor", "kind": ida_compat.MEMBER_PTR,
             "target": "RTTIClassHierarchyDescriptor"},
            {"name": "pSelf", "kind": ida_compat.MEMBER_PTR_FULL},
        ]

    def build(self, x64=True):
        harness.build([], x64=x64)

    def create(self, name="RTTICompleteObjectLocator", x64=True, prefer_legacy=False):
        return self.ida_compat.create_struct(name, self.members, x64,
                                             prefer_legacy=prefer_legacy)

    def details(self, name):
        import ida_typeinf
        tif = self.ida_compat.get_named_tinfo(name)
        self.assertIsNotNone(tif, name)
        udt = ida_typeinf.udt_type_data_t()
        self.assertTrue(tif.get_udt_details(udt))
        return tif, dict((m.name, m) for m in udt)


class TestTheRequireHelper(ApiCase):
    """``ida_idaapi.require()`` is not an ``import``: it *reloads*.

    "In case the module doesn't exist, it 'import's it, and if it does exist,
    'reload()'s it" (py_idaapi.py:60).  The plugin is a package that is reloaded
    as a whole (``_load_port_actions()``, ``_load_export_actions()``), so this
    is the difference between module state that survives a plugin reload and
    module state that does not.
    """

    def test_a_module_that_is_already_imported_is_reloaded(self):
        """The model imported only, so a plugin reload was never modelled.

        A registration record kept in a module-level set came back empty on
        every reload while IDA still held the actions (round 89); with the
        model reloading, a test can see that.
        """
        import ida_idaapi
        import pyclassinformer.pci_report as pci_report
        pci_report.LAST_RESULT["result"] = "a value a reload forgets"
        try:
            ida_idaapi.require("pyclassinformer.pci_report")
            self.assertIsNone(pci_report.LAST_RESULT["result"])
        finally:
            # ``pci_report`` requires ``msvc_rtti``, so the reload above made new
            # function objects there; ``pci_annotate`` holds one of them
            # (``_plural``) and would still point at the old one.  A real plugin
            # reload requires every module in order and ends consistent
            # (pyclassinformer.py:9-17); a lone require is this test's doing, so
            # it loads the module that holds the alias again (round 141).
            ida_idaapi.require("pyclassinformer.pci_annotate")

    def test_the_module_is_bound_in_the_callers_globals(self):
        """ "The importing module ... will have the loaded module bound to its
        globals(), under the name 'modulename'" (py_idaapi.py:64).

        That is how ``ida_idaapi.require("pyclassinformer.pci_port"); ...``
        followed by ``pyclassinformer.pci_port.foo()`` works at all.
        """
        import sys
        import ida_idaapi

        def load():
            globals().pop("pyclassinformer", None)
            ida_idaapi.require("pyclassinformer.pci_config")
            return globals().get("pyclassinformer")

        bound = load()
        self.assertIsNotNone(bound)
        self.assertIs(bound, sys.modules["pyclassinformer"])


class TestTheJump(ApiCase):
    """``jumpto()`` -- "Jump to the specified address (::ui_jumpto)" (kernwin.hpp:5331)."""

    def test_idc_jumpto_is_the_kernwin_function(self):
        """``jumpto = ida_kernwin.jumpto`` (idc.py:573) -- one function, one list.

        An assignment, not a definition: that is why a scan for ``def`` misses
        it, and why the model had a second copy of the function in ``idc``
        (round 90).  A test that clears ``idc.JUMPED`` clears this one too.
        """
        import ida_kernwin
        import idc
        self.assertIs(idc.jumpto, ida_kernwin.jumpto)
        self.assertIs(idc.JUMPED, ida_kernwin.JUMPED)

    def test_the_answer_is_success_or_false(self):
        """``\return success`` (kernwin.hpp:5335): the model has to be able to say both."""
        import ida_kernwin
        self.assertTrue(ida_kernwin.jumpto(0x1000))
        ida_kernwin.REFUSED_JUMPS.add(0x2000)
        try:
            self.assertFalse(ida_kernwin.jumpto(0x2000))
        finally:
            ida_kernwin.REFUSED_JUMPS.discard(0x2000)
        self.assertEqual(ida_kernwin.JUMP_CALLS[-1][0], 0x2000)

    def test_the_defaults_are_the_documented_ones(self):
        """``opnum=-1`` "don't change x coord" (kernwin.hpp:5333), and ``UIJMP_ACTIVATE``.

        The plugin passes only the address, so the two defaults are what a real
        IDA receives; the model defaults to the same values (kernwin.hpp:5337).
        """
        import ida_kernwin
        ida_kernwin.jumpto(0x3000)
        self.assertEqual(ida_kernwin.JUMP_CALLS[-1], (0x3000, -1, ida_kernwin.UIJMP_ACTIVATE))
        self.assertEqual(ida_kernwin.UIJMP_ACTIVATE, (0x2 << 16) | (1 << 16))


class TestTheOfficialRttiExample(ApiCase):
    """modify_struct_member.py: `int *__ptr32 pTypeDescriptor __offset(OFF64|RVAOFF)`"""

    def test_a_ptr32_member_is_a_four_byte_rva_offset(self):
        import ida_nalt
        import ida_typeinf
        self.build(x64=True)
        self.create(x64=True)
        _, members = self.details("RTTICompleteObjectLocator")
        for name in ("pTypeDescriptor", "pClassDescriptor"):
            member = members[name]
            self.assertEqual(member.size, 32, name)          # 4 bytes
            self.assertTrue(member.type.is_ptr(), name)
            self.assertEqual(member.repr.vtype, ida_typeinf.FRB_OFFSET, name)
            self.assertEqual(member.repr.ri.flags,
                             ida_nalt.REF_OFF64 | ida_nalt.REFINFO_RVAOFF, name)

    def test_a_full_pointer_has_no_representation(self):
        """``pSelf`` is a real 8 byte pointer in x64, not an RVA."""
        self.build(x64=True)
        self.create(x64=True)
        _, members = self.details("RTTICompleteObjectLocator")
        self.assertEqual(members["pSelf"].size, 64)
        self.assertEqual(members["pSelf"].repr.vtype, -1)

    def test_an_integer_member_has_no_representation(self):
        self.build(x64=True)
        self.create(x64=True)
        _, members = self.details("RTTICompleteObjectLocator")
        for name in ("signature", "offset", "cdOffset"):
            self.assertEqual(members[name].repr.vtype, -1, name)

    def test_an_x86_pointer_is_an_absolute_offset(self):
        import ida_nalt
        import ida_typeinf
        self.build(x64=False)
        self.create(x64=False)
        _, members = self.details("RTTICompleteObjectLocator")
        member = members["pTypeDescriptor"]
        self.assertEqual(member.size, 32)
        self.assertEqual(member.repr.vtype, ida_typeinf.FRB_OFFSET)
        self.assertEqual(member.repr.ri.flags, ida_nalt.REF_OFF32)


class TestTheLegacyStructureApi(ApiCase):
    """The documented arguments of idc.add_struc()/add_struc_member()."""

    def test_the_documented_arguments_are_used(self):
        import ida_bytes
        import ida_nalt
        import idc
        self.build()
        del idc.CALLS[:]
        info = self.create(prefer_legacy=True)
        self.assertEqual(info.backend, "legacy")
        calls = list(idc.CALLS)
        self.assertEqual(calls[0], ("add_struc", -1, "RTTICompleteObjectLocator", False))
        member_calls = [call for call in calls if call[0] == "add_struc_member"]
        self.assertEqual(len(member_calls), len(self.members))
        for call in member_calls:
            self.assertEqual(call[3], -1, call)      # offset: "add at the end"
            self.assertEqual(call[7], -1, call)      # target: "ida will calculate it"
        offsets = [call for call in member_calls if call[4] & ida_bytes.FF_0OFF]
        self.assertEqual(len(offsets), 2)            # the two __ptr32 members
        for call in offsets:
            self.assertEqual(call[5], 0, call)       # typeid = offset base 0
            self.assertEqual(call[9], ida_nalt.REF_OFF32, call)
            self.assertEqual(call[6], 4, call)       # four bytes wide

    def test_either_failure_value_is_a_failure(self):
        """-1 is documented, BADADDR is what 9.x returns."""
        import ida_idaapi
        import idc
        self.build()
        saved = idc.add_struc
        try:
            for bad in (-1, ida_idaapi.BADADDR):
                idc.add_struc = lambda *args, **kwargs: bad
                self.ida_compat.reset_cache()
                info = self.create(name="COL%s" % bad, prefer_legacy=True)
                self.assertEqual(info.backend, "typeinf", bad)
                self.assertNotIn(info.tid, (-1, ida_idaapi.BADADDR))
        finally:
            idc.add_struc = saved

    def test_the_legacy_backend_still_creates_the_structure(self):
        import idc
        self.build()
        info = self.create(prefer_legacy=True)
        self.assertTrue(info.applied)
        self.assertNotEqual(idc.get_struc_size(info.tid), 0)


class TestTheMemberLookup(ApiCase):
    """get_member_by_name() must not depend on find_udm() filling it in."""

    def setUp(self):
        ApiCase.setUp(self)
        import pyclassinformer.pci_utils as pci_utils
        self.pci_utils = pci_utils
        self.build(x64=True)
        self.create(x64=True)
        self.tif, self.members = self.details("RTTICompleteObjectLocator")

    def test_the_offset_comes_from_the_database(self):
        member = self.pci_utils.get_member_by_name(self.tif, "offset")
        self.assertIsNotNone(member)
        self.assertEqual(member.offset // 8, 4)
        self.assertEqual(member.size, 32)

    def test_the_mock_does_not_fill_the_member_in(self):
        """The mock only returns the index, like the SDK documents."""
        import ida_typeinf
        key = ida_typeinf.udm_t()
        key.name = "pTypeDescriptor"
        key.offset = 0
        index = self.tif.find_udm(key, ida_typeinf.STRMEM_NAME)
        self.assertEqual(key.offset, 0)          # untouched
        self.assertEqual(index, 3)                # pTypeDescriptor is the 4th

    def test_a_kernel_that_fills_it_in_gives_the_same_answer(self):
        original = self.tif.find_udm

        def filling(udm, strmem_flags=0):
            index = original(udm, strmem_flags)
            if index != -1:
                found = self.members[udm.name]
                udm.offset = found.offset
                udm.size = found.size
            return index

        self.tif.find_udm = filling
        try:
            member = self.pci_utils.get_member_by_name(self.tif, "pTypeDescriptor")
        finally:
            self.tif.find_udm = original
        self.assertEqual(member.offset // 8, 12)
        self.assertEqual(member.size, 32)

    def test_a_details_call_that_says_no_still_answers_from_the_index(self):
        """The index is the answer when the details cannot be read (round 193).

        ``find_udm()`` promises the *index*; ``get_udt_details()`` can still
        answer ``False`` (a type the kernel will not enumerate).  The member the
        kernel did not fill in is then the only thing left, and it is still worth
        a copy rather than a ``None`` that reads like "no such member".
        """
        original = self.tif.get_udt_details
        self.tif.get_udt_details = lambda udt: False
        try:
            member = self.pci_utils.get_member_by_name(self.tif, "offset")
        finally:
            self.tif.get_udt_details = original
        self.assertIsNotNone(member)
        self.assertEqual(member.name, "offset")

    def test_the_lookup_works_without_find_udm(self):
        def broken(*args, **kwargs):
            raise AttributeError("no find_udm here")

        original = self.tif.find_udm
        self.tif.find_udm = broken
        try:
            member = self.pci_utils.get_member_by_name(self.tif, "cdOffset")
        finally:
            self.tif.find_udm = original
        self.assertEqual(member.offset // 8, 8)

    def test_the_answer_is_a_copy(self):
        member = self.pci_utils.get_member_by_name(self.tif, "offset")
        member.offset = 4096
        again = self.pci_utils.get_member_by_name(self.tif, "offset")
        self.assertEqual(again.offset // 8, 4)

    def test_a_member_that_is_not_there_and_a_type_that_is_not_a_struct(self):
        import ida_typeinf
        self.assertIsNone(self.pci_utils.get_member_by_name(self.tif, "nope"))
        self.assertIsNone(self.pci_utils.get_member_by_name(ida_typeinf.tinfo_t(), "x"))
        self.assertIsNone(self.pci_utils.get_member_by_name(None, "x"))


class TestTheStringFallback(ApiCase):
    """The byte wise string scan must not ask ida_bytes for a constant it lacks."""

    def test_ida_bytes_has_no_badaddr(self):
        import ida_bytes
        self.assertFalse(hasattr(ida_bytes, "BADADDR"))
        self.assertTrue(hasattr(__import__("ida_idaapi"), "BADADDR"))

    def test_the_byte_wise_scan_reads_the_name(self):
        import ida_bytes
        import pyclassinformer.pci_utils as pci_utils
        img, expected = harness.build(harness.SI_CLASSES, x64=True)
        info = list(expected["vftables"].values())[0]
        u = pci_utils.utils.get(refresh=True)
        original = ida_bytes.get_strlit_contents
        ida_bytes.get_strlit_contents = lambda *args, **kwargs: None
        try:
            self.assertEqual(u.get_strlit(info["td"] + 16), b".?AVAnimal@@")
        finally:
            ida_bytes.get_strlit_contents = original


if __name__ == "__main__":
    unittest.main()
