"""Tests of the compatibility layer: what happens when an IDA API is not there.

`ida_compat` is the module that makes the plugin run on IDA 7.x - 9.5: every
removed or renamed API has a fallback here.  The mock believes it is IDA 9.5, so
these tests *remove* the newer API (as an older IDA would not have it) or make it
fail, and check that the fallback answers instead of the plugin raising.
"""

import unittest

import harness


class CompatTestCase(unittest.TestCase):

    def setUp(self):
        harness.reset_modules()
        import pyclassinformer.ida_compat as ida_compat
        ida_compat.reset_cache()
        self.ida_compat = ida_compat
        # signature (dword), a pointer, a full pointer: 4 + 4 + 4 on x86
        self.members = [
            {"name": "signature", "kind": ida_compat.MEMBER_DWORD},
            {"name": "type", "kind": ida_compat.MEMBER_PTR},
            {"name": "self", "kind": ida_compat.MEMBER_PTR_FULL},
        ]


class TestTheVersion(CompatTestCase):
    """Which IDA is running, and what to do when nobody says.

    ``pro.h`` defines ``IDA_SDK_VERSION`` as a macro; IDAPython exports it as
    ``ida_pro.IDA_SDK_VERSION`` (it is in the 9.5 export list of that module and
    in none of the others), so that is what has to be read first.
    """

    def setUp(self):
        CompatTestCase.setUp(self)
        self.saved = {}
        for module_name in ("ida_pro", "ida_idaapi"):
            module = __import__(module_name)
            self.saved[module_name] = (hasattr(module, "IDA_SDK_VERSION"),
                                       getattr(module, "IDA_SDK_VERSION", None))

    def tearDown(self):
        for module_name, (present, value) in self.saved.items():
            module = __import__(module_name)
            if present:
                module.IDA_SDK_VERSION = value
            elif hasattr(module, "IDA_SDK_VERSION"):
                del module.IDA_SDK_VERSION

    def test_the_sdk_version_wins(self):
        import ida_idaapi
        import ida_pro
        ida_idaapi.IDA_SDK_VERSION = 1        # a decoy: ida_pro must win
        for reported, expected in ((950, (9, 5)), (900, (9, 0)), (760, (7, 6))):
            ida_pro.IDA_SDK_VERSION = reported
            self.assertEqual(self.ida_compat.get_ida_version(), expected)
            self.assertEqual(self.ida_compat.get_sdk_version(), reported)

    def test_the_documented_module_is_ida_pro(self):
        import ida_pro
        self.assertEqual(ida_pro.IDA_SDK_VERSION, 950)
        self.assertEqual(self.ida_compat.get_sdk_version(), 950)

    def test_ida_idaapi_is_the_second_chance(self):
        """A build that kept the constant in ida_idaapi still works."""
        import ida_idaapi
        import ida_pro
        del ida_pro.IDA_SDK_VERSION
        ida_idaapi.IDA_SDK_VERSION = 940
        self.assertEqual(self.ida_compat.get_sdk_version(), 940)
        self.assertEqual(self.ida_compat.get_ida_version(), (9, 4))

    def test_the_kernel_string_is_the_fallback(self):
        """Very old builds have no ``IDA_SDK_VERSION``; the string is parsed."""
        import ida_idaapi
        import ida_kernwin
        import ida_pro
        saved_kernel = ida_kernwin.get_kernel_version
        try:
            ida_pro.IDA_SDK_VERSION = 0
            ida_idaapi.IDA_SDK_VERSION = 0
            ida_kernwin.get_kernel_version = lambda: "8.4.240320"
            self.assertEqual(self.ida_compat.get_ida_version(), (8, 4))
            ida_kernwin.get_kernel_version = lambda: "7.5"
            self.assertEqual(self.ida_compat.get_ida_version(), (7, 5))
            ida_kernwin.get_kernel_version = lambda: "8"
            self.assertEqual(self.ida_compat.get_ida_version(), (8, 0))
        finally:
            ida_kernwin.get_kernel_version = saved_kernel

    def test_no_version_at_all(self):
        import ida_idaapi
        import ida_kernwin
        import ida_pro
        saved_kernel = ida_kernwin.get_kernel_version

        def broken():
            raise RuntimeError("no version here")

        try:
            for value in (0, None, "not a version"):
                ida_pro.IDA_SDK_VERSION = value
                ida_idaapi.IDA_SDK_VERSION = value
                ida_kernwin.get_kernel_version = broken
                self.assertEqual(self.ida_compat.get_ida_version(), (0, 0), value)
                self.assertEqual(self.ida_compat.get_sdk_version(), 0, value)
        finally:
            ida_kernwin.get_kernel_version = saved_kernel

    def test_a_module_is_there_or_not(self):
        self.assertTrue(self.ida_compat.has_module("ida_bytes"))
        self.assertTrue(self.ida_compat.has_module("idc"))
class TestTerrOk(CompatTestCase):
    """``terr_t`` is 0 for success, a bool is a bool."""

    def test_a_bool_is_a_bool(self):
        self.assertTrue(self.ida_compat.terr_ok(True))
        self.assertFalse(self.ida_compat.terr_ok(False))

    def test_an_int_is_a_terr(self):
        self.assertTrue(self.ida_compat.terr_ok(0))
        self.assertFalse(self.ida_compat.terr_ok(5))
        self.assertFalse(self.ida_compat.terr_ok(-1))

    def test_anything_else_is_its_truth(self):
        self.assertFalse(self.ida_compat.terr_ok(None))
        self.assertTrue(self.ida_compat.terr_ok("TERR_OK is not here"))


class TestTheFunctionStart(CompatTestCase):
    """``func_start``: the address form of the deprecated ``get_func()`` (§4.29).

    ``get_func(ea)`` hands out a ``func_t *`` and is ``IDA_DEPRECATED`` in 9.5
    (funcs.hpp:324); ``get_func_start(ea)`` returns the same address (:822).
    The plugin's 13 call sites only ever wanted ``.start_ea`` or "is there a
    function here", so the compat helper answers both -- and falls back to the
    pointer when the running IDA has no address form.
    """

    def setUp(self):
        CompatTestCase.setUp(self)
        import ida_funcs
        self.ida_funcs = ida_funcs
        self.saved = ida_funcs.get_func_start
        ida_funcs.add_func(0x1000, 0x1020)

    def tearDown(self):
        self.ida_funcs.get_func_start = self.saved
        self.ida_funcs.del_func(0x1000)

    def test_the_start_of_the_function_that_contains_ea(self):
        import ida_idaapi
        self.assertEqual(self.ida_compat.func_start(0x1000), 0x1000)
        self.assertEqual(self.ida_compat.func_start(0x1010), 0x1000)
        self.assertEqual(self.ida_compat.func_start(0x5000), ida_idaapi.BADADDR)

    def test_the_pointer_form_answers_when_the_address_form_is_gone(self):
        import ida_idaapi
        del self.ida_funcs.get_func_start
        self.assertEqual(self.ida_compat.func_start(0x1010), 0x1000)
        self.assertEqual(self.ida_compat.func_start(0x5000), ida_idaapi.BADADDR)

    def test_both_forms_answer_the_same_thing(self):
        for ea in (0x1000, 0x1010, 0x5000):
            with_address = self.ida_compat.func_start(ea)
            del self.ida_funcs.get_func_start
            try:
                with_pointer = self.ida_compat.func_start(ea)
            finally:
                self.ida_funcs.get_func_start = self.saved
            self.assertEqual(with_address, with_pointer, hex(ea))


class TestTheFunctionName(CompatTestCase):
    """``func_name``: no function at the address is the empty answer (§4.44).

    ``get_func_name()`` fills a ``qstring`` and answers with the *length* of the
    name (funcs.hpp:516), so zero is what `no function here` means.  The plugin
    tested ``is None`` in four places, which is a shape the SDK does not promise;
    the helper here answers ``""`` whatever the wrapper gives.
    """

    def setUp(self):
        CompatTestCase.setUp(self)
        import ida_funcs
        self.ida_funcs = ida_funcs
        self.saved = ida_funcs.get_func_name

    def tearDown(self):
        self.ida_funcs.get_func_name = self.saved
        self.ida_funcs.del_func(0x2000)

    def test_no_function_is_the_empty_answer(self):
        self.assertEqual("", self.ida_compat.func_name(0x9000))
        self.assertTrue(self.ida_funcs.add_func(0x2000, 0x2020))
        self.assertTrue(self.ida_compat.func_name(0x2000))

    def test_a_wrapper_that_answers_none_says_the_same(self):
        self.ida_funcs.get_func_name = lambda ea: None
        self.assertEqual("", self.ida_compat.func_name(0x2000))


class TestTheKindOfAName(CompatTestCase):
    """``name_kind``: dummy, auto or user -- the database's answer (§4.42).

    ``has_dummy_name()`` is "dummy (auto-generated, with special prefix) name"
    (bytes.hpp:927), ``has_auto_name()`` is "auto-generated (no special prefix)"
    (``:933``) and ``has_user_name()`` is "user-specified" (``:943``).  The
    plugin used to tell them apart by the first characters of the name, which is
    wrong in both directions; an IDA without the predicates has to say so,
    because then the guess is all there is.
    """

    def setUp(self):
        CompatTestCase.setUp(self)
        import ida_bytes
        import ida_name
        import image
        self.ida_bytes = ida_bytes
        self.ida_name = ida_name
        self.image = image
        self.saved = ida_bytes.has_dummy_name

    def tearDown(self):
        self.ida_bytes.has_dummy_name = self.saved
        self.image.IMAGE.delete_name(0x1000)

    def test_the_database_is_asked(self):
        self.image.IMAGE.set_name(0x1000, "sub_1000", "dummy")
        self.assertEqual("dummy", self.ida_compat.name_kind(0x1000))
        self.assertTrue(self.ida_name.set_name(0x1000, "User::name"))
        self.assertEqual("user", self.ida_compat.name_kind(0x1000))
        self.assertTrue(self.ida_name.set_name(0x1000, "made_by_ida",
                                               self.ida_name.SN_AUTO))
        self.assertEqual("auto", self.ida_compat.name_kind(0x1000))

    def test_an_address_with_no_name_says_nothing(self):
        self.assertIsNone(self.ida_compat.name_kind(0x9000))

    def test_an_ida_that_cannot_answer_says_so(self):
        del self.ida_bytes.has_dummy_name
        self.assertIsNone(self.ida_compat.name_kind(0x1000))


class TestTheGuessWhenNobodyCanBeAsked(CompatTestCase):
    """``is_auto_name()``: the prefixes of a name IDA made, and their price.

    ``has_dummy_name()`` is "dummy (auto-generated, **with special prefix**)
    name" (bytes.hpp:927), and the prefixes a *function* can carry are the seven
    of ``AUTO_NAME_PREFIXES``.  The predicate answers ``True`` for an analyst's
    ``sub_parse_header`` as well -- the prefix cannot tell the two apart, which
    is what round 83 was about -- and that is why it is only the fallback for
    ``name_kind()`` answering ``None``, and not the rule.

    It is one list for the whole package (round 266).  The classifier's copy
    held three prefixes (``sub_``, ``unknown_``, ``nullsub_``) and the port's
    seven, so on a database that cannot be asked the two modules disagreed about
    the same name in both directions: IDA's own ``thunk_140001020`` and
    ``j_sub_401000`` were left unrenamed by the classifier, and a name somebody
    wrote, ``unknown_thing``, was renamed because ``unknown_`` is wider than
    ``unknown_libname_``.
    """

    #: every prefix of the list, with a name IDA would make of it
    NAMES = ("sub_140001000", "nullsub_3", "unknown_libname_7",
             "thunk_140001020", "j_sub_401000", "j_nullsub_2",
             "j_unknown_libname_9")

    def test_every_prefix_ida_uses_is_one(self):
        self.assertEqual(7, len(self.ida_compat.AUTO_NAME_PREFIXES))
        for name in self.NAMES:
            self.assertTrue(self.ida_compat.is_auto_name(name), name)

    def test_a_name_that_is_not_one_of_the_prefixes(self):
        for name in ("", "Dog::speak", "?speak@Dog@@UEAAXXZ", "MyMethod",
                     "unknown_thing", "subway_140001000"):
            self.assertFalse(self.ida_compat.is_auto_name(name), name)

    def test_the_wider_prefix_is_not_there(self):
        """``unknown_libname_`` is IDA's; ``unknown_`` is anybody's.

        The classifier's fallback used to test ``unknown_``, which a person's
        name can begin with -- and then the name was overwritten.
        """
        self.assertFalse(self.ida_compat.is_auto_name("unknown_thing"))
        self.assertTrue(self.ida_compat.is_auto_name("unknown_libname_7"))

    def test_the_port_uses_the_same_list_and_not_a_copy(self):
        """One tuple in ``ida_compat``; the port reads it, it does not repeat it.

        The identity of the object is not the test: ``ida_idaapi.require()``
        reloads a module in place (py_idaapi.py:60), so a module that was
        imported before the reload holds the *previous* tuple while the module
        attribute is the new one -- equal, and not the same object.  What must
        hold is that the seven prefixes are written down once and that both
        callers answer alike.
        """
        harness.reset_modules()
        import inspect
        import pyclassinformer.ida_compat as ida_compat
        import pyclassinformer.pci_port as pci_port
        self.assertEqual(ida_compat.AUTO_NAME_PREFIXES, pci_port.AUTO_NAME_PREFIXES)
        # the seven prefixes are written down once, in the module that owns the
        # question: a second copy is a second answer waiting to happen
        self.assertIn('AUTO_NAME_PREFIXES = ("sub_"', inspect.getsource(ida_compat))
        self.assertNotIn('AUTO_NAME_PREFIXES = ("sub_"', inspect.getsource(pci_port))
        for name in self.NAMES + ("", "Dog::speak", "unknown_thing"):
            self.assertEqual(ida_compat.is_auto_name(name),
                             pci_port.is_auto_name(name), name)


class TestTheXrefFlags(CompatTestCase):
    """IDA 9.5 added ``XREF_EXACT``; older versions must still ask for xrefs."""

    def setUp(self):
        CompatTestCase.setUp(self)
        self.saved = self.ida_compat.XREF_EXACT

    def tearDown(self):
        self.ida_compat.XREF_EXACT = self.saved

    def test_the_flag_is_added_when_it_exists(self):
        self.ida_compat.XREF_EXACT = 0x100
        self.assertEqual(self.ida_compat.xref_flags(), 0x100)
        self.assertEqual(self.ida_compat.xref_flags(4), 0x104)

    def test_an_older_ida_has_no_flag(self):
        self.ida_compat.XREF_EXACT = 0
        self.assertEqual(self.ida_compat.xref_flags(), 0)
        self.assertEqual(self.ida_compat.xref_flags(4), 4)

    def test_exact_can_be_turned_off(self):
        self.ida_compat.XREF_EXACT = 0x100
        self.assertEqual(self.ida_compat.xref_flags(4, exact=False), 4)

    def test_the_imagebase(self):
        self.assertEqual(self.ida_compat.get_imagebase(), 0x140000000)

    def test_a_code_reference_is_not_a_data_reference(self):
        """``XREF_EXACT`` (``xref.hpp:217-219``) is not one of the *type* flags.

        ``XREF_DATA|XREF_EXACT`` still asks for data references only
        (``xref.hpp:209-218``); ``utils.get_data_refs_to()`` combines the two,
        so filtering on a mask that swallowed 0x20 would return everything.
        """
        import image
        from pyclassinformer.pci_utils import utils
        saved = image.IMAGE
        img = image.Image()
        img.add_segment(0x140001000, 0x1000, ".text", "CODE")
        img.add_xref(0x140001100, 0x140001800, 1)        # dr_R: a data reference
        img.add_xref(0x140001200, 0x140001800, 0x12)     # fl_CF: a code reference
        image.IMAGE = img
        try:
            self.assertEqual(list(utils.get_data_refs_to(0x140001800)),
                             [0x140001100])
            self.assertEqual(sorted(utils.get_refs_to(0x140001800)),
                             [0x140001100, 0x140001200])
        finally:
            image.IMAGE = saved


class _SavingType(object):
    """A ``tinfo_t`` whose ``set_named_type`` behaves like an old build."""

    def __init__(self, rc=0, error=None, accepts_flags=True):
        self.rc = rc
        self.error = error
        self.accepts_flags = accepts_flags
        self.calls = []

    def set_named_type(self, til, name, *args):
        self.calls.append((til, name) + args)
        if args and not self.accepts_flags:
            raise TypeError("set_named_type() takes 3 arguments")
        if self.error is not None:
            raise self.error
        return self.rc


class TestSavingAType(CompatTestCase):
    """Persisting a named type, on the calling convention of the running IDA."""

    def test_a_terr_is_success(self):
        tif = _SavingType(rc=0)
        self.assertTrue(self.ida_compat._save_tinfo(tif, "Foo"))
        self.assertEqual(len(tif.calls), 1)

    def test_a_nonzero_terr_is_a_failure(self):
        self.assertFalse(self.ida_compat._save_tinfo(_SavingType(rc=5), "Foo"))

    def test_an_older_api_takes_two_arguments(self):
        tif = _SavingType(accepts_flags=False)
        self.assertTrue(self.ida_compat._save_tinfo(tif, "Foo"))
        self.assertEqual(len(tif.calls), 2)          # with flags, then without
        self.assertEqual(tif.calls[1], (None, "Foo"))

    def test_an_api_that_raises_is_a_failure(self):
        tif = _SavingType(error=ValueError("boom"), accepts_flags=False)
        self.assertFalse(self.ida_compat._save_tinfo(tif, "Foo"))
        tif = _SavingType(error=ValueError("boom"))
        self.assertFalse(self.ida_compat._save_tinfo(tif, "Foo"))


class TestFindingAType(CompatTestCase):
    """A named type can be reached by name or, on 9.x, by tid."""

    def _create(self, name="TestStruct"):
        info = self.ida_compat.create_struct(name, self.members, False)
        self.assertTrue(info.applied)
        return info

    def test_a_type_is_found_by_its_name(self):
        self._create()
        tif = self.ida_compat._tinfo_by_name("TestStruct")
        self.assertIsNotNone(tif)
        self.assertTrue(tif.is_struct())

    def test_the_tid_is_the_second_chance(self):
        """When ``get_named_type()`` refuses, ``get_named_type_tid()`` is asked."""
        import ida_typeinf
        self._create()
        saved = ida_typeinf.tinfo_t.get_named_type
        ida_typeinf.tinfo_t.get_named_type = lambda self, til, name, flags=0: False
        try:
            tif = self.ida_compat._tinfo_by_name("TestStruct")
        finally:
            ida_typeinf.tinfo_t.get_named_type = saved
        self.assertIsNotNone(tif)
        self.assertTrue(tif.is_struct())

    def test_a_missing_type_is_none(self):
        self.assertIsNone(self.ida_compat._tinfo_by_name("NoSuchStruct"))
        self.assertIsNone(self.ida_compat._tinfo_by_name(None))

    def test_the_member_index(self):
        self._create()
        tif = self.ida_compat._tinfo_by_name("TestStruct")
        self.assertEqual(self.ida_compat._udm_index(tif, "type"), 1)
        self.assertEqual(self.ida_compat._udm_index(tif, "missing"), -1)


class TestCreatingAStruct(CompatTestCase):
    """Which backend creates the RTTI structures, and what a failure means."""

    def setUp(self):
        CompatTestCase.setUp(self)
        # the pointer members are typed with the pointer size of the database,
        # so a database of the same bitness has to be active
        harness.build([], x64=False)
        self.ida_compat.reset_cache()

    #: the three members of ``self.members``, by name
    names = ("signature", "type", "self")

    def test_a_member_ida_refuses_is_named_with_the_hole_it_leaves(self):
        """``idc.py:4225``: "0 - ok, otherwise error code"; the answer was dropped.

        A refused member is skipped and every member after it sits one hole too
        early, while ``get_struc_size()`` can still come out right -- so the
        only thing that tells the analyst is this sentence (round 91).  Nothing
        quoted it (round 119): the refusal is patched in here, member by member.
        """
        import idc
        saved = idc.add_struc_member
        calls = []

        def refuse(sid, name, *args, **kwargs):
            calls.append(name)
            # the second member is refused, the others are fine
            return 1 if name == "type" else 0

        idc.add_struc_member = refuse
        try:
            _info, out = harness.capture_stdout(
                self.ida_compat.create_struct, "TestStruct", self.members, False,
                prefer_legacy=True)
        finally:
            idc.add_struc_member = saved
        self.assertEqual(["signature", "type", "self"], calls)
        self.assertIn("[PyClassInformer] Warning: the type TestStruct was not "
                      "created: IDA refused 1 of its members (the first is type, "
                      "error 1), and every member after a refused one sits at "
                      "the wrong offset.", out)

    def test_the_type_is_created_with_the_first_backend(self):
        for prefer in (True, False):
            harness.build([], x64=False)
            self.ida_compat.reset_cache()
            info = self.ida_compat.create_struct("TestStruct", self.members, False,
                                                 prefer_legacy=prefer)
            self.assertTrue(info.applied, prefer)
            self.assertEqual(info.backend, "legacy" if prefer else "typeinf", prefer)
            self.assertEqual(info.size, 12)
            self.assertEqual(info.offsets, {"signature": 0, "type": 4, "self": 8})

    def test_the_pointer_members_follow_the_database(self):
        """x64: the full pointer is 8 bytes, the RVA member stays 4."""
        harness.build([], x64=True)
        self.ida_compat.reset_cache()
        info = self.ida_compat.create_struct("TestStruct", self.members, True)
        self.assertTrue(info.applied)
        self.assertEqual(info.size, 16)
        tif = self.ida_compat._tinfo_by_name("TestStruct")
        self.assertEqual(tif.get_size(), 16)
        # a second call finds what the first one created (no false conflict)
        again = self.ida_compat.create_struct("TestStruct", self.members, True)
        self.assertEqual(again.backend, "existing")

    def test_a_compatible_type_is_reused(self):
        self.ida_compat.create_struct("TestStruct", self.members, False)
        again = self.ida_compat.create_struct("TestStruct", self.members, False)
        self.assertTrue(again.applied)
        self.assertEqual(again.backend, "existing")

    def test_a_foreign_type_is_kept(self):
        """A same-named type from a PDB: it is not overwritten, and said once."""
        import structstore
        structstore.new_struct("TestStruct")
        structstore.add_member("TestStruct", "only", 4, 0)
        info, out = harness.capture_stdout(
            self.ida_compat.create_struct, "TestStruct", self.members, False)
        self.assertFalse(info.applied)
        self.assertEqual(info.backend, "conflict")
        self.assertIn("is already defined in this database with a different layout",
                      out)
        # ... once per database, not once per structure
        _, out2 = harness.capture_stdout(
            self.ida_compat.create_struct, "TestStruct", self.members, False)
        self.assertEqual(out2, "")

    def test_no_backend_at_all_still_gives_the_offsets(self):
        """The parser works from the spec: a type that cannot be created is not fatal."""
        import ida_typeinf
        import idc
        saved_udt = ida_typeinf.udt_type_data_t
        saved_add = idc.add_struc
        del ida_typeinf.udt_type_data_t
        del idc.add_struc
        try:
            info = self.ida_compat.create_struct("TestStruct", self.members, False)
        finally:
            ida_typeinf.udt_type_data_t = saved_udt
            idc.add_struc = saved_add
        self.assertFalse(info.applied)
        self.assertEqual(info.backend, "none")
        self.assertEqual(info.size, 12)
        self.assertEqual(info.offsets["self"], 8)

    def test_a_member_ida_refuses_is_not_a_structure(self):
        """``add_struc_member()`` is "0 - ok, otherwise error code" (idc.py:4225).

        The answer was thrown away, and the members *after* a refused one are
        appended after a hole: every offset from there on is wrong, while
        ``get_struc_size()`` can still come out right -- a structure that does
        not describe the bytes it was applied to (round 91).
        """
        import idc
        idc.REFUSED_MEMBERS.add("type")          # the second of three members
        try:
            info, out = harness.capture_stdout(
                self.ida_compat.create_struct, "TestStruct", self.members, False,
                prefer_legacy=True)
        finally:
            idc.REFUSED_MEMBERS.discard("type")
        self.assertIn("IDA refused 1 of its members (the first is type, error -4)",
                      out)
        # the half-built structure is gone, so the *other* backend built it and
        # the layout is the one the parser computed
        self.assertTrue(info.applied)
        self.assertEqual(info.backend, "typeinf")
        tif = self.ida_compat._tinfo_by_name("TestStruct")
        self.assertEqual(tif.get_size(), 12)

    def test_a_refused_member_leaves_no_structure_behind(self):
        """Otherwise the next run finds our own half-built type as a "conflict"."""
        import ida_typeinf
        import idc
        import structstore
        saved_udt = ida_typeinf.udt_type_data_t
        idc.REFUSED_MEMBERS.update(self.names)
        del ida_typeinf.udt_type_data_t        # and no other backend either
        try:
            info, out = harness.capture_stdout(
                self.ida_compat.create_struct, "TestStruct", self.members, False,
                prefer_legacy=True)
        finally:
            ida_typeinf.udt_type_data_t = saved_udt
            for name in self.names:
                idc.REFUSED_MEMBERS.discard(name)
        self.assertIn("IDA refused 3 of its members", out)
        self.assertNotIn("TestStruct", structstore.STRUCTS)
        self.assertFalse(info.applied)
        self.assertEqual(info.backend, "none")

    def test_a_backend_that_reports_another_size_is_reported(self):
        saved = self.ida_compat._create_struct_typeinf

        def wrong_size(name, members, x64):
            return (0x1234, 99)

        self.ida_compat._create_struct_typeinf = wrong_size
        try:
            info, out = harness.capture_stdout(
                self.ida_compat.create_struct, "TestStruct", self.members, False,
                prefer_legacy=False)
        finally:
            self.ida_compat._create_struct_typeinf = saved
        self.assertIn("was created with size 99 instead of 12", out)
        # the next backend was tried and did the job
        self.assertTrue(info.applied)
        self.assertEqual(info.backend, "legacy")

    def test_a_backend_that_raises_is_reported(self):
        saved = self.ida_compat._create_struct_legacy

        def broken(name, members, x64):
            raise ValueError("boom")

        self.ida_compat._create_struct_legacy = broken
        try:
            info, out = harness.capture_stdout(
                self.ida_compat.create_struct, "TestStruct", self.members, False,
                prefer_legacy=True)
        finally:
            self.ida_compat._create_struct_legacy = saved
        self.assertIn("Warning: creating the type TestStruct failed (boom).", out)
        self.assertTrue(info.applied)
        self.assertEqual(info.backend, "typeinf")

    def test_the_same_structure_is_not_applied_twice(self):
        """The second answer is still True -- it *is* applied -- but nothing is done."""
        import ida_bytes
        info = self.ida_compat.create_struct("TestStruct", self.members, False)
        self.assertTrue(info.applied)
        calls = []
        saved = ida_bytes.create_struct
        ida_bytes.create_struct = lambda ea, size, tid: (calls.append((ea, size, tid)),
                                                         True)[1]
        try:
            self.assertTrue(self.ida_compat.apply_struct(0x1000, info.size, info))
            self.assertTrue(self.ida_compat.apply_struct(0x1000, info.size, info))
        finally:
            ida_bytes.create_struct = saved
        self.assertEqual(calls, [(0x1000, info.size, info.tid)])

    def test_a_create_struct_that_fails_uses_the_type_api(self):
        """Some IDA versions refuse ``ida_bytes.create_struct()``; the type API works."""
        import ida_bytes
        info = self.ida_compat.create_struct("TestStruct", self.members, False)
        self.assertTrue(info.applied)
        saved = ida_bytes.create_struct

        def refusing(ea, size, tid):
            raise RuntimeError("create_struct is not usable here")

        ida_bytes.create_struct = refusing
        try:
            self.assertTrue(self.ida_compat.apply_struct(0x4000, info.size, info))
        finally:
            ida_bytes.create_struct = saved

    def test_a_type_that_cannot_be_applied_is_reported_as_not_applied(self):
        import ida_bytes
        import ida_typeinf
        info = self.ida_compat.create_struct("TestStruct", self.members, False)
        saved_create = ida_bytes.create_struct
        saved_apply = ida_typeinf.apply_tinfo
        ida_bytes.create_struct = lambda ea, size, tid: False
        ida_typeinf.apply_tinfo = lambda ea, tif, flags=0: False
        try:
            self.assertFalse(self.ida_compat.apply_struct(0x5000, info.size, info))
        finally:
            ida_bytes.create_struct = saved_create
            ida_typeinf.apply_tinfo = saved_apply

    def test_a_structure_that_was_not_created_is_never_applied(self):
        info = self.ida_compat.create_struct("TestStruct", self.members, False)
        info.applied = False
        self.assertFalse(self.ida_compat.apply_struct(0x2000, info.size, info))
        info.applied = True
        self.assertFalse(self.ida_compat.apply_struct(0x3000, 0, info))


class TestTypingTheBytes(CompatTestCase):
    """``apply_struct()``: three answers, and the reason a refusal is kept.

    ``del_items()`` is "``\\return`` true on successful operation, otherwise
    false" (bytes.hpp:811), ``create_struct()``/``create_data()`` is
    "``\\return`` success" (:1612), and ``apply_tinfo()`` is "``\\return``
    success" too (typeinf.hpp:2793).  Every one of those answers used to be
    dropped -- and the *callers* dropped ``apply_struct()``'s own answer as
    well, so a database that refused the RTTI structures looked exactly like
    one that took them (round 102).
    """

    def setUp(self):
        CompatTestCase.setUp(self)
        harness.build([], x64=False)
        self.ida_compat.reset_cache()
        self.info = self.ida_compat.create_struct(
            "TestStruct", [{"name": "signature", "offset": 0, "kind": 0,
                            "array": False},
                           {"name": "type", "offset": 4, "kind": 0,
                            "array": False},
                           {"name": "self", "offset": 8, "kind": 0,
                            "array": False}], False)
        self.assertTrue(self.info.applied)

    def _refuse(self, del_answer=True, create=True, apply=True):
        import ida_bytes
        import ida_typeinf
        saved = (ida_bytes.del_items, ida_bytes.create_struct,
                 ida_typeinf.apply_tinfo)
        ida_bytes.del_items = (
            del_answer if callable(del_answer)
            else (lambda ea, flags=0, nbytes=1, may_destroy=None: del_answer))
        ida_bytes.create_struct = (
            create if callable(create) else (lambda ea, size, tid,
                                             force=False: create))
        ida_typeinf.apply_tinfo = apply if callable(apply) else (
            lambda ea, tif, flags=0: apply)
        return saved

    def _restore(self, saved):
        import ida_bytes
        import ida_typeinf
        ida_bytes.del_items, ida_bytes.create_struct, ida_typeinf.apply_tinfo = saved

    def test_a_clean_apply_says_nothing(self):
        self.ida_compat.apply_struct(0x6000, self.info.size, self.info)
        self.assertEqual([], self.ida_compat.untyped_structures())

    def test_a_refusal_names_the_three_calls(self):
        saved = self._refuse(del_answer=False, create=False, apply=False)
        try:
            self.assertFalse(self.ida_compat.apply_struct(0x6000, self.info.size,
                                                          self.info))
        finally:
            self._restore(saved)
        self.assertEqual(
            [(0x6000, "TestStruct",
              "del_items() answered False; create_struct() answered False; "
              "apply_tinfo() answered False")],
            self.ida_compat.untyped_structures())

    def test_a_raise_is_named_with_its_exception(self):
        def broken_items(ea, flags=0, nbytes=1, may_destroy=None):
            raise ValueError("no room")

        def broken_create(ea, size, tid, force=False):
            raise RuntimeError("not a struct")

        def broken_apply(ea, tif, flags=0):
            raise MemoryError("nope")

        saved = self._refuse(del_answer=broken_items, create=broken_create,
                             apply=broken_apply)
        try:
            self.assertFalse(self.ida_compat.apply_struct(0x6000, self.info.size,
                                                          self.info))
        finally:
            self._restore(saved)
        why = self.ida_compat.untyped_structures()[0][2]
        self.assertIn("del_items() raised ValueError: no room", why)
        self.assertIn("create_struct() raised RuntimeError: not a struct", why)
        self.assertIn("apply_tinfo() raised MemoryError: nope", why)

    def test_a_later_attempt_that_works_takes_the_entry_away(self):
        """The parser re-applies the structures once the whole set exists."""
        saved = self._refuse(del_answer=False, create=False, apply=False)
        try:
            self.assertFalse(self.ida_compat.apply_struct(0x6000, self.info.size,
                                                          self.info))
        finally:
            self._restore(saved)
        self.assertEqual(1, len(self.ida_compat.untyped_structures()))
        self.assertTrue(self.ida_compat.apply_struct(0x6000, self.info.size,
                                                     self.info))
        self.assertEqual([], self.ida_compat.untyped_structures())

    def test_a_later_attempt_through_the_type_api_takes_it_away_too(self):
        """``create_struct()`` refusing is not the end: ``apply_tinfo()`` may work."""
        saved = self._refuse(del_answer=False, create=False, apply=False)
        try:
            self.assertFalse(self.ida_compat.apply_struct(0x6000, self.info.size,
                                                          self.info))
        finally:
            self._restore(saved)
        self.assertEqual(1, len(self.ida_compat.untyped_structures()))
        saved = self._refuse(create=False)  # only the data-side call refuses
        try:
            self.assertTrue(self.ida_compat.apply_struct(0x6000, self.info.size,
                                                         self.info))
        finally:
            self._restore(saved)
        self.assertEqual([], self.ida_compat.untyped_structures())

    def test_a_new_database_forgets_them(self):
        saved = self._refuse(del_answer=False, create=False, apply=False)
        try:
            self.ida_compat.apply_struct(0x6000, self.info.size, self.info)
        finally:
            self._restore(saved)
        self.assertEqual(1, len(self.ida_compat.untyped_structures()))
        self.ida_compat.reset_cache()
        self.assertEqual([], self.ida_compat.untyped_structures())

    def test_the_entries_are_in_address_order(self):
        saved = self._refuse(del_answer=False, create=False, apply=False)
        try:
            for ea in (0x9000, 0x6000, 0x7000):
                self.ida_compat.apply_struct(ea, self.info.size, self.info)
        finally:
            self._restore(saved)
        self.assertEqual([0x6000, 0x7000, 0x9000],
                         [entry[0] for entry in
                          self.ida_compat.untyped_structures()])


class TestTheStructureId(CompatTestCase):
    """``get_struct_tid()`` asks the newest API first and works down."""

    def setUp(self):
        CompatTestCase.setUp(self)
        harness.build([], x64=False)
        self.ida_compat.reset_cache()
        self.info = self.ida_compat.create_struct("TestStruct", self.members, False)
        self.assertTrue(self.info.applied)

    def test_the_named_type_tid_is_used(self):
        self.assertEqual(self.ida_compat.get_struct_tid("TestStruct"), self.info.tid)

    def test_the_idc_wrapper_is_the_first_fallback(self):
        """The order matters: the answer of the first API that has one wins."""
        import ida_typeinf
        import idc
        saved_named = ida_typeinf.get_named_type_tid
        saved_id = idc.get_struc_id
        ida_typeinf.get_named_type_tid = _raise
        idc.get_struc_id = lambda name: 0x777
        try:
            self.assertEqual(self.ida_compat.get_struct_tid("TestStruct"), 0x777)
        finally:
            ida_typeinf.get_named_type_tid = saved_named
            idc.get_struc_id = saved_id

    def test_the_type_itself_is_the_last_resort(self):
        import ida_typeinf
        import idc
        saved_named = ida_typeinf.get_named_type_tid
        saved_id = idc.get_struc_id
        ida_typeinf.get_named_type_tid = _raise
        idc.get_struc_id = _raise
        try:
            self.assertEqual(self.ida_compat.get_struct_tid("TestStruct"), self.info.tid)
        finally:
            ida_typeinf.get_named_type_tid = saved_named
            idc.get_struc_id = saved_id

    def test_a_missing_type_has_no_id(self):
        import ida_idaapi
        self.assertEqual(self.ida_compat.get_struct_tid("NoSuchStruct"),
                         ida_idaapi.BADADDR)

    def test_an_older_set_udm_type_takes_no_value_representation(self):
        """The value representation is a bonus: without it the type still applies.

        The structure is created with the old API patched in, so the fallback is
        what makes the members pointers -- without it they stay plain integers.
        """
        import ida_typeinf
        saved = ida_typeinf.tinfo_t.set_udm_type

        def old_api(self, idx, mtif, *args):
            if args and any(arg is not None for arg in args):
                raise TypeError("set_udm_type() takes 3 arguments")
            return saved(self, idx, mtif)

        ida_typeinf.tinfo_t.set_udm_type = old_api
        try:
            info = self.ida_compat.create_struct("PtrStruct", [
                {"name": "a", "kind": self.ida_compat.MEMBER_PTR},
                {"name": "b", "kind": self.ida_compat.MEMBER_PTR_FULL}], False)
        finally:
            ida_typeinf.tinfo_t.set_udm_type = saved
        self.assertTrue(info.applied)
        tif = self.ida_compat._tinfo_by_name("PtrStruct")
        udt = ida_typeinf.udt_type_data_t()
        self.assertTrue(tif.get_udt_details(udt))
        self.assertEqual([member.type.kind for member in udt], ["ptr", "ptr"])


def _raise(*args, **kwargs):
    raise RuntimeError("this API is not here")



class TestALookupThatRaises(CompatTestCase):
    """The questions this layer asks a database that will not answer.

    ``get_named_type_tid()``, ``tinfo_t.get_udt_details()`` and
    ``get_input_file_path()`` all *answer*; a database that raises instead has
    to be read as "not there", which is what each of these handlers does -- and
    none of them had ever run before round 159.
    """

    def fake_tif(self, **overrides):
        """A ``tinfo_t`` stand-in: only the four answers the checks ask for."""
        class Fake(object):
            def is_struct(self):
                return True

            def get_size(self):
                return 12

            def get_udt_details(self, udt):
                # the mock's udt_type_data_t cannot be filled from outside;
                # the check that reads it is another test's subject
                return True

            def get_tid(self):
                return 0x1000

        fake = Fake()
        for name, answer in overrides.items():
            setattr(fake, name, answer)
        return fake

    def boom(self, message="no answer"):
        def raise_it(*args, **kwargs):
            raise RuntimeError(message)
        return raise_it

    def test_a_type_lookup_that_raises_is_no_type(self):
        import ida_typeinf
        saved = ida_typeinf.get_named_type_tid
        ida_typeinf.get_named_type_tid = self.boom()
        try:
            self.assertFalse(self.ida_compat._type_exists("NothingHere"))
        finally:
            ida_typeinf.get_named_type_tid = saved

    def test_a_type_whose_members_cannot_be_read_is_kept_not_replaced(self):
        """``None`` means "I cannot tell": the type is not recreated."""
        saved = self.ida_compat._tinfo_by_name
        self.ida_compat._tinfo_by_name = lambda name: self.fake_tif(
            get_udt_details=self.boom())
        try:
            self.assertIsNone(self.ida_compat._existing_struct_matches(
                "RTTITypeDescriptor", {"signature": 0}, 12))
        finally:
            self.ida_compat._tinfo_by_name = saved

    def test_a_type_whose_id_cannot_be_read_is_kept_not_replaced(self):
        saved = self.ida_compat._tinfo_by_name
        self.ida_compat._tinfo_by_name = lambda name: self.fake_tif(
            get_tid=self.boom())
        try:
            self.assertIsNone(self.ida_compat._existing_struct_matches(
                "RTTITypeDescriptor", {}, 12))
        finally:
            self.ida_compat._tinfo_by_name = saved

    def test_the_three_questions_of_a_struct_id_all_raise(self):
        """``get_struct_tid()`` asks three APIs and answers BADADDR if none can."""
        import ida_idaapi
        import ida_typeinf
        import idc
        saved_tid, saved_id = ida_typeinf.get_named_type_tid, idc.get_struc_id
        saved_tinfo = self.ida_compat._tinfo_by_name
        ida_typeinf.get_named_type_tid = self.boom()
        idc.get_struc_id = self.boom()
        self.ida_compat._tinfo_by_name = lambda name: self.fake_tif(get_tid=self.boom())
        try:
            self.assertEqual(self.ida_compat.get_struct_tid("RTTITypeDescriptor"),
                             ida_idaapi.BADADDR)
        finally:
            ida_typeinf.get_named_type_tid, idc.get_struc_id = saved_tid, saved_id
            self.ida_compat._tinfo_by_name = saved_tinfo

    def test_a_database_whose_path_cannot_be_named_registers_again(self):
        """The key of a registration is the database; without one, no caching.

        The second call may answer "conflict" in the mock (its type does not
        report back the layout it was given), which is another test's subject;
        this one checks the registration was asked for twice.
        """
        import ida_nalt
        import pyclassinformer.msvc_rtti as msvc_rtti
        calls = []
        saved_path = ida_nalt.get_input_file_path
        saved_create = self.ida_compat.create_struct

        def create(name, members, x64):
            calls.append(name)
            return saved_create(name, members, x64)

        ida_nalt.get_input_file_path = self.boom()
        self.ida_compat.create_struct = create
        try:
            harness.capture_stdout(
                msvc_rtti.RTTITypeDescriptor.ensure_registered, force=True)
            harness.capture_stdout(msvc_rtti.RTTITypeDescriptor.ensure_registered)
        finally:
            ida_nalt.get_input_file_path = saved_path
            self.ida_compat.create_struct = saved_create
        # no key, no cache: the registration is asked for twice
        self.assertEqual(calls, ["RTTITypeDescriptor", "RTTITypeDescriptor"])




class TestABackendThatWillNotAnswer(CompatTestCase):
    """The legacy backend, when one member or the size of the type is refused.

    ``idc.add_struc_member()`` answers an error code and ``idc.get_struc_size()``
    answers a size; both can raise instead.  A string member that is refused is
    cosmetic (the structure is still the right shape), and a size that cannot be
    read is no reason to throw away a structure that was created -- the offsets
    come from the spec, not from the database.  Neither handler had ever run
    before round 159.

    The names are ones no other test uses: a type left in the mock's store by an
    earlier test would send ``create_struct()`` down another path, and the test
    would pass without ever entering the handler it is for.
    """

    def setUp(self):
        CompatTestCase.setUp(self)
        import pyclassinformer.msvc_rtti as msvc_rtti
        self.members = msvc_rtti.RTTITypeDescriptor.get_members()

    def test_a_string_member_ida_will_not_take_is_cosmetic(self):
        import idc
        saved = idc.add_struc_member

        def add(sid, name, *args, **kwargs):
            if name == "name":
                raise RuntimeError("no string members here")
            return saved(sid, name, *args, **kwargs)

        idc.add_struc_member = add
        try:
            info, out = harness.capture_stdout(
                self.ida_compat.create_struct, "PciStringMember",
                self.members, True, prefer_legacy=True)
        finally:
            idc.add_struc_member = saved
        self.assertTrue(info.applied, out)
        self.assertEqual(info.backend, "legacy")
        # the refused member was skipped, not counted as a refusal: the type
        # was kept, with the layout of the spec
        self.assertEqual(info.offsets, {"pVFTable": 0, "spare": 8, "name": 16})
        self.assertNotIn("IDA refused", out)

    def test_a_size_that_cannot_be_read_still_creates_the_type(self):
        """A size of zero means "not known", not "another size"."""
        import idc
        saved = idc.get_struc_size

        def size(sid):
            raise RuntimeError("no size")

        idc.get_struc_size = size
        try:
            info, out = harness.capture_stdout(
                self.ida_compat.create_struct, "PciUnknownSize",
                self.members, True, prefer_legacy=True)
        finally:
            idc.get_struc_size = saved
        self.assertTrue(info.applied, out)
        self.assertEqual(info.backend, "legacy")
        self.assertNotIn("was created with size", out)
        # the layout still comes from the spec, not from the database
        self.assertEqual(info.size, self.ida_compat.compute_layout(self.members, True)[1])




class TestTheTypeSystemThatRaises(CompatTestCase):
    """The type system, when its calls raise instead of answering.

    Each of these is a second chance the layer already had and no test had ever
    taken (round 160): a ``set_named_type()`` that only takes two arguments
    (IDA 7.x), a value representation IDA will not build (cosmetic), a member
    type IDA will not take (cosmetic), and a named-type lookup that can still
    answer through a type id.
    """

    def create(self, name, prefer_legacy=False):
        return harness.capture_stdout(self.ida_compat.create_struct, name,
                                      self.members, True,
                                      prefer_legacy=prefer_legacy)

    def test_a_three_argument_set_named_type_is_asked_again_with_two(self):
        import ida_typeinf
        saved = ida_typeinf.tinfo_t.set_named_type
        arities = []

        def set_named_type(self, til, name, *flags):
            arities.append(len(flags))
            if flags:
                raise TypeError("set_named_type() takes 3 arguments (4 given)")
            return saved(self, til, name)

        ida_typeinf.tinfo_t.set_named_type = set_named_type
        try:
            info, out = self.create("PciOldSetNamedType")
        finally:
            ida_typeinf.tinfo_t.set_named_type = saved
        self.assertTrue(info.applied, out)
        self.assertEqual(info.backend, "typeinf")
        self.assertIn(0, arities, "the retry without the flags never ran")
        self.assertIsNotNone(self.ida_compat._tinfo_by_name("PciOldSetNamedType"))

    def test_a_two_argument_retry_that_raises_too_is_no_type_id(self):
        import ida_typeinf
        saved = ida_typeinf.tinfo_t.set_named_type

        def set_named_type(self, til, name, *flags):
            if flags:
                raise TypeError("set_named_type() takes 3 arguments")
            raise RuntimeError("no types today")

        ida_typeinf.tinfo_t.set_named_type = set_named_type
        try:
            info, out = self.create("PciNoTypeId")
        finally:
            ida_typeinf.tinfo_t.set_named_type = saved
        # the typeinf backend could not name the type; the other one did
        self.assertTrue(info.applied, out)
        self.assertEqual(info.backend, "legacy")

    def test_a_set_named_type_that_raises_another_way_is_no_type_id(self):
        """A raise that is not a TypeError is not retried; no id is the answer."""
        import ida_typeinf
        saved = ida_typeinf.tinfo_t.set_named_type

        def set_named_type(self, til, name, *flags):
            raise RuntimeError("the type system is not there")

        ida_typeinf.tinfo_t.set_named_type = set_named_type
        try:
            info, out = self.create("PciNoTypeAtAll")
        finally:
            ida_typeinf.tinfo_t.set_named_type = saved
        self.assertTrue(info.applied, out)
        self.assertEqual(info.backend, "legacy")

    def test_a_value_representation_that_cannot_be_built_is_passed_as_none(self):
        """The member is still typed; only the representation is dropped."""
        import ida_typeinf
        info, out = self.create("PciNoRepr")
        self.assertTrue(info.applied, out)
        saved_build = self.ida_compat.build_val_repr
        saved_udm = ida_typeinf.tinfo_t.set_udm_type
        reprs = []

        def build(*args, **kwargs):
            raise RuntimeError("no value representations here")

        def set_udm_type(self, idx, mtif, etf_flags=0, repr=None):
            reprs.append(repr)
            return saved_udm(self, idx, mtif, etf_flags, repr)

        self.ida_compat.build_val_repr = build
        ida_typeinf.tinfo_t.set_udm_type = set_udm_type
        try:
            applied = self.ida_compat.apply_member_types(info, self.members, True)
        finally:
            self.ida_compat.build_val_repr = saved_build
            ida_typeinf.tinfo_t.set_udm_type = saved_udm
        self.assertTrue(applied)
        # both pointer members were typed, and both without a representation
        self.assertEqual(reprs, [None, None])

    def test_a_member_type_that_ida_will_not_take_is_not_fatal(self):
        import ida_typeinf
        info, out = self.create("PciNoMemberType")
        self.assertTrue(info.applied, out)
        saved = ida_typeinf.tinfo_t.set_udm_type

        def set_udm_type(self, idx, mtif, *rest):
            raise RuntimeError("no member types here")

        ida_typeinf.tinfo_t.set_udm_type = set_udm_type
        try:
            tif = self.ida_compat._tinfo_by_name("PciNoMemberType")
            self.assertFalse(self.ida_compat._set_member_type(
                tif, "type", None, True))
            # cosmetic: the structure is still the structure
            self.assertTrue(self.ida_compat.apply_member_types(
                info, self.members, True))
        finally:
            ida_typeinf.tinfo_t.set_udm_type = saved

    def test_a_save_that_is_refused_is_what_the_answer_says(self):
        """The fix-up is cosmetic, but the answer is not a guess.

        ``apply_member_types()`` ends by saving the type.  Until round 195 it
        answered ``True`` whatever that save said, so a refused save -- the
        members typed on a copy IDA then threw away -- read like a kept one.
        Nothing in the package reports it (no offset, name or report depends on
        the rendering of a structure), but the answer says what happened.
        """
        import ida_typeinf
        info, out = self.create("PciSaveRefused")
        self.assertTrue(info.applied, out)
        saved = ida_typeinf.tinfo_t.set_named_type

        def set_named_type(self, til, name, *rest):
            return 1  # not TERR_OK: IDA did not keep the type

        ida_typeinf.tinfo_t.set_named_type = set_named_type
        try:
            self.assertFalse(self.ida_compat.apply_member_types(
                info, self.members, True))
        finally:
            ida_typeinf.tinfo_t.set_named_type = saved
        # and with the save back, the same call answers True
        self.assertTrue(self.ida_compat.apply_member_types(
            info, self.members, True))

    def test_a_named_type_lookup_that_raises_answers_through_the_type_id(self):
        import ida_typeinf
        info, out = self.create("PciLookupById")
        self.assertTrue(info.applied, out)
        saved = ida_typeinf.tinfo_t.get_named_type

        def get_named_type(self, til, name, *flags):
            raise RuntimeError("no named types here")

        ida_typeinf.tinfo_t.get_named_type = get_named_type
        try:
            tif = self.ida_compat._tinfo_by_name("PciLookupById")
        finally:
            ida_typeinf.tinfo_t.get_named_type = saved
        self.assertIsNotNone(tif)
        self.assertTrue(tif.is_struct())




class TestTheMenuThatWillNotGoAway(CompatTestCase):
    """Taking the plugin's menu out, and putting an entry back into it.

    ``delete_menu()`` and the detach/attach pair answer with a bool; each can
    raise instead.  The teardown that calls them already guards every step, so
    what these handlers add is an answer that the caller can read without a
    traceback -- neither had ever run before round 161.
    """

    def test_a_menu_ida_will_not_delete_is_a_false(self):
        import ida_kernwin
        self.assertTrue(ida_kernwin.create_menu(self.ida_compat.MENU_NAME,
                                                "PyClassInformer", -1))
        self.assertTrue(self.ida_compat.delete_the_menu())
        self.assertTrue(ida_kernwin.create_menu(self.ida_compat.MENU_NAME,
                                                "PyClassInformer", -1))
        saved = ida_kernwin.delete_menu

        def delete_menu(name):
            raise RuntimeError("no menus today")

        ida_kernwin.delete_menu = delete_menu
        try:
            self.assertFalse(self.ida_compat.delete_the_menu())
        finally:
            ida_kernwin.delete_menu = saved

    def test_a_detach_and_an_attach_that_both_raise_are_two_nones(self):
        import ida_kernwin
        saved = (ida_kernwin.detach_action_from_menu,
                 ida_kernwin.attach_action_to_menu)

        def boom(*args):
            raise RuntimeError("no menu today")

        ida_kernwin.detach_action_from_menu = boom
        ida_kernwin.attach_action_to_menu = boom
        try:
            self.assertEqual(self.ida_compat.attach_to_menu_again(
                "pci_action", "Edit/PyClassInformer", 0), (None, None))
        finally:
            (ida_kernwin.detach_action_from_menu,
             ida_kernwin.attach_action_to_menu) = saved

    def test_a_detach_that_raises_does_not_skip_the_attach(self):
        """The two are separate calls: the entry must still get into the menu."""
        import ida_kernwin
        saved = ida_kernwin.detach_action_from_menu

        def detach(*args):
            raise RuntimeError("no detach today")

        ida_kernwin.detach_action_from_menu = detach
        try:
            detached, attached = self.ida_compat.attach_to_menu_again(
                "pci_action", "Edit/PyClassInformer", 0)
        finally:
            ida_kernwin.detach_action_from_menu = saved
        self.assertIsNone(detached)
        self.assertTrue(attached)
        self.assertIn(("Edit/PyClassInformer", "pci_action"),
                      self.ida_compat._registry()["attaches"])


class TestAMenuEntryThatIsHalfThere(CompatTestCase):
    """The two answers a menu can be in, and neither is "attached" (round 193).

    ``register_menu_action()`` asks IDA to attach the action to the menu, and a
    ``False`` has two meanings: the item is *already there* (a second load of a
    record that still says so), or it could not be added at all.  The first is
    not an error, and the branch that says so had never run -- the fixture always
    let the attach succeed.  ``attach_to_menu_again()`` is the other half: a
    detach that worked and an attach that did not means the entry is *not* in the
    menu, and the record has to lose the pair it was claiming.
    """

    def handler(self):
        import ida_kernwin

        class Handler(ida_kernwin.action_handler_t):
            def activate(self, ctx):
                return 1

            def update(self, ctx):
                return ida_kernwin.AST_ENABLE_ALWAYS
        return Handler()

    def test_an_entry_id_already_holds_is_not_a_failure(self):
        """The action was dropped, the entry was not: the second load must not
        say "its menu entry could not be added"."""
        import ida_kernwin
        outcome = self.ida_compat.register_menu_action(
            "pyclassinformer:execute", "PyClassInformer: run", self.handler(),
            "PyClassInformer/", 0x0)
        self.assertEqual((True, ""), outcome)
        # IDA lost the action (a reload's unregister, a crash) but its menu entry
        # is still drawn -- the one state a ``False`` for the attach is evidence
        # about, and the record already knows the pair
        del ida_kernwin.ACTIONS["pyclassinformer:execute"]
        again = self.ida_compat.register_menu_action(
            "pyclassinformer:execute", "PyClassInformer: run", self.handler(),
            "PyClassInformer/", 0x0)
        self.assertEqual((True, ""), again)
        self.assertIn(("PyClassInformer/", "pyclassinformer:execute"),
                      ida_kernwin.MENU_ATTACHMENTS)

    def test_a_name_that_never_registered_never_reaches_the_attach(self):
        """The other side of ``if registered:`` (ida_compat.py:723) cannot be taken.

        A first ``register_action()`` that answers False is tried again once
        after the take-back, and a second False returns before the attach -- so
        by the time that line is reached the action *is* registered, and the
        branch that would skip giving the name back has no input.  This test is
        the reason, and it is what fails if a third answer ever appears.
        """
        import ida_kernwin
        saved = ida_kernwin.register_action
        ida_kernwin.register_action = lambda desc: False
        try:
            outcome = self.ida_compat.register_menu_action(
                "pyclassinformer:execute", "PyClassInformer: run", self.handler(),
                "PyClassInformer/", 0x0)
        finally:
            ida_kernwin.register_action = saved
        self.assertFalse(outcome[0])
        self.assertIn("another action may already be using that name", outcome[1])
        self.assertNotIn("pyclassinformer:execute", ida_kernwin.ACTIONS)

    def test_an_action_with_no_menu_entry_gives_its_name_back(self):
        """The registration took and the attach did not: the name is released.

        ``register_menu_action()`` answers False for the attach, and the action
        it just registered is unregistered again -- the SDK's own helper does
        that (kernwin.hpp:5823-5826), because an action with no entry is a name
        nobody can reach and the next load would find it taken.
        """
        import ida_kernwin
        saved = ida_kernwin.attach_action_to_menu
        ida_kernwin.attach_action_to_menu = lambda *a, **k: False
        try:
            outcome = self.ida_compat.register_menu_action(
                "pyclassinformer:execute", "PyClassInformer: run", self.handler(),
                "PyClassInformer/", 0x0)
        finally:
            ida_kernwin.attach_action_to_menu = saved
        self.assertFalse(outcome[0])
        self.assertIn("its menu entry could not be added", outcome[1])
        self.assertNotIn("pyclassinformer:execute", ida_kernwin.ACTIONS)

    def test_a_detached_entry_that_could_not_be_put_back_is_forgotten(self):
        import ida_kernwin
        self.ida_compat.register_menu_action(
            "pyclassinformer:execute", "PyClassInformer: run", self.handler(),
            "PyClassInformer/", 0x0)
        saved = ida_kernwin.attach_action_to_menu
        ida_kernwin.attach_action_to_menu = lambda *a, **k: False
        try:
            detached, attached = self.ida_compat.attach_to_menu_again(
                "pyclassinformer:execute", "PyClassInformer/", 0x0)
        finally:
            ida_kernwin.attach_action_to_menu = saved
        self.assertEqual((True, False), (detached, attached))
        # the record loses the *pair* and keeps the action: the name is still
        # registered (so the next attempt can put it back), and the banner no
        # longer claims the entry is drawn
        self.assertEqual((True, False),
                         self.ida_compat.menu_action_state(
                             "pyclassinformer:execute", "PyClassInformer/"))


class TestReplacedStructure(CompatTestCase):
    """A structure of the same name is deleted before the new one is made.

    ``_create_struct_legacy()`` asks ``get_struc_id()`` first, because
    ``add_struc()`` refuses a name that is taken -- so a re-parse of the same
    database, which is what every second run is, lands on the ``del_struc()``
    line.  No test had ever run it (round 193).
    """

    def test_the_old_structure_goes_before_the_new_one_is_made(self):
        import ida_idaapi
        import idc
        import pyclassinformer.ida_compat as ida_compat
        deleted = []
        saved = idc.del_struc
        idc.del_struc = lambda sid: deleted.append(sid) or saved(sid)
        try:
            first = ida_compat._create_struct_legacy("RTTITypeDescriptor",
                                                     self.members, False)
            self.assertIsNotNone(first)
            self.assertEqual([], deleted)          # nothing to delete the first time
            second = ida_compat._create_struct_legacy("RTTITypeDescriptor",
                                                      self.members, False)
        finally:
            idc.del_struc = saved
        self.assertIsNotNone(second)
        self.assertEqual(1, len(deleted))
        self.assertNotEqual(ida_idaapi.BADADDR, deleted[0])


class TestAMemberKindTheBackendDoesNotKnow(CompatTestCase):
    """The ``else: code = 0`` of ``_create_struct_legacy()``.

    A member kind that is none of the four the legacy backend writes is not an
    error -- the API returned no code to be one -- and §12 of the inventory
    called the line a refusal of IDA's, which it is not: the caller hands the
    members in, so a test can hand in a fifth kind (round 221).
    """

    def test_an_unknown_member_kind_is_not_a_refusal(self):
        import pyclassinformer.ida_compat as ida_compat
        members = [{"name": "signature", "kind": ida_compat.MEMBER_DWORD},
                   {"name": "extra", "kind": "a kind this backend does not write"}]
        answer = ida_compat._create_struct_legacy("RTTIKindThatIsNotWritten",
                                                  members, False)
        self.assertIsNotNone(answer)
        # the kind it does not write is simply not there: the members it wrote
        # are the one it knows, and the structure is short by the other
        import structstore
        written = structstore.STRUCTS["RTTIKindThatIsNotWritten"]["members"]
        self.assertEqual(["signature"], [member["name"] for member in written])


class TestTheArrayCopy(CompatTestCase):
    """``copy_udm()``, when the ``udm_t`` will not take an attribute.

    An IDA older than the one this layer is written for has fewer attributes on
    a member (``cmt`` came later), and a SWIG object refuses the ones it does not
    have.  One refused attribute must not cost the copy.
    """

    class Member(object):
        name = "signature"
        offset = 0
        size = 32
        cmt = "the signature of the type descriptor"
        type = "a type"

    def setUp(self):
        CompatTestCase.setUp(self)
        import pyclassinformer.pci_utils as pci_utils
        self.pci_utils = pci_utils

    def patch_udm(self, refuse):
        """Refuse the attributes ``refuse(name, value)`` says, and restore."""
        import ida_typeinf
        saved = ida_typeinf.udm_t.__setattr__

        def setattr_(self, name, value):
            if refuse(name, value):
                raise AttributeError("no {} in this IDA".format(name))
            return saved(self, name, value)

        ida_typeinf.udm_t.__setattr__ = setattr_
        self.addCleanup(setattr, ida_typeinf.udm_t, "__setattr__", saved)

    def test_an_attribute_that_cannot_be_set_is_skipped(self):
        self.patch_udm(lambda name, value: name == "cmt")
        udm = self.pci_utils.copy_udm(self.Member())
        self.assertEqual(udm.name, "signature")
        self.assertEqual(udm.size, 32)
        self.assertFalse(hasattr(udm, "cmt"))

    def test_a_member_type_that_cannot_be_set_is_skipped(self):
        self.patch_udm(lambda name, value: name == "type" and value is not None)
        udm = self.pci_utils.copy_udm(self.Member())
        self.assertEqual(udm.name, "signature")
        self.assertEqual(udm.size, 32)
        self.assertIsNone(udm.type)




class TestTheSameParseAtEveryVersion(CompatTestCase):
    """The report of one binary does not depend on the IDA version.

    What the version changes is *where* the structures are created -- the type
    system from 9.0 on, the ``idc`` wrappers before that -- and which module
    reads a segment.  The offsets never come from the database, so the dump, the
    summary and the warnings of the same binary have to come out the same at
    7.6, 8.4, 9.0 and 9.5; the JSON is the one place that records the version,
    and it has to be the only thing that differs.

    The decision itself is one constant (``IS_IDA_9_OR_LATER``), computed at
    import; this test sets it where ``create_struct()`` reads it, and checks
    ``get_ida_version()`` against the number it set, so the two cannot drift.
    """

    STRUCTS = ("RTTITypeDescriptor", "RTTIClassHierarchyDescriptor",
               "RTTIBaseClassDescriptor", "RTTIBaseClassArray",
               "RTTICompleteObjectLocator")

    def setUp(self):
        CompatTestCase.setUp(self)
        import ida_pro
        import pyclassinformer.msvc_rtti as msvc_rtti
        self.rtti = msvc_rtti
        self.loads = __import__("json").loads
        self.saved = (ida_pro.IDA_SDK_VERSION, self.ida_compat.IDA_VERSION,
                      self.ida_compat.IS_IDA_9_OR_LATER)
        self.addCleanup(self.restore)

    def restore(self):
        import ida_pro
        (ida_pro.IDA_SDK_VERSION, self.ida_compat.IDA_VERSION,
         self.ida_compat.IS_IDA_9_OR_LATER) = self.saved
        self.ida_compat.PREFER_LEGACY_STRUCT_API = None
        self.ida_compat.reset_cache()
        self.forget_the_structures()

    def forget_the_structures(self):
        for name in self.STRUCTS:
            struc = getattr(self.rtti, name)
            struc.info = None
            struc._registered_key = None
            struc.tid = self.rtti.ida_idaapi.BADADDR

    def parse_at(self, version):
        import ida_pro
        ida_pro.IDA_SDK_VERSION = version
        harness.reset_modules()          # a fresh database for each version
        self.ida_compat.IDA_VERSION = (version // 100, (version % 100) // 10)
        self.ida_compat.IS_IDA_9_OR_LATER = version >= 900
        self.ida_compat.PREFER_LEGACY_STRUCT_API = None
        self.ida_compat.reset_cache()
        self.forget_the_structures()
        # the number this run sees is the one it was told
        self.assertEqual(self.ida_compat.get_sdk_version(), version)
        import pyclassinformer.pci_report as pci_report
        img, expected = harness.build(harness.MI_CLASSES, x64=True)
        result, out = harness.capture_stdout(harness.parse, img)
        return {
            "text": pci_report.build_text(result, summary=False),
            "summary": self.rtti.rtti_parser.render_summary(result),
            "json": self.loads(pci_report.build_json(result)),
            "out": out,
            "bases": sorted((col.name, col.offset, tuple(b.name for b in col.bases))
                            for col in result.values()),
            "backend": self.rtti.RTTIClassHierarchyDescriptor.info.backend,
        }

    def test_the_four_versions_give_the_same_report(self):
        reports = {version: self.parse_at(version)
                   for version in (950, 900, 840, 760)}
        reference = reports[950]
        self.assertEqual(len(reference["bases"]), 4)
        for version in (900, 840, 760):
            report = reports[version]
            self.assertEqual(report["text"], reference["text"], version)
            self.assertEqual(report["summary"], reference["summary"], version)
            self.assertEqual(report["out"], reference["out"], version)
            self.assertEqual(report["bases"], reference["bases"], version)
            # the JSON says which IDA made it, and says nothing else differently
            self.assertEqual(report["json"]["ida_version"],
                             "{}.{}".format(version // 100, (version % 100) // 10))
            without_version = dict(report["json"])
            without_version.pop("ida_version")
            # the clock is not a version: ``generated`` has one-second
            # resolution and the four parses can straddle a boundary, so
            # comparing it made this test fail with no change to its subject
            # (it did, once, in round 183's run).  The field is still checked
            # for its shape -- it is the report's date, and it should stay one.
            self.assertRegex(without_version.pop("generated"),
                             r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
            expected = dict(reference["json"])
            expected.pop("ida_version")
            expected.pop("generated")
            self.assertEqual(without_version, expected, version)

    def test_only_the_clock_and_the_version_may_differ(self):
        """Nothing else in a report is allowed to be different twice.

        ``generated`` is the clock and ``ida_version`` is the database's IDA;
        every other field is the binary's.  A field that came out differently
        from one call to the next would be a nondeterminism no test of a single
        call can see (round 183, which found ``generated`` compared as if it
        were part of the report).
        """
        import time
        report_mod = __import__("pyclassinformer.pci_report", fromlist=["pci_report"])
        img, _expected = harness.build(harness.MI_CLASSES, x64=True)
        result, _out = harness.capture_stdout(harness.parse, img)
        first = self.loads(report_mod.build_json(result))
        real = time.strftime
        moving = [0]

        def ticking(text, *args):
            if text == "%Y-%m-%dT%H:%M:%SZ":
                moving[0] += 1
                return "2026-11-08T10:30:%02dZ" % moving[0]
            return real(text, *args)

        time.strftime = ticking
        try:
            second = self.loads(report_mod.build_json(result))
        finally:
            time.strftime = real
        self.assertNotEqual(first["generated"], second["generated"],
                            "the clock did not move: the check below is blind")
        differing = sorted(name for name in first if first[name] != second.get(name))
        self.assertEqual(["generated"], differing)

    def test_the_version_picks_the_backend(self):
        """9.x creates the structures with ``tinfo_t``; 8.4 and older with idc."""
        self.assertEqual(self.parse_at(950)["backend"], "typeinf")
        self.assertEqual(self.parse_at(900)["backend"], "typeinf")
        self.assertEqual(self.parse_at(840)["backend"], "legacy")
        self.assertEqual(self.parse_at(760)["backend"], "legacy")



class TestTheFolderTreeProbe(unittest.TestCase):
    """The folder tree is asked once, when the module is imported.

    ``method_classifier.py`` decides at import time whether classes may be put
    into IDA's folder tree: ``dirtree_t.find_entry()`` is what the categorising
    needs, and 7.4/7.5 do not have the module while 7.6 has the class without
    the method.  Both handlers that say "no folders" were never entered -- the
    suite's mock has the method -- so round 169 loads the module again twice,
    once without the module and once without the method, and holds that the
    answer is ``tree_categorize = False`` both times.
    """

    def load(self):
        import importlib.util
        import os
        path = os.path.join(os.path.dirname(os.path.dirname(
            os.path.abspath(__file__))), "pyclassinformer", "method_classifier.py")
        spec = importlib.util.spec_from_file_location("probe_method_classifier", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_with_the_folder_tree_the_categorising_is_on(self):
        self.assertTrue(self.load().tree_categorize)

    def test_without_the_module_it_is_off(self):
        """IDA 7.4 and 7.5 have no ``ida_dirtree``."""
        import sys
        saved = sys.modules.get("ida_dirtree")
        sys.modules["ida_dirtree"] = None
        try:
            self.assertFalse(self.load().tree_categorize)
        finally:
            if saved is None:
                sys.modules.pop("ida_dirtree", None)
            else:
                sys.modules["ida_dirtree"] = saved

    def test_without_the_method_it_is_off(self):
        """IDA 7.6 has ``ida_dirtree`` and no ``dirtree_t.find_entry()``."""
        import ida_dirtree
        saved = ida_dirtree.dirtree_t.find_entry
        del ida_dirtree.dirtree_t.find_entry
        try:
            self.assertFalse(self.load().tree_categorize)
        finally:
            ida_dirtree.dirtree_t.find_entry = saved


class _RefusingType(object):
    """A ``tinfo_t`` whose every answer is "no".

    The defensive lines of `ida_compat` exist for a type the database will not
    describe, and no fixture in this suite builds one: a UDT either is one, with
    its details, or is not a UDT at all.  These three answers are the third case,
    and they are what the module is written to survive.
    """

    def __init__(self, struct=True, details=False, size=16):
        self._struct = struct
        self._details = details
        self._size = size

    def is_struct(self):
        return self._struct

    def get_udt_details(self, udt):
        return self._details

    def get_size(self):
        return self._size

    def get_tid(self):
        raise RuntimeError("no tid for a type that has no details")


class TestWhatTheCompatibilityLayerSaysWhenIDAHasNothing(CompatTestCase):
    """The lines of `ida_compat` no test had entered (round 215).

    Measured, not guessed: ``coverage`` over the suite left 19 statements and 23
    branch sides of `ida_compat` unentered -- 95% of the module that makes the
    plugin run on seven IDA versions.  They are all the same shape: an answer
    for a database (or an IDA) that has nothing, and the sentence after them is
    usually "the plugin carries on".  A line like that never fails loudly, so
    nothing had ever made it answer.  The module is at 99% now, and the two
    branch sides that are left cannot be taken at all -- the tests below say
    why, one for each (``ida_compat.py:723`` and ``:992``).
    """

    def test_a_type_that_is_not_a_udt_has_no_bases(self):
        """``base_class_names()``: nothing, a non-UDT, and a UDT without details."""
        import ida_typeinf
        self.assertEqual([], self.ida_compat.base_class_names(None))
        self.assertEqual([], self.ida_compat.base_class_names(ida_typeinf.tinfo_t()))
        self.assertEqual([], self.ida_compat.base_class_names(_RefusingType()))

    def test_a_type_without_members_has_no_member_index(self):
        import ida_typeinf
        self.assertEqual(-1, self.ida_compat._udm_index(ida_typeinf.tinfo_t(), "x"))
        self.assertEqual(-1, self.ida_compat._udm_index(_RefusingType(), "x"))

    def test_a_function_comment_without_the_address_form(self):
        """IDA <= 8.4 has ``get_func_cmt(func_t *, ...)`` and no ``_ea`` form."""
        import ida_funcs
        saved = (ida_funcs.get_func_cmt_ea, ida_funcs.set_func_cmt_ea)
        del ida_funcs.get_func_cmt_ea
        del ida_funcs.set_func_cmt_ea
        try:
            self.assertEqual("", self.ida_compat.get_func_comment(0, False))
            self.assertFalse(self.ida_compat.set_func_comment(0, "text", False))
        finally:
            ida_funcs.get_func_cmt_ea, ida_funcs.set_func_cmt_ea = saved

    def test_a_colour_constant_without_the_Choose_class(self):
        """IDA 7.4 has the colours at module level, not on ``Choose``."""
        import ida_kernwin
        saved = ida_kernwin.Choose
        del ida_kernwin.Choose
        try:
            self.assertEqual(7, self.ida_compat.chcol("NAME", 7))
        finally:
            ida_kernwin.Choose = saved

    def test_the_type_api_that_has_no_udt(self):
        """``udt_type_data_t`` is IDA 7.0+: without it the backend is not there."""
        import ida_typeinf
        saved = ida_typeinf.udt_type_data_t
        del ida_typeinf.udt_type_data_t
        try:
            self.assertIsNone(self.ida_compat._create_struct_typeinf(
                "NoSuchStruct", self.members, True))
        finally:
            ida_typeinf.udt_type_data_t = saved

    def test_a_structure_whose_member_the_type_api_refuses(self):
        """``add_udm()`` answering False: the type is not created, and nothing raises."""
        import ida_typeinf
        saved = ida_typeinf.tinfo_t.add_udm
        ida_typeinf.tinfo_t.add_udm = lambda self, udm, flags=0: False
        try:
            self.assertIsNone(self.ida_compat._create_struct_typeinf(
                "NoSuchStruct", self.members, True))
        finally:
            ida_typeinf.tinfo_t.add_udm = saved

    def test_a_pointer_the_type_api_cannot_build(self):
        """``create_ptr()`` answering False is a member left with no type."""
        import ida_typeinf
        saved = ida_typeinf.tinfo_t.create_ptr
        ida_typeinf.tinfo_t.create_ptr = lambda self, *args, **kwargs: False
        try:
            self.assertIsNone(self.ida_compat._ptr_to(ida_typeinf.tinfo_t()))
            self.assertIsNone(self.ida_compat._ptr_to(ida_typeinf.tinfo_t(),
                                                     ptr32=True))
            #: a member whose type cannot be built is left alone, not half set
            self.ida_compat.create_struct("Pointer215", self.members, True)
            self.assertFalse(self.ida_compat._set_member_type(
                self.ida_compat._tinfo_by_name("Pointer215"), "type", None, True))
        finally:
            ida_typeinf.tinfo_t.create_ptr = saved

    def test_a_member_type_the_database_refuses(self):
        """``set_udm_type()`` answering False: the cosmetic step gives up."""
        self.ida_compat.create_struct("Refuse215", self.members, True)
        import ida_typeinf
        saved = ida_typeinf.tinfo_t.set_udm_type
        ida_typeinf.tinfo_t.set_udm_type = lambda self, *args, **kwargs: False
        try:
            self.assertFalse(self.ida_compat._set_member_type(
                self.ida_compat._tinfo_by_name("Refuse215"), "type", None, True))
        finally:
            ida_typeinf.tinfo_t.set_udm_type = saved

    def test_an_ida_that_takes_no_value_representation(self):
        """The four-argument form raises on older IDA; the two-argument one works."""
        self.ida_compat.create_struct("Older215", self.members, True)
        import ida_typeinf
        saved = ida_typeinf.tinfo_t.set_udm_type
        calls = []

        def set_udm_type(self, idx, new_type, *rest):
            calls.append(len(rest))
            if rest:
                raise TypeError("this IDA takes no value representation")
            return True

        ida_typeinf.tinfo_t.set_udm_type = set_udm_type
        try:
            self.assertTrue(self.ida_compat._set_member_type(
                self.ida_compat._tinfo_by_name("Older215"), "type", None, True))
            self.assertEqual([2, 0], calls, calls)
        finally:
            ida_typeinf.tinfo_t.set_udm_type = saved

    def test_an_ida_that_refuses_the_second_form_too(self):
        """Both ``set_udm_type()`` forms refused: the member keeps its type."""
        self.ida_compat.create_struct("Refused215", self.members, True)
        import ida_typeinf
        saved = ida_typeinf.tinfo_t.set_udm_type

        def set_udm_type(self, idx, new_type, *rest):
            if rest:
                raise TypeError("this IDA takes no value representation")
            return False

        ida_typeinf.tinfo_t.set_udm_type = set_udm_type
        try:
            self.assertFalse(self.ida_compat._set_member_type(
                self.ida_compat._tinfo_by_name("Refused215"), "type", None, True))
        finally:
            ida_typeinf.tinfo_t.set_udm_type = saved

    def test_a_structure_the_type_api_will_not_open(self):
        """``create_udt()`` answering False: the backend gives up, nothing raises."""
        import ida_typeinf
        saved = ida_typeinf.tinfo_t.create_udt
        ida_typeinf.tinfo_t.create_udt = lambda self, *args, **kwargs: False
        try:
            self.assertIsNone(self.ida_compat._create_struct_typeinf(
                "NoSuchStruct", self.members, True))
        finally:
            ida_typeinf.tinfo_t.create_udt = saved

    def test_a_string_member_the_legacy_api_refuses(self):
        """A ``STRLIT`` member is cosmetic: a refusal is not a lost member.

        ``idc.add_struc_member()`` raises on some databases for a zero sized
        member, and the walk of the legacy backend answers "0 = fine" rather
        than dropping the structure because a comment field is missing.
        """
        members = list(self.members) + [
            {"name": "name", "kind": self.ida_compat.MEMBER_STRLIT}]
        import idc
        saved = idc.add_struc_member

        def add_struc_member(sid, name, *args):
            if name == "name":
                raise TypeError("a zero sized member")
            return 0

        idc.add_struc_member = add_struc_member
        try:
            info = self.ida_compat.create_struct("Legacy215", members, True,
                                                 prefer_legacy=True)
            #: the structure is still created: a refused string member is not
            #: a refused structure, and the member walk carries on past it
            self.assertNotEqual(self.ida_compat.ida_idaapi.BADADDR, info.tid)
            self.assertEqual("legacy", info.backend)
        finally:
            idc.add_struc_member = saved

    def test_an_existing_type_of_another_size_is_not_the_one(self):
        """``_existing_struct_matches()`` compares the size before it reuses a type."""
        harness.define_class_type("Sized215", ())
        offsets = {"m": 0}
        self.assertIsNone(self.ida_compat._existing_struct_matches(
            "Sized215", offsets, 4096))
        self.assertIsNone(self.ida_compat._existing_struct_matches(
            "NoSuchType215", offsets, 4))

    def test_a_type_whose_members_cannot_be_read_is_not_the_one(self):
        """The right size and no readable member list is still not a match."""
        import ida_typeinf
        self.ida_compat.create_struct("Details215", self.members, True)
        size = self.ida_compat._tinfo_by_name("Details215").get_size()
        saved = ida_typeinf.tinfo_t.get_udt_details
        ida_typeinf.tinfo_t.get_udt_details = lambda self, udt: False
        try:
            self.assertIsNone(self.ida_compat._existing_struct_matches(
                "Details215", {"signature": 0}, size))
        finally:
            ida_typeinf.tinfo_t.get_udt_details = saved

    def test_a_structure_the_database_refuses_to_type(self):
        """Both routes refused: the address is recorded as untyped, and said."""
        info = self.ida_compat.create_struct("Untyped215", self.members, True)
        import ida_bytes
        import ida_typeinf
        saved = (ida_bytes.create_struct, ida_typeinf.tinfo_t.get_type_by_tid)
        ida_bytes.create_struct = lambda *args: False
        ida_typeinf.tinfo_t.get_type_by_tid = lambda self, tid: False
        try:
            self.assertFalse(self.ida_compat.apply_struct(0x1000, info.size, info))
            said = self.ida_compat._UNTYPED[0x1000][1]
            self.assertIn("create_struct() answered False", said)
            self.assertIn("get_type_by_tid() answered False", said)
        finally:
            ida_bytes.create_struct, ida_typeinf.tinfo_t.get_type_by_tid = saved

    def test_the_legacy_struct_module_is_what_changes_the_answer(self):
        """``HAS_IDA_STRUCT`` follows ``import ida_struct``, and IDA 9.0 has none.

        The suite models 9.5, so the module is *absent* in every other test and
        the legacy backend is the one it never sees.  This is the line that
        decides which backend a database gets.
        """
        import importlib
        import sys
        import types
        module = self.ida_compat
        self.assertFalse(module.HAS_IDA_STRUCT)
        sys.modules["ida_struct"] = types.ModuleType("ida_struct")
        try:
            self.assertTrue(importlib.reload(module).HAS_IDA_STRUCT)
        finally:
            sys.modules.pop("ida_struct", None)
            self.assertFalse(importlib.reload(module).HAS_IDA_STRUCT)

    def test_a_named_type_that_is_not_a_structure(self):
        """The name is there and it is something else: not a structure to reuse."""
        self.ida_compat.create_struct("NotAStruct215", self.members, True)
        import ida_typeinf
        saved = (ida_typeinf.tinfo_t.is_struct, ida_typeinf.tinfo_t.get_named_type)
        ida_typeinf.tinfo_t.is_struct = lambda self: False
        #: the fast path answers any named type (an enum as well as a struct, and
        #: `get_struct_tid()` wants a type id whichever it is), so the second
        #: chance -- the type id -- is the one that asks, and it asks for a struct
        ida_typeinf.tinfo_t.get_named_type = lambda self, *args, **kwargs: False
        try:
            self.assertIsNone(self.ida_compat._tinfo_by_name("NotAStruct215"))
        finally:
            ida_typeinf.tinfo_t.is_struct, ida_typeinf.tinfo_t.get_named_type = saved

    def test_an_array_the_type_api_will_not_make(self):
        """``create_array()`` refused: the plain pointer is still the answer.

        The array is what the RTTI layout wants for a vftable member; a pointer
        to the first of them occupies the same bytes, so a database that cannot
        build the array gets the pointer rather than no member at all.
        """
        self.ida_compat.create_struct("Array215", self.members, True)
        import ida_typeinf
        target = ida_typeinf.tinfo_t(ida_typeinf.BTF_INT64)
        saved = ida_typeinf.tinfo_t.create_array
        ida_typeinf.tinfo_t.create_array = lambda self, *args, **kwargs: False
        try:
            plain = self.ida_compat._ptr_to(target)
            as_array = self.ida_compat._ptr_to(target, array=True)
            self.assertIsNotNone(as_array)
            self.assertEqual(plain.get_size(), as_array.get_size())
        finally:
            ida_typeinf.tinfo_t.create_array = saved

    def test_a_type_the_database_will_not_register(self):
        """``set_named_type()`` answering a ``terr_t`` that is not ok.

        Two shapes: the three-argument one (7.x and later) and the two-argument
        one the older databases take -- the round-160 failure one form early, in
        the other direction.  Both leave the tid unset, and the layout still
        computed, which is what the caller reads.
        """
        import ida_idaapi
        import ida_typeinf
        saved = ida_typeinf.tinfo_t.set_named_type
        ida_typeinf.tinfo_t.set_named_type = lambda self, *args, **kwargs: 1
        try:
            tid, size = self.ida_compat._create_struct_typeinf(
                "Unregistered215", self.members, True)
            self.assertEqual(ida_idaapi.BADADDR, tid)
            self.assertGreater(size, 0)

            def older(self, *args):
                if len(args) > 2:
                    raise TypeError("this IDA takes no flags")
                return 1

            ida_typeinf.tinfo_t.set_named_type = older
            tid, size = self.ida_compat._create_struct_typeinf(
                "Unregistered216", self.members, True)
            self.assertEqual(ida_idaapi.BADADDR, tid)
            self.assertGreater(size, 0)
        finally:
            ida_typeinf.tinfo_t.set_named_type = saved

    def test_the_kind_nothing_can_have_is_refused_before_the_walk(self):
        """The one line of this module no input reaches, and why it cannot.

        ``_create_struct_legacy()`` ends its member walk with an ``else: code = 0``
        for a kind it does not know -- and ``compute_layout()`` has already
        raised a ``KeyError`` for that kind before the backend is called, so no
        caller can produce the input.  It is a branch that claims to handle a
        case the module refuses one function earlier; this test is the claim's
        proof, and it is what would fail if the lookup became permissive.
        """
        with self.assertRaises(KeyError):
            self.ida_compat.compute_layout([{"name": "x", "kind": 99}], True)

    def test_the_member_types_of_a_structure_that_was_not_created(self):
        """``apply_member_types(None, ...)`` is the answer for a refused structure."""
        self.assertFalse(self.ida_compat.apply_member_types(None, self.members, True))


if __name__ == "__main__":
    unittest.main()
