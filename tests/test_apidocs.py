"""Audit of the IDAPython surface the plugin relies on.

The offline harness cannot run IDA, so a typo in an API name
(``ida_bytes.set_cmts()``) or the use of a module that IDA 9.0 removed can only
be caught by *something* that knows the API.  `tests/mock_ida` is that
something: every ``ida_xxx.name`` reference of the plugin is checked against
the mock, which models the documented IDAPython 9.5 surface.  The mock is
therefore also a declaration of which APIs the plugin is allowed to use.

The names that cannot be checked this way are listed explicitly below, with the
reason (they are legacy APIs used only behind a version/``hasattr`` guard, or
they are attributes the mock models differently).
"""

import ast
import contextlib
import io
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
PLUGIN_DIR = os.path.join(os.path.dirname(HERE), "pyclassinformer")
MOCK_DIR = os.path.join(HERE, "mock_ida")

ROOT = os.path.dirname(HERE)
for path in (MOCK_DIR, ROOT):
    # the mock must be importable for the checks below, and so must the package
    # itself: `python3 -m unittest test_apidocs` from `tests/` puts neither there
    if path not in sys.path:
        sys.path.insert(0, path)

#: modules that may be referenced but that the mock does not model at all.
#: ida_struct/ida_enum were removed in IDA 9.0 and are only imported inside a
#: try block (see ida_compat.HAS_IDA_STRUCT).
UNMODELLED_MODULES = {"ida_struct", "ida_enum"}

#: per module allow list: names the mock intentionally does not provide.
ALLOWED = {
    # the legacy structure API is only used when hasattr(idc, ...) says so;
    # idc itself is modelled, so this is normally empty
    "idc": set(),
}

#: the mock's own modules (they are not part of IDAPython)
MOCK_ONLY = {"image", "structstore", "harness", "fakepe"}


_UNSET = object()


def ida_kernwin_rows(title, rows=_UNSET):
    """Read (one argument) or write (two) the mock's rows for a chooser."""
    import ida_kernwin
    if rows is _UNSET:
        return ida_kernwin.CHOOSER_ROWS.get(title)
    if rows is None:
        ida_kernwin.CHOOSER_ROWS.pop(title, None)
    else:
        ida_kernwin.CHOOSER_ROWS[title] = rows
    return ida_kernwin.CHOOSER_ROWS.get(title)


def plugin_sources():
    for name in sorted(os.listdir(PLUGIN_DIR)):
        if name.endswith(".py"):
            path = os.path.join(PLUGIN_DIR, name)
            with open(path, encoding="utf-8") as f:
                yield name, path, f.read()


def ida_modules():
    """The IDAPython modules the mock models."""
    mods = set()
    for name in os.listdir(MOCK_DIR):
        if name.endswith(".py") and name.startswith("ida_"):
            mods.add(name[:-3])
    mods.update(("idc", "idautils"))
    return mods


def attribute_refs(source):
    """Yield (module, attribute, lineno) for every ``module.attribute``.

    Strings and comments are ignored (this is an AST walk, not a text search).
    """
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            yield node.value.id, node.attr, node.lineno


class TestApiSurface(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.modules = ida_modules()

    def test_the_mock_models_the_ida_modules(self):
        for mod in ("ida_bytes", "ida_funcs", "ida_kernwin", "ida_typeinf",
                    "ida_dirtree", "ida_xref", "ida_nalt", "ida_segment",
                    "ida_name", "ida_ida", "ida_idp", "ida_auto", "ida_loader",
                    "ida_idaapi", "idc", "idautils"):
            self.assertIn(mod, self.modules, mod)

    def test_every_referenced_api_exists(self):
        import importlib
        problems = []
        for filename, path, source in plugin_sources():
            for mod, attr, lineno in attribute_refs(source):
                if mod not in self.modules:
                    continue
                allowed = ALLOWED.get(mod, set())
                if attr in allowed:
                    continue
                module = importlib.import_module(mod)
                if not hasattr(module, attr):
                    problems.append("{}:{}: {}.{}".format(filename, lineno, mod, attr))
        self.assertEqual(problems, [], "\n".join(problems))

    def test_no_removed_module_is_used(self):
        """IDA 9.0 removed ida_struct/ida_enum: they may only be imported
        inside a ``try`` block so that the plugin still loads."""
        for filename, path, source in plugin_sources():
            tree = ast.parse(source)
            for node in ast.walk(tree):
                for name in _imported_modules(node):
                    if name not in UNMODELLED_MODULES:
                        continue
                    self.assertTrue(_in_try(tree, node),
                                    "{}:{}: {} must be imported inside a try block".format(
                                        filename, node.lineno, name))

    def test_version_guarded_modules_are_never_imported_at_top_level(self):
        """ida_xref/ida_segment/... may be imported lazily; this only makes
        sure the plugin does not hard-require a module that older IDA lacks."""
        for filename, path, source in plugin_sources():
            tree = ast.parse(source)
            for node in tree.body:  # top level only
                for name in _imported_modules(node):
                    self.assertNotIn(name, UNMODELLED_MODULES,
                                     "{}:{}: top level import of {}".format(
                                         filename, node.lineno, name))


def _imported_modules(node):
    if isinstance(node, ast.Import):
        return [alias.name.split(".")[0] for alias in node.names]
    if isinstance(node, ast.ImportFrom) and node.module:
        return [node.module.split(".")[0]]
    return []


def _in_try(tree, target):
    """True if ``target`` sits inside a ``try`` block of ``tree``."""
    parent = {}
    for node in ast.walk(tree):
        for child in ast.iter_child_nodes(node):
            parent[child] = node
    node = target
    while node in parent:
        node = parent[node]
        if isinstance(node, ast.Try):
            return True
    return False


class TestMessages(unittest.TestCase):
    """Everything the plugin prints must be recognisable in the Output window."""

    def _printed_literals(self):
        """Every ``print()`` of a literal in the package and in the entry file."""
        import ast
        sources = list(plugin_sources())
        entry = os.path.join(os.path.dirname(PLUGIN_DIR), "pyclassinformer_plugin.py")
        if os.path.isfile(entry):
            with open(entry, encoding="utf-8") as f:
                sources.append(("pyclassinformer_plugin.py", entry, f.read()))
        for _filename, path, source in sources:
            try:
                tree = ast.parse(source)
            except SyntaxError:               # pragma: no cover
                continue
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                if getattr(node.func, "id", "") != "print":
                    continue
                if not node.args:
                    continue
                first = node.args[0]
                if isinstance(first, ast.Constant) and isinstance(first.value, str):
                    yield path, first.value

    def test_every_message_carries_the_prefix(self):
        """Every line the plugin prints is findable by one search term.

        The Output window also carries the messages of other plugins and of
        the debugger, so a line of ours without the prefix is lost.
        """
        for path, text in self._printed_literals():
            self.assertTrue(text.startswith("[PyClassInformer]"), (path, text))

    def test_a_reported_error_is_called_a_warning(self):
        """``_warn`` is the one path that reports an exception."""
        import pyclassinformer.pyclassinformer as pci
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            pci._warn("something failed.", ValueError("boom"))
        text = output.getvalue()
        self.assertIn("[PyClassInformer] Warning: something failed.", text)
        self.assertIn("ValueError: boom", text)

    def test_the_default_button_is_the_one_enter_gives(self):
        """``ask_yn(deflt, prompt)``: "the default choice" (apidoc/ida_kernwin.py:202).

        The three answers are ASKBTN_YES 1, ASKBTN_NO 0 and ASKBTN_CANCEL -1
        (kernwin.hpp:8359-8361), and Esc is the cancel one (:204-205).  The model
        ignored ``deflt``, so no test could tell a question whose Enter meant Yes
        from one whose Enter meant No (round 86).
        """
        import ida_kernwin
        self.assertEqual(1, ida_kernwin.ASKBTN_YES)
        self.assertEqual(0, ida_kernwin.ASKBTN_NO)
        self.assertEqual(-1, ida_kernwin.ASKBTN_CANCEL)
        saved = ida_kernwin.ASK_YN_ANSWER["value"]
        try:
            ida_kernwin.ASK_YN_ANSWER["value"] = None          # Enter
            self.assertEqual(ida_kernwin.ASKBTN_NO, ida_kernwin.ask_yn(
                ida_kernwin.ASKBTN_NO, "a question?"))
            self.assertEqual(ida_kernwin.ASKBTN_YES, ida_kernwin.ask_yn(
                ida_kernwin.ASKBTN_YES, "a question?"))
            ida_kernwin.ASK_YN_ANSWER["value"] = ida_kernwin.ASKBTN_CANCEL
            self.assertEqual(ida_kernwin.ASKBTN_CANCEL, ida_kernwin.ask_yn(
                ida_kernwin.ASKBTN_NO, "a question?"))
        finally:
            ida_kernwin.ASK_YN_ANSWER["value"] = saved

    def test_a_file_dialog_keeps_what_it_was_asked(self):
        """Three arguments, and two of them change the dialog (ida_kernwin.py:245).

        ``for_saving`` is "Whether the file will be used for saving" (:245) and
        ``prompt`` is "The dialog title, optionally prefixed with a filter" (:247):
        a model that drops them cannot see a save dialog that opens as a read one.
        """
        import ida_kernwin
        saved = ida_kernwin.FILE_ANSWER["value"]
        ida_kernwin.FILE_ANSWER["value"] = "C:/tmp/x.json"
        try:
            self.assertEqual("C:/tmp/x.json", ida_kernwin.ask_file(
                1, "x.json", "FILTER Port files|*.json\nSave it"))
        finally:
            ida_kernwin.FILE_ANSWER["value"] = saved
        self.assertEqual((1, "x.json", "FILTER Port files|*.json\nSave it"),
                         ida_kernwin.ASKED_FILES[-1])


class TestDocumentedConstants(unittest.TestCase):
    """Constants whose value the plugin depends on must be the documented ones."""

    def test_choose_flags(self):
        import ida_kernwin
        # used in pci_chooser/mc_tree; the mock documents the 9.5 values
        for name in ("CH_MULTI", "CH_ATTRS", "CH_HAS_DIRTREE", "CH_TM_FULL_TREE",
                     "CH_NON_PERSISTED_TREE", "CH_RENAME_IS_EDIT"):
            self.assertTrue(hasattr(ida_kernwin, name), name)

    def test_the_method_classifier_requests_the_documented_tree_flag(self):
        """In 9.5 a tree comes from OnGetDirTree(), not from the flag bits.

        ``CH_HAS_DIRTREE``/``CH_TM_FULL_TREE``/``CH_NON_PERSISTED_TREE`` are
        ``OBSOLETE_*`` bits there (kernwin.hpp:3258/3261/3274, "Deprecated");
        what the wrapper looks at is the overridden callback
        (``CFEAT_GETDIRTREE``, py_kernwin_choose.hpp:302) and it adds the bit
        itself (:320).  The bits are still passed for the older IDAs, where
        they were live, and ``CH_RENAME_IS_EDIT`` is the only live bit among
        them (kernwin.hpp:3251).
        """
        import ida_kernwin
        import pyclassinformer.mc_tree as mc_tree
        self.assertEqual(mc_tree.TREE_FLAGS & ida_kernwin.CH_HAS_DIRTREE,
                         ida_kernwin.CH_HAS_DIRTREE)
        # the legacy bit is kept for older IDA versions, it must not be lost
        self.assertTrue(mc_tree.TREE_FLAGS & ida_kernwin.CH_TM_FULL_TREE)
        self.assertTrue(hasattr(mc_tree.mc_tree_t, "OnGetDirTree"))
        self.assertTrue(hasattr(mc_tree.mc_tree_t, "OnIndexToInode"))

    def test_the_tree_flags_are_the_documented_bits(self):
        """The four bits ``TREE_FLAGS`` is composed of, and no live collision."""
        import ida_kernwin
        import pyclassinformer.mc_tree as mc_tree
        obsolete = (ida_kernwin.OBSOLETE_CH_HAS_DIRTREE
                    | ida_kernwin.OBSOLETE_CH_TM_FULL_TREE
                    | ida_kernwin.OBSOLETE_CH_NON_PERSISTED_TREE)
        self.assertEqual(mc_tree.TREE_FLAGS, obsolete | ida_kernwin.CH_RENAME_IS_EDIT)
        # the live bits of kernwin.hpp:3202-3272 that the model carries; the
        # three CH_ names of the obsolete bits must not be counted as live ones
        live = 0
        for name in ("CH_MODAL", "CH_KEEP", "CH_MULTI", "CH_MULTI_EDIT",
                     "CH_NOBTNS", "CH_ATTRS", "CH_UNUSED", "CH_FORCE_DEFAULT",
                     "CH_CAN_INS", "CH_CAN_DEL", "CH_CAN_EDIT", "CH_CAN_REFRESH",
                     "CH_RENAME_IS_EDIT", "CH_HAS_DIFF", "CH_NO_SORT"):
            live |= getattr(ida_kernwin, name)
        self.assertEqual(obsolete & live, 0,
                         "an obsolete bit would be read as a live flag")

    def test_the_wrapper_adds_the_tree_flag_from_the_callback(self):
        """py_kernwin_choose.hpp:320: an overridden OnGetDirTree adds the bit.

        A chooser that asks for no tree flag at all still ends up with
        ``OBSOLETE_CH_HAS_DIRTREE``, which is why the plugin's own ``TREE_FLAGS``
        cannot be what makes the tree appear in 9.5.
        """
        import ida_kernwin

        class Bare(ida_kernwin.Choose):
            def OnGetSize(self):
                return 0

            def OnGetLine(self, n):
                return []

            def OnGetDirTree(self):
                return None

        chooser = Bare("bare", [])
        self.assertTrue(chooser.flags & ida_kernwin.OBSOLETE_CH_HAS_DIRTREE)
        # ...and the feature bits are derived from every overridden callback
        self.assertTrue(chooser.mock_features & 0x1000)      # CFEAT_GETDIRTREE
        self.assertTrue(chooser.mock_features & 0x0001)      # CFEAT_INIT (OnInit)
        self.assertFalse(chooser.mock_features & 0x2000)     # no OnIndexToInode

    def test_the_two_mandatory_callbacks_are_required(self):
        """py_kernwin_choose.hpp:289-290/327: OnGetSize and OnGetLine are it."""
        import ida_kernwin
        import pyclassinformer.mc_tree as mc_tree
        import pyclassinformer.pci_chooser as pci_chooser
        with self.assertRaises(ValueError) as caught:
            ida_kernwin.Choose("no callbacks", [])
        self.assertIn("OnGetSize", str(caught.exception))

        # ...both of them: a chooser that only implements the first is refused
        # with the name of the second
        class OnlySize(ida_kernwin.Choose):
            def OnGetSize(self):
                return 0

        with self.assertRaises(ValueError) as caught:
            OnlySize("half a chooser", [])
        self.assertIn("OnGetLine", str(caught.exception))
        for cls in (mc_tree.mc_tree_t, pci_chooser.pci_chooser_t):
            for name in ("OnGetSize", "OnGetLine"):
                self.assertTrue(callable(getattr(cls, name, None)),
                                "%s.%s" % (cls.__name__, name))

    def test_obsolete_flag_names_are_still_accepted(self):
        """_kernwin_flag() falls back to the OBSOLETE_* spelling."""
        import ida_kernwin
        import pyclassinformer.mc_tree as mc_tree
        self.assertEqual(mc_tree._kernwin_flag("CH_HAS_DIRTREE"),
                         ida_kernwin.CH_HAS_DIRTREE)
        self.assertEqual(mc_tree._kernwin_flag("NO_SUCH_FLAG", 7), 7)

    def test_chooser_row_flags(self):
        import ida_kernwin
        for name in ("GCRF_ALL", "GCRF_HEADER", "GCRF_SELECTION", "GCRF_CURRENT"):
            self.assertTrue(hasattr(ida_kernwin, name), name)

    def test_column_types_are_resolved_through_the_helper(self):
        """CHCOL_* values differ between IDA versions: always use chcol().

        One definition, in the compatibility layer, and the two choosers name it
        (round 194): the list had a copy whose docstring pointed at the tree's.
        """
        import ida_kernwin
        import pyclassinformer.ida_compat as ida_compat
        import pyclassinformer.mc_tree as mc_tree
        import pyclassinformer.pci_chooser as pci_chooser
        self.assertEqual(ida_compat.chcol("EA"), ida_kernwin.Choose.CHCOL_EA)
        self.assertEqual(ida_compat.chcol("FNAME"), ida_kernwin.Choose.CHCOL_FNAME)
        self.assertEqual(ida_compat.chcol("NO_SUCH_TYPE", 7), 7)
        self.assertEqual(mc_tree.chcol("EA"), ida_kernwin.Choose.CHCOL_EA)
        self.assertEqual(pci_chooser.chcol("FNAME"), ida_kernwin.Choose.CHCOL_FNAME)
        for filename, path, source in plugin_sources():
            # a bare "ida_kernwin.CHCOL_xxx" would freeze the value of the
            # IDA version the plugin was written on
            self.assertNotIn("ida_kernwin.CHCOL_", source,
                             "{}: use ida_kernwin.chcol() instead".format(filename))

    def test_dirtree_flags(self):
        import ida_dirtree
        self.assertEqual(ida_dirtree.DIRTREE_FUNCS, 1)
        self.assertEqual(ida_dirtree.DIRTREE_NAMES, 2)

    def test_xref_flags(self):
        import ida_xref
        self.assertTrue(hasattr(ida_xref, "XREF_DATA"))
        self.assertTrue(hasattr(ida_xref, "XREF_EXACT"))

    def test_the_constants_the_plugin_passes_are_the_documented_ones(self):
        """The mock carries the 9.5 values (see docs/ida-9.5-api-check.md)."""
        import ida_bytes
        import ida_nalt
        import ida_typeinf
        import ida_xref
        self.assertEqual(ida_xref.XREF_EXACT, 0x20)              # xref.hpp:217
        self.assertEqual(ida_xref.XREF_DATA, 0x02)               # xref.hpp:212
        self.assertEqual(ida_typeinf.TAPTR_PTR32, 0x0020)        # typeinf.hpp:582
        self.assertEqual(ida_typeinf.TAPTR_PTR64, 0x0040)        # typeinf.hpp:583
        self.assertEqual(ida_typeinf.FRB_OFFSET, 0x9)            # typeinf.hpp:5381
        self.assertEqual(ida_typeinf.FRB_STRLIT, 0xA)
        self.assertEqual(ida_typeinf.NTF_REPLACE, 0x4)           # typeinf.hpp:2340
        self.assertEqual(ida_typeinf.ETF_MAY_DESTROY, 0x4)       # typeinf.hpp:2986
        self.assertEqual(ida_typeinf.ETF_FORCENAME, 0x20)        # typeinf.hpp:2991
        self.assertEqual(ida_typeinf.STRMEM_NAME, 0x3)           # typeinf.hpp:3737
        self.assertEqual(ida_typeinf.STRMEM_OFFSET, 0x0)
        self.assertEqual(ida_typeinf.TERR_OK, 0)                 # typeinf.hpp:2394
        self.assertLess(ida_typeinf.TERR_SAVE_ERROR, 0)          # negative codes
        self.assertEqual(ida_typeinf.BT_COMPLEX, 0x0D)           # typeinf.hpp:287
        self.assertEqual(ida_typeinf.BTF_STRUCT, 0x0D)           # typeinf.hpp:421
        self.assertEqual(ida_typeinf.BTF_INT32,
                         ida_typeinf.BT_INT32 | ida_typeinf.BTMT_SIGNED)
        self.assertEqual(ida_nalt.REF_OFF16, 1)                  # nalt.hpp:1001
        self.assertEqual(ida_nalt.REF_OFF32, 2)
        self.assertEqual(ida_nalt.REF_OFF64, 9)                  # nalt.hpp:1009
        self.assertEqual(ida_nalt.REF_OFF8, 10)
        self.assertEqual(ida_nalt.REFINFO_RVAOFF, 0x0010)        # nalt.hpp:1038
        self.assertEqual(ida_nalt.REFINFO_NOBASE, 0x0080)
        self.assertEqual(ida_bytes.FF_0OFF, 0x00500000)          # py_bytes.hpp:102
        self.assertEqual(ida_bytes.FF_STRLIT, 0x50000000)        # bytes.hpp:1503
        self.assertEqual(ida_bytes.FF_DWORD, 0x20000000)
        self.assertEqual(ida_bytes.FF_QWORD, 0x30000000)
        self.assertEqual(ida_bytes.FF_DATA, 0x00000400)          # bytes.hpp:753
        self.assertFalse(hasattr(ida_bytes, "BADADDR"))          # only ida_idaapi has it

    def test_name_flags_are_the_documented_ones(self):
        """``name.hpp:56-86`` -- the SN_* bits, and the maximum length."""
        import ida_name
        self.assertEqual(ida_name.SN_CHECK, 0x00)         # "fail on a bad char"
        self.assertEqual(ida_name.SN_NOCHECK, 0x01)       # "replace them with '_'"
        self.assertEqual(ida_name.SN_PUBLIC, 0x02)
        self.assertEqual(ida_name.SN_NON_PUBLIC, 0x04)
        self.assertEqual(ida_name.SN_WEAK, 0x08)
        self.assertEqual(ida_name.SN_NON_WEAK, 0x10)
        self.assertEqual(ida_name.SN_AUTO, 0x20)
        self.assertEqual(ida_name.SN_NON_AUTO, 0x40)
        self.assertEqual(ida_name.SN_NOLIST, 0x80)
        self.assertEqual(ida_name.SN_NOWARN, 0x100)
        self.assertEqual(ida_name.SN_LOCAL, 0x200)
        self.assertEqual(ida_name.SN_IDBENC, 0x400)
        self.assertEqual(ida_name.SN_FORCE, 0x800)
        self.assertEqual(ida_name.SN_NODUMMY, 0x1000)
        self.assertEqual(ida_name.SN_DELTAIL, 0x2000)
        self.assertEqual(ida_name.SN_MULTI, 0x4000)
        self.assertEqual(ida_name.SN_MULTI_FORCE, 0x8000)
        self.assertEqual(ida_name.MAXNAMELEN, 512)        # name.hpp:26
        # the pre-9.0 numbering the mock used to carry; a name flag that is
        # not in the SDK must not come back
        self.assertFalse(hasattr(ida_name, "SN_NON_PERSISTENT"))
        self.assertFalse(hasattr(ida_name, "SN_AUTO_OK"))

    def test_function_flag_constants_are_the_documented_ones(self):
        """``funcs.hpp:112-153`` -- the flags the plugin reads and writes."""
        import ida_funcs
        self.assertEqual(ida_funcs.FUNC_LIB, 0x4)         # funcs.hpp:114
        self.assertEqual(ida_funcs.FUNC_THUNK, 0x80)      # :122
        self.assertEqual(ida_funcs.FUNC_TAIL, 0x8000)     # :141
        # the mock used to call 0x8000 FUNC_LUMINA; in 9.5 that bit is FUNC_TAIL
        # and FUNC_LUMINA is 0x10000 (get_func_colors.py compares both)
        self.assertEqual(ida_funcs.FUNC_LUMINA, 0x10000)  # :144
        self.assertEqual(ida_funcs.FUNC_STATICDEF, 0x8)   # :116
        # 9.5's name is FUNC_STATICDEF; FUNC_STATIC is not in the SDK
        self.assertFalse(hasattr(ida_funcs, "FUNC_STATIC"))

    def test_set_cmt_answers_whether_it_wrote(self):
        """``bytes.hpp:2277-2285`` -- the answer is "``\\return`` success".

        Its ``comm`` parameter may be null -- "nullptr: do nothing (return 0)",
        see ``comm`` in bytes.hpp:2279 -- which Python spells ``None``.  The model used to answer ``True`` from every
        call, so a caller that dropped the answer looked like one that read it
        (round 87).
        """
        import ida_bytes
        import image
        ea = 0x140005000
        before = len(ida_bytes.REFUSED_COMMENTS)
        self.assertFalse(ida_bytes.set_cmt(ea, None, True))
        self.assertEqual(len(ida_bytes.REFUSED_COMMENTS), before + 1)
        self.assertEqual(ida_bytes.REFUSED_COMMENTS[-1], (ea, None, True))
        self.assertFalse(image.IMAGE.get_cmt(ea, True))
        self.assertTrue(ida_bytes.set_cmt(ea, "a note", True))
        self.assertEqual(image.IMAGE.get_cmt(ea, True), "a note")

    def test_a_valid_name_is_asked_of_the_database(self):
        """``name.hpp:233`` ``is_ident()`` -- the port's gate before it writes."""
        import ida_name
        self.assertTrue(ida_name.is_ident("Dog::speak"))
        self.assertTrue(ida_name.is_ident("?speak@Dog@@UEAAXXZ"))
        self.assertFalse(ida_name.is_ident("Dog::speak(int)"))
        self.assertFalse(ida_name.is_ident("Dog travel"))

    def test_function_flags_are_written_through_the_address_api(self):
        """``funcs.hpp:884/917``; ``update_func`` is deprecated (funcs.hpp:413)."""
        import ida_funcs
        self.assertTrue(hasattr(ida_funcs, "get_func_flags"))
        self.assertTrue(hasattr(ida_funcs, "set_func_flags"))
        for filename, path, source in plugin_sources():
            self.assertNotIn("ida_funcs.update_func", source,
                             "{}: use ida_funcs.set_func_flags()".format(filename))
            self.assertNotIn(".flags |=", source,
                             "{}: use ida_funcs.set_func_flags()".format(filename))

    def test_chooser_flags_are_the_documented_bits(self):
        """``kernwin.hpp:3202-3274`` -- the numbers, not just the names.

        The plugin only ever passes these by name, so a wrong number cannot
        break it today; it can however make the model agree with a mistake, so
        the values are pinned like ``SN_*`` and ``FUNC_*`` are.
        """
        import ida_kernwin
        for name, value in (("CH_MODAL", 0x1), ("CH_KEEP", 0x2), ("CH_MULTI", 0x4),
                            ("CH_ATTRS", 0x20), ("CH_CAN_INS", 0x100),
                            ("CH_RENAME_IS_EDIT", 0x00040000),
                            ("CH_NO_SORT", 0x20000000)):
            self.assertEqual(getattr(ida_kernwin, name), value, name)
            self.assertEqual(getattr(ida_kernwin.Choose, name, value), value, name)

    def test_the_dirtree_bits_keep_their_historical_names(self):
        """``kernwin.hpp:3258-3274`` calls them obsolete, Python re-exports them.

        ``pywraps/py_kernwin_choose.py:443-451`` maps ``CH_HAS_DIRTREE`` and
        friends back onto the ``OBSOLETE_`` bits, which is the only way the
        plugin can reach them; ``mc_tree._kernwin_flag()`` reads both names.
        """
        import ida_kernwin
        self.assertEqual(ida_kernwin.OBSOLETE_CH_HAS_DIRTREE, 0x02000000)
        self.assertEqual(ida_kernwin.OBSOLETE_CH_TM_FULL_TREE, 0x08000000)
        self.assertEqual(ida_kernwin.OBSOLETE_CH_NON_PERSISTED_TREE, 0x80000000)
        self.assertEqual(ida_kernwin.CH_HAS_DIRTREE,
                         ida_kernwin.OBSOLETE_CH_HAS_DIRTREE)
        self.assertEqual(ida_kernwin.CH_TM_FULL_TREE,
                         ida_kernwin.OBSOLETE_CH_TM_FULL_TREE)
        self.assertEqual(ida_kernwin.CH_NON_PERSISTED_TREE,
                         ida_kernwin.OBSOLETE_CH_NON_PERSISTED_TREE)

    def test_chooser_row_and_column_flags(self):
        """``kernwin.hpp:3287-3318`` (columns) and ``:3400-3412`` (rows)."""
        import ida_kernwin
        high = 0x8000000000000000
        self.assertEqual(ida_kernwin.GCRF_HEADER, high | 0)
        self.assertEqual(ida_kernwin.GCRF_SELECTION, high | 1)
        self.assertEqual(ida_kernwin.GCRF_CURRENT, high | 2)
        self.assertEqual(ida_kernwin.GCRF_ALL, high | 3)
        for name, value in (("CHCOL_PLAIN", 0x0), ("CHCOL_HEX", 0x00020000),
                            ("CHCOL_DEC", 0x00030000), ("CHCOL_EA", 0x00040000),
                            ("CHCOL_FNAME", 0x00050000),
                            ("CHCOL_DEFHIDDEN", 0x00100000)):
            self.assertEqual(getattr(ida_kernwin, name), value, name)
        self.assertEqual(ida_kernwin.CHCOL_FORMAT, 0x000F0000)
        # the column *types* share one field; DEFHIDDEN is a separate bit on top
        for name in ("CHCOL_HEX", "CHCOL_DEC", "CHCOL_EA", "CHCOL_FNAME"):
            value = getattr(ida_kernwin, name)
            self.assertEqual(value & ~ida_kernwin.CHCOL_FORMAT, 0, name)
        self.assertEqual(ida_kernwin.CHCOL_DEFHIDDEN & ida_kernwin.CHCOL_FORMAT, 0)

    def test_docking_and_menu_flags(self):
        """``kernwin.hpp:220-235`` (docking) and ``:137-142`` (menus)."""
        import ida_kernwin
        self.assertEqual(ida_kernwin.DP_INSIDE, 0x10)
        self.assertEqual(ida_kernwin.DP_TAB, 0x40)
        self.assertEqual(ida_kernwin.DP_FLOATING, 0x80)
        self.assertEqual(ida_kernwin.SETMENU_POSMASK, 0x3)
        self.assertEqual(ida_kernwin.SETMENU_APP, 0x1)
        self.assertEqual(ida_kernwin.SETMENU_FIRST, 0x2)
        self.assertEqual(ida_kernwin.AST_ENABLE_ALWAYS, 0)
        self.assertEqual(ida_kernwin.AST_ENABLE, 3)     # after the FOR_* states
        self.assertEqual(ida_kernwin.AST_DISABLE, 7)
        self.assertEqual(ida_kernwin.BWN_DISASM, 27)    # not 1, that is BWN_IMPORTS

    def test_the_model_does_not_invent_sdk_names(self):
        """A name that looks like SDK API has to be API the SDK really has.

        ``VNT_DEMANGLED`` and ``NTF_MAKE_UNIQUE``/``NTF_NO_DUP`` were invented
        by the mock and are in neither header; ``Form.EXECUTE_RESULT`` too --
        ``Execute()`` just answers 1 for OK and 0 for cancel
        (``pywraps/py_kernwin_askform.py:1228-1240``), so the mock's knob is
        named ``MOCK_*`` instead.
        """
        import ida_kernwin
        import ida_name
        import ida_search
        import ida_typeinf
        # name.hpp:147-154 -- an identifier is UCDR_NAME|UCDR_MANGLED, not 0x1
        self.assertEqual(ida_name.VNT_IDENT, ida_name.UCDR_NAME | ida_name.UCDR_MANGLED)
        self.assertEqual(ida_name.VNT_IDENT, 0x06)
        self.assertFalse(hasattr(ida_name, "VNT_DEMANGLED"))
        for name in ("NTF_MAKE_UNIQUE", "NTF_NO_DUP"):
            self.assertFalse(hasattr(ida_typeinf, name), name)
        self.assertFalse(hasattr(ida_kernwin.Form, "EXECUTE_RESULT"))
        self.assertEqual(ida_kernwin.Form.MOCK_EXECUTE_RESULT, 0)
        # round 63: the rest of what the mock had invented
        self.assertFalse(hasattr(ida_typeinf, "BT_UNION"))            # BTF_UNION is
        self.assertFalse(hasattr(ida_search, "SEARCH_UNICODE"))       # 0x08 is REGEX
        self.assertFalse(hasattr(ida_kernwin, "row_attrs_t"))         # chooser_item_attrs_t
        self.assertFalse(hasattr(ida_kernwin.Choose, "GetSelectedItems"))
        self.assertFalse(hasattr(ida_name, "is_valid_name"))          # validate_name()

    def test_validate_name_is_the_documented_python_wrapper(self):
        """``name.hpp:167`` + ``pywraps/py_name.hpp:48-56``.

        The wrapper returns the *validated* name, or ``None`` when the name is
        not acceptable; ``SN_NOCHECK`` (the C default) replaces the characters
        ``ida.cfg`` rejects with ``_``.  The model used to have an invented
        ``is_valid_name()`` predicate instead.
        """
        import ida_name
        self.assertEqual(ida_name.validate_name("Dog::speak", ida_name.VNT_IDENT),
                         "Dog::speak")
        self.assertEqual(ida_name.validate_name("Dog speak", ida_name.VNT_IDENT),
                         "Dog_speak")                       # SN_NOCHECK by default
        self.assertIsNone(ida_name.validate_name("Dog speak", ida_name.VNT_IDENT,
                                                 ida_name.SN_CHECK))
        self.assertIsNone(ida_name.validate_name(None, ida_name.VNT_IDENT))

    def test_set_name_models_the_documented_flags(self):
        """``name.hpp:51`` and the flags -- rename, ``SN_CHECK``, ``SN_FORCE``.

        The model used to read ``SN_FORCE`` as "overwrite the name at this
        address", which no flag means, and it never gave a duplicate the
        numerical suffix the header promises.  The plugin passed
        ``SN_NOCHECK | SN_FORCE`` at three call sites, so neither flag was ever
        exercised as IDA would: a port of ``Dog::speak`` into a database that
        already held that name stored ``Dog::speak_1`` and counted it renamed
        (round 80).
        """
        import harness
        harness.reset_modules()
        import ida_name
        # the name at this address is replaced: renaming needs no flag, and
        # writing the same name again is not a duplicate either
        self.assertTrue(ida_name.set_name(0x1000, "one"))
        self.assertTrue(ida_name.set_name(0x1000, "two"))
        self.assertEqual(ida_name.get_name(0x1000), "two")
        self.assertTrue(ida_name.set_name(0x1000, "two"))
        # SN_CHECK ("fail if the name contains invalid characters", name.hpp:56)
        # writes nothing; SN_NOCHECK (":57") replaces the character with '_'
        self.assertFalse(ida_name.set_name(0x3000, "Dog speak", ida_name.SN_CHECK))
        self.assertNotEqual(ida_name.get_name(0x3000), "Dog speak")
        self.assertTrue(ida_name.set_name(0x3000, "Dog speak", ida_name.SN_NOCHECK))
        self.assertEqual(ida_name.get_name(0x3000), "Dog_speak")
        # a name another address holds is a failure without SN_FORCE ...
        self.assertTrue(ida_name.set_name(0x4000, "Dog::speak"))
        self.assertFalse(ida_name.set_name(0x5000, "Dog::speak"))
        self.assertNotEqual(ida_name.get_name(0x5000), "Dog::speak")
        # ... and the documented variation with it (":81", "_123")
        self.assertTrue(ida_name.set_name(0x5000, "Dog::speak", ida_name.SN_FORCE))
        self.assertEqual(ida_name.get_name(0x5000), "Dog::speak_1")
        # "" deletes the name, None does nothing (":40-42")
        self.assertTrue(ida_name.set_name(0x4000, ""))
        self.assertNotEqual(ida_name.get_name(0x4000), "Dog::speak")
        self.assertFalse(ida_name.set_name(0x6000, None))
        # a name is at most MAXNAMELEN characters *with the trailing zero*
        # (name.hpp:26): 511 characters fit, 512 do not, and the model used to
        # store any length at all (round 82)
        self.assertTrue(ida_name.set_name(0x7000, "n" * 511))
        self.assertEqual(ida_name.get_name(0x7000), "n" * 511)
        self.assertFalse(ida_name.set_name(0x8000, "n" * 512))
        self.assertNotEqual(ida_name.get_name(0x8000), "n" * 512)

    def test_no_function_has_no_name(self):
        """``funcs.hpp:516`` -- the C function answers with the *length* of the name.

        So "there is no function at this address" is a length of zero, and the
        model answered ``None`` -- a shape no header promises, and the one the
        plugin's four ``is None`` guards had been written against (round 85).
        """
        import ida_funcs
        self.assertEqual("", ida_funcs.get_func_name(0xB000))
        self.assertTrue(ida_funcs.add_func(0xB000, 0xB020))
        self.assertTrue(ida_funcs.get_func_name(0xB000))
        # any address in the chunk gives the same name, which is what "any
        # address in the function" (funcs.hpp:516) says
        self.assertEqual(ida_funcs.get_func_name(0xB000),
                         ida_funcs.get_func_name(0xB018))

    def test_the_two_addresses_a_function_has(self):
        """``set_func_flags()`` wants the chunk's start (funcs.hpp:913), a tail
        byte takes no name (name.hpp:39), and ``get_func_flags()`` is the one
        call that accepts "any address in a function chunk" (funcs.hpp:881).

        A vftable slot that points into the middle of a function is the case
        where the three answers are not the same address; the model accepted
        flags and names anywhere, so no test could tell (round 84).
        """
        import ida_funcs
        import ida_name
        self.assertTrue(ida_funcs.add_func(0xA000, 0xA040))
        # flags: the start is the address, the tail byte is not
        self.assertTrue(ida_funcs.set_func_flags(0xA000, ida_funcs.FUNC_LIB))
        self.assertFalse(ida_funcs.set_func_flags(0xA010, 0))
        self.assertTrue(ida_funcs.get_func_flags(0xA010) & ida_funcs.FUNC_LIB)
        self.assertEqual(ida_funcs.get_func_flags(0xA000),
                         ida_funcs.get_func_flags(0xA010))
        # a name: at the start yes, on a tail byte no
        self.assertFalse(ida_name.set_name(0xA010, "Tail::method"))
        self.assertTrue(ida_name.set_name(0xA000, "Tail::method"))
        self.assertEqual(ida_name.get_name(0xA000), "Tail::method")
        self.assertNotEqual(ida_name.get_name(0xA010), "Tail::method")

    def test_the_three_kinds_of_name_are_flags(self):
        """``bytes.hpp:927/933/943`` -- dummy, auto and user names differ.

        The model kept a name as a string and nothing else, so no test could tell
        an analyst's ``sub_parse_header`` from IDA's ``sub_140001000``: IDA keeps
        that apart in the item flags, and the model has to as well (round 83).
        """
        import ida_bytes
        import ida_name
        import image
        flags = ida_bytes.get_full_flags
        # a name the analysis made, with a special prefix
        image.IMAGE.set_name(0x9000, "sub_9000", "dummy")
        self.assertTrue(ida_bytes.has_dummy_name(flags(0x9000)))
        self.assertFalse(ida_bytes.has_auto_name(flags(0x9000)))
        self.assertFalse(ida_bytes.has_user_name(flags(0x9000)))
        # a name somebody (or a script) gave
        self.assertTrue(ida_name.set_name(0x9000, "User::name"))
        self.assertTrue(ida_bytes.has_user_name(flags(0x9000)))
        self.assertFalse(ida_bytes.has_dummy_name(flags(0x9000)))
        self.assertFalse(ida_bytes.has_auto_name(flags(0x9000)))
        # SN_AUTO (0x20): "make name autogenerated", with no special prefix
        self.assertTrue(ida_name.set_name(0x9000, "made_by_ida",
                                          ida_name.SN_AUTO))
        self.assertTrue(ida_bytes.has_auto_name(flags(0x9000)))
        self.assertFalse(ida_bytes.has_user_name(flags(0x9000)))
        # ... and SN_NON_AUTO (0x40) puts it back
        self.assertTrue(ida_name.set_name(0x9000, "mine_again",
                                          ida_name.SN_NON_AUTO))
        self.assertTrue(ida_bytes.has_user_name(flags(0x9000)))

    def test_the_search_flags_are_the_documented_bits(self):
        """``search.hpp:20-32`` -- ``SEARCH_IDENT`` is ``0x080``, not ``0x010``."""
        import ida_search
        for name, value in (("SEARCH_UP", 0x000), ("SEARCH_DOWN", 0x001),
                            ("SEARCH_NEXT", 0x002), ("SEARCH_CASE", 0x004),
                            ("SEARCH_REGEX", 0x008), ("SEARCH_NOBRK", 0x010),
                            ("SEARCH_NOSHOW", 0x020), ("SEARCH_IDENT", 0x080),
                            ("SEARCH_BRK", 0x100)):
            self.assertEqual(getattr(ida_search, name), value, name)

    def test_add_func_uses_the_end_it_is_given(self):
        """``funcs.hpp:1789`` -- an explicit ``ea2`` is the function's end.

        The model ignored the second argument and always made a 16 byte
        function, so a test could not build a function longer than that.
        """
        import ida_funcs
        ida_funcs.add_func(0x9000, 0x9040)
        try:
            func = ida_funcs.get_func(0x9030)
            self.assertIsNotNone(func)
            self.assertEqual(0x9000, func.start_ea)
            self.assertEqual(0x9040, func.end_ea)
            self.assertEqual(0x9000, ida_funcs.get_func_start(0x9030))
            # BADADDR asks the kernel to find the bounds; the model's stand-in
            # is a 16 byte function
            ida_funcs.add_func(0x9100)
            self.assertEqual(0x9110, ida_funcs.get_func(0x9100).end_ea)
        finally:
            ida_funcs.del_func(0x9000)
            ida_funcs.del_func(0x9100)

    def test_create_array_uses_the_element_count(self):
        """``typeinf.hpp:4003`` -- ``create_array(tif, nelems=0, base=0)``.

        ``nelems`` is the element count, and it is the only thing that gives an
        array type its size (:5981-5982).  The model zeroed the size whatever
        it was given (§4.30).
        """
        import ida_typeinf
        elem = ida_typeinf.tinfo_t("int")            # 4 bytes
        self.assertEqual(4, elem.get_size())

        three = ida_typeinf.tinfo_t()
        self.assertTrue(three.create_array(elem, 3))
        self.assertEqual(12, three.get_size())

        unknown = ida_typeinf.tinfo_t()
        self.assertTrue(unknown.create_array(elem))   # nelems defaults to 0
        self.assertEqual(0, unknown.get_size())

    def test_rename_type_uses_the_new_name(self):
        """``typeinf.hpp:3453`` -- ``rename_type(name, ntf_flags=0)`` -> ``TERR_*``.

        The model answered ``True`` and dropped the name (§4.30).
        """
        import ida_typeinf
        import structstore
        structstore.reset()
        structstore.new_struct("RTTI_Array")
        tif = ida_typeinf.tinfo_t()
        self.assertTrue(tif.get_named_type(None, "RTTI_Array"))
        try:
            self.assertEqual(ida_typeinf.TERR_OK, tif.rename_type("RTTI_Vector"))
            self.assertIsNone(structstore.get_by_name("RTTI_Array"))
            self.assertIsNotNone(structstore.get_by_name("RTTI_Vector"))
            self.assertEqual(tif.get_tid(), structstore.get_tid("RTTI_Vector"))
            self.assertEqual(ida_typeinf.TERR_BAD_NAME, tif.rename_type(""))
        finally:
            structstore.delete_struct("RTTI_Vector")

    def test_the_item_walk_stops_at_the_bounds_it_is_given(self):
        """``bytes.hpp:116/162/170`` -- ``maxea`` is excluded, ``minea`` included.

        The model walked past both (§4.30), which would let a test rely on a
        scan that stops nowhere.
        """
        import ida_bytes
        import image
        for ea in (0x7000, 0x7100, 0x7200):
            image.IMAGE.define(ea, image.KIND_DATA, 1)
        try:
            self.assertEqual(0x7100, ida_bytes.next_head(0x7000))
            self.assertEqual(image.BADADDR, ida_bytes.next_head(0x7000, 0x7100))
            self.assertEqual([], [x for x in [ida_bytes.next_head(0x7000, 0x7100)]
                                  if x != image.BADADDR])
            self.assertEqual(0x7100, ida_bytes.prev_head(0x7200))
            # minea is *included* (:162), so 0x7100 is an answer, 0x7101 is not
            self.assertEqual(0x7100, ida_bytes.prev_head(0x7200, 0x7100))
            self.assertEqual(image.BADADDR, ida_bytes.prev_head(0x7200, 0x7101))
            self.assertEqual(
                image.BADADDR,
                ida_bytes.next_that(0x7000, 0x7100, ida_bytes.is_data))
            self.assertEqual(
                0x7100, ida_bytes.next_that(0x7000, 0x7200, ida_bytes.is_data))
        finally:
            image.IMAGE.clear_items(0x7000, 0x300)

    def test_the_idc_wrappers_have_the_documented_signatures(self):
        """``plugins/idapython/python/idc.py`` -- the wrapper's own arity.

        ``add_struc`` has three required arguments (idc.py:4130) and
        ``add_struc_member`` six plus three defaults (idc.py:4184).  The model made
        them optional, so a call that IDA would refuse passed here (§4.31).
        """
        import inspect
        import idc

        def required(func):
            params = list(inspect.signature(func).parameters.values())
            return sum(1 for p in params
                       if p.default is p.empty and p.kind in (p.POSITIONAL_ONLY,
                                                             p.POSITIONAL_OR_KEYWORD))

        self.assertEqual(3, required(idc.add_struc))
        self.assertEqual(list(inspect.signature(idc.add_struc).parameters),
                         ["index", "name", "is_union"])
        self.assertEqual(6, required(idc.add_struc_member))
        self.assertEqual(
            ["sid", "name", "offset", "flag", "typeid", "nbytes",
             "target", "tdelta", "reftype"],
            list(inspect.signature(idc.add_struc_member).parameters))
        self.assertEqual(["tid"], list(inspect.signature(idc.get_struc_size).parameters))
        self.assertEqual(["tid"], list(inspect.signature(idc.get_struc_name).parameters))

    def test_get_chooser_rows_what_is_a_flag_or_a_row_index(self):
        """``kernwin.hpp:7458`` -- ``what`` is "either one of the GCRF_ flags, or
        a row index"; ``GCRF_HIGH_BIT`` (:3402) is what tells them apart.

        The model ignored the parameter, so "give me row 0" (the plugin's probe
        for "does this chooser have rows?") and ``GCRF_ALL`` looked identical
        and the plugin's two-call idiom was untestable.
        """
        import ida_kernwin
        saved = ida_kernwin_rows("Functions")
        ida_kernwin_rows("Functions", [
            (["WinMain", "00001000", ".text", "8"],  0x11),
            (["main",    "00002000", ".text", "16"], 0x22),
        ])
        try:
            probe = ida_kernwin.chooser_row_info_vec_t()
            self.assertTrue(ida_kernwin.get_chooser_rows(probe, "Functions", 0))
            self.assertEqual(probe.size(), 1)              # row index 0, not a flag
            self.assertEqual([r.attrs.color for r in probe], [0x11])

            every = ida_kernwin.chooser_row_info_vec_t()
            ida_kernwin.get_chooser_rows(every, "Functions", ida_kernwin.GCRF_ALL)
            self.assertEqual([r.attrs.color for r in every], [0x11, 0x22])

            header = ida_kernwin.chooser_row_info_vec_t()
            ida_kernwin.get_chooser_rows(header, "Functions", ida_kernwin.GCRF_HEADER)
            self.assertEqual(header.size(), 0)

            # a keyword caller uses the documented name, not `flags`
            again = ida_kernwin.chooser_row_info_vec_t()
            ida_kernwin.get_chooser_rows(again, "Functions", what=ida_kernwin.GCRF_ALL)
            self.assertEqual(again.size(), 2)

            # the plugin's probe on a chooser that has no rows answers "no rows"
            empty = ida_kernwin.chooser_row_info_vec_t()
            ida_kernwin_rows("Functions", None)
            ida_kernwin.get_chooser_rows(empty, "Functions", 0)
            self.assertEqual(empty.size(), 0)
        finally:
            ida_kernwin_rows("Functions", saved)

    def test_the_plugin_probe_and_the_full_read_are_different_calls(self):
        """The two-call idiom of ``get_chooser_data()``, end to end."""
        import pyclassinformer.get_func_colors as colors
        saved = ida_kernwin_rows("Functions")
        ida_kernwin_rows("Functions", [
            (["WinMain", "00001000", ".text", "8"],  0x33),
            (["main",    "00002000", ".text", "16"], 0x44),
        ])
        try:
            cri = colors.get_chooser_data("Functions")
            self.assertIsNotNone(cri)
            self.assertEqual(cri.size(), 2)         # GCRF_ALL, not just row 0
        finally:
            ida_kernwin_rows("Functions", saved)

    def test_the_chooser_attrs_are_the_documented_struct(self):
        """``kernwin.hpp:3352-3367`` -- ``chooser_item_attrs_t``, not a row type."""
        import ida_kernwin
        attrs = ida_kernwin.chooser_item_attrs_t(0xff0000)
        self.assertEqual(attrs.color, 0xff0000)
        self.assertEqual(attrs.flags, 0)
        self.assertEqual(attrs.cb, 12)          # sizeof(chooser_item_attrs_t)
        row = ida_kernwin.chooser_row_info_t(["0x1000", "Dog::speak"], 0x00ff00)
        self.assertIsInstance(row.attrs, ida_kernwin.chooser_item_attrs_t)
        self.assertEqual(row.attrs.color, 0x00ff00)

    def test_processor_ids_and_dirtrees(self):
        """``idp.hpp:459-474`` and ``dirtree.hpp:677-689``."""
        import ida_dirtree
        import ida_idp
        self.assertEqual(ida_idp.PLFM_386, 0)
        self.assertEqual(ida_idp.PLFM_MIPS, 12)
        self.assertEqual(ida_idp.PLFM_ARM, 13)          # 9 is PLFM_6800
        self.assertEqual(ida_idp.PLFM_PPC, 15)
        self.assertEqual(ida_dirtree.DIRTREE_LOCAL_TYPES, 0)
        self.assertEqual(ida_dirtree.DIRTREE_FUNCS, 1)
        self.assertEqual(ida_dirtree.DIRTREE_NAMES, 2)
        self.assertEqual(ida_dirtree.BADIDX, 0xFFFFFFFFFFFFFFFF)   # uval_t(-1)

    def test_the_plugin_flags_are_the_documented_bits(self):
        """``loader.hpp:604-624`` and the Python layer ``py_idaapi.py:335-342``.

        The first version of the mock invented ``PLUGIN_MULTI = 0x1``,
        ``PLUGIN_FIX = 0x4`` and ``PLUGIN_PROC = 0x8``; the SDK has
        ``0x100``/``0x80``/``0x40`` (the block runs ``0x0001`` … ``0x0100``).
        Nothing in the plugin would have noticed -- it only compares
        ``PLUGIN_MULTI`` against ``PLUGIN_DRAW`` -- which is exactly why the
        model is checked against the header instead of against the plugin.
        """
        import ida_idaapi
        for name, value in (("PLUGIN_MOD", 0x001), ("PLUGIN_DRAW", 0x002),
                            ("PLUGIN_SEG", 0x004), ("PLUGIN_UNL", 0x008),
                            ("PLUGIN_HIDE", 0x010), ("PLUGIN_DBG", 0x020),
                            ("PLUGIN_PROC", 0x040), ("PLUGIN_FIX", 0x080),
                            ("PLUGIN_MULTI", 0x100)):
            self.assertEqual(getattr(ida_idaapi, name), value, name)

    def test_the_plugin_asks_for_the_multi_instance_flag(self):
        """``plugin_t::flags`` and ``plugmod_t *`` (``loader.hpp:624``, ``:632``).

        ``PLUGIN_MULTI`` means the plugin exports a ``plugmod_t``; the entry
        point falls back to ``PLUGIN_DRAW`` for IDA 7.4 and earlier, where the
        flag does not exist.  With the old model (``PLUGIN_MULTI = 0x1``) this
        still worked, so it is asserted separately from the bit values.
        """
        import ida_idaapi
        import pyclassinformer_plugin as plugin
        self.assertGreaterEqual(ida_idaapi.PLUGIN_MULTI, 0x100)
        instance = plugin.PLUGIN_ENTRY()
        self.assertEqual(instance.flags, ida_idaapi.PLUGIN_MULTI)
        self.assertTrue(plugin.g_plugmod_flag)      # PLUGIN_MULTI and a plugmod

    def test_an_ida_74_gets_the_draw_flag_and_a_plain_object(self):
        """The two fallbacks the entry point keeps for IDA 7.4 (round 208).

        ``PLUGIN_MULTI`` and ``plugmod_t`` came with the 7.5 API
        (``loader.hpp:624``, ``:632``), and ``pyclassinformer_plugin.py`` still
        supports the 7.4 the README names ("IDA Pro 7.4 or later"): without the
        two names it asks for ``PLUGIN_DRAW`` and derives its plugin class from
        ``object``.  These were the last two ``except`` bodies no run entered --
        the model is a 9.5 and has both names -- so the file is reloaded with
        them taken away from the model, asserted, and loaded again with them
        back (a reload is what IDA's own ``require()`` does; round 89).  The two
        lines are in the coverage of the suite because the reload is of the real
        module, not of a copy under another name.
        """
        import importlib
        import harness
        import ida_idaapi
        import pyclassinformer_plugin as plugin
        absent = object()
        saved = {name: getattr(ida_idaapi, name, absent)
                 for name in ("PLUGIN_MULTI", "plugmod_t")}
        self.assertIsNot(absent, saved["PLUGIN_MULTI"],
                         "the model no longer has PLUGIN_MULTI to take away")
        self.assertIsNot(absent, saved["plugmod_t"],
                         "the model no longer has plugmod_t to take away")
        undo = harness.pin_modules()      # require() would reload the package
        for name in saved:
            delattr(ida_idaapi, name)
        try:
            importlib.reload(plugin)
            self.assertEqual(ida_idaapi.PLUGIN_DRAW, plugin.g_flags)
            self.assertIs(object, plugin.g_obj)
            self.assertFalse(plugin.g_plugmod_flag)   # the 7.4 branch of init()
        finally:
            for name, value in saved.items():
                setattr(ida_idaapi, name, value)
            undo()
            importlib.reload(plugin)                  # the 9.5 the rest reads
        self.assertEqual(ida_idaapi.PLUGIN_MULTI, plugin.g_flags)

    def test_the_basic_type_codes_are_the_documented_ones(self):
        """``typeinf.hpp:152-170``, ``:287``, ``:310-314`` and ``:393-421``.

        ``BT_INT`` is ``7`` and ``BTF_INT`` is ``BT_INT | BTMT_UNKSIGN``, i.e.
        ``0x07`` -- the mock had ``BTF_INT = BT_INT32 | BTMT_SIGNED`` (``0x14``),
        which is ``BTF_INT32`` in the header and only stayed unnoticed because
        nothing creates an ``int`` tinfo through the model.
        """
        import ida_typeinf
        for name, value in (("BT_UNK", 0x00), ("BT_VOID", 0x01), ("BT_INT8", 0x02),
                            ("BT_INT16", 0x03), ("BT_INT32", 0x04),
                            ("BT_INT64", 0x05), ("BT_INT128", 0x06),
                            ("BT_INT", 0x07), ("BT_COMPLEX", 0x0D),
                            ("BTMT_UNKSIGN", 0x00), ("BTMT_SIGNED", 0x10),
                            ("BTMT_STRUCT", 0x00), ("BTMT_UNION", 0x10),
                            ("BTMT_ENUM", 0x20), ("BTMT_TYPEDEF", 0x30)):
            self.assertEqual(getattr(ida_typeinf, name), value, name)
        self.assertEqual(ida_typeinf.BTF_INT, 0x07)
        self.assertEqual(ida_typeinf.BTF_INT8, ida_typeinf.BT_INT8 | ida_typeinf.BTMT_SIGNED)
        self.assertNotEqual(ida_typeinf.BTF_INT, ida_typeinf.BTF_INT32)
        self.assertEqual(ida_typeinf.BTF_STRUCT, 0x0D)
        self.assertEqual(ida_typeinf.BTF_UNION, 0x1D)
        self.assertEqual(ida_typeinf.BTF_ENUM, 0x2D)
        self.assertEqual(ida_typeinf.BTF_TYPEDEF, 0x3D)
        self.assertFalse(hasattr(ida_typeinf, "BT_STRUCT"))   # BT_COMPLEX is the name

    def test_the_model_is_as_strict_as_the_documented_signatures(self):
        """The model must not accept a call IDA rejects, or reject one it takes.

        Every case below is a documented Python signature from the 9.5
        ``apidoc/``; the model had drifted from each of them (round 67).  A
        model that is more permissive than IDA is the more dangerous direction:
        the plugin can pass its tests and fail in the kernel.
        """
        import ida_bytes
        import ida_kernwin
        import ida_typeinf

        # ask_file(for_saving, defval, prompt) -- three *required* arguments
        # (apidoc/ida_kernwin.py); the model had one and three optional ones.
        self.assertRaises(TypeError, ida_kernwin.ask_file, True)
        self.assertRaises(TypeError, ida_kernwin.ask_file, True, "name.json")
        self.assertIsNone(ida_kernwin.ask_file(
            True, "name.json",
            "FILTER Port files|*.json\nSave the RTTI names for another database"))

        # set_dock_pos(src_ctrl, dest_ctrl, orient, left, top, right, bottom)
        # -- kernwin.hpp:5495.  The model had invented size/x/y.
        ida_kernwin.DOCK_CALLS.clear()
        self.assertTrue(ida_kernwin.set_dock_pos("t", None, ida_kernwin.DP_TAB))
        self.assertTrue(ida_kernwin.set_dock_pos(
            src_ctrl="t", dest_ctrl="Functions", orient=ida_kernwin.DP_INSIDE, left=10))
        self.assertEqual(len(ida_kernwin.DOCK_CALLS), 2)
        self.assertRaises(TypeError, lambda: ida_kernwin.set_dock_pos("t", None, 0x40, size=1))

        # get_bytes(ea, size, gmb_flags=GMB_READALL) -- bytes.hpp:707
        import harness
        import ida_nalt
        import image as mock_image
        _img, expected = harness.build(harness.SI_CLASSES, x64=True)
        ea = mock_image.IMAGE.segments[0].start_ea
        self.assertEqual(ida_bytes.GMB_READALL, 0x01)
        self.assertIsNotNone(ida_bytes.get_bytes(ea, 4, ida_bytes.GMB_READALL))
        self.assertRaises(TypeError, ida_bytes.get_bytes, ea, 4, 0x01, 0)

        # get_strlit_contents(ea, len, type, flags=0) -- the names matter for a
        # keyword caller, and there is a fourth positional in the SDK.
        info = list(expected["vftables"].values())[0]
        name = ida_bytes.get_strlit_contents(info["td"] + 16, len=-1,
                                             type=ida_nalt.STRTYPE_C, flags=0)
        self.assertTrue(name.startswith(b".?AV"), name)

        # msg()/warning() document their argument as `message`
        ida_kernwin.MESSAGES.clear()
        ida_kernwin.msg(message="[PyClassInformer] hello")
        ida_kernwin.warning(message="[PyClassInformer] hmm")
        self.assertEqual(ida_kernwin.MESSAGES, ["[PyClassInformer] hello",
                                                "[PyClassInformer] hmm"])

        # ask_yn(deflt, prompt)
        self.assertEqual(ida_kernwin.ask_yn(deflt=1, prompt="write?"), 1)

        # tinfo_t.add_udm() has two documented overloads
        tif = ida_typeinf.tinfo_t()
        tif.create_udt(ida_typeinf.udt_type_data_t(), ida_typeinf.BTF_STRUCT)
        udm = ida_typeinf.udm_t()
        udm.name, udm.offset, udm.size = "a", 0, 32
        udm.type = ida_typeinf.tinfo_t()
        self.assertTrue(tif.add_udm(udm, ida_typeinf.ETF_FORCENAME))
        self.assertTrue(tif.add_udm("b", ida_typeinf.tinfo_t(), 32))
        self.assertEqual(len(tif.members), 2)
        # times=3 adds three, idx=0 puts them at the front ("how many times to
        # add the new member" / "the index in the udm array",
        # apidoc/ida_typeinf.py:315-317)
        self.assertTrue(tif.add_udm(udm, 0, 3, 0))
        self.assertEqual(len(tif.members), 5)
        self.assertEqual([m["name"] for m in tif.members], ["a", "a", "a", "a", "b"])
        self.assertRaises(TypeError, tif.add_udm)

        # create_udt()/create_ptr() take exactly what the header declares; the
        # model used to default one argument and to swallow any keyword
        self.assertRaises(TypeError, ida_typeinf.tinfo_t().create_udt,
                          ida_typeinf.udt_type_data_t())
        self.assertRaises(TypeError, lambda: ida_typeinf.tinfo_t().create_ptr(
            ida_typeinf.tinfo_t(), bogus=1))

        # del_items(ea, flags, nbytes, may_destroy) -- bytes.hpp:813
        self.assertIsNotNone(ida_bytes.del_items(mock_image.IMAGE.segments[0].start_ea,
                                                 ida_bytes.DELIT_SIMPLE, 1, None))

    def test_ida_version(self):
        """The macro is exported by ida_pro, not by ida_idaapi (9.5 export list)."""
        import ida_idaapi
        import ida_pro
        self.assertEqual(ida_pro.IDA_SDK_VERSION, 950)
        self.assertFalse(hasattr(ida_idaapi, "IDA_SDK_VERSION"))


if __name__ == "__main__":
    unittest.main()
