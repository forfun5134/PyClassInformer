"""Tests of the UI layers: result chooser, method classifier and tree."""

import contextlib
import importlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest

import harness


class _Raising(object):
    """Replace an attribute by something that raises, for one test."""

    def __init__(self, obj, name, error=None):
        self.obj = obj
        self.name = name
        self.error = error or RuntimeError("boom")
        self.saved = None

    def __enter__(self):
        self.saved = getattr(self.obj, self.name)
        setattr(self.obj, self.name, self._raise)
        return self

    def _raise(self, *args, **kwargs):
        raise self.error

    def __exit__(self, *exc):
        setattr(self.obj, self.name, self.saved)
        return False


class _Recorder(object):
    """Remember the calls of a replaced attribute."""

    def __init__(self):
        self.calls = []

    def __call__(self, *args, **kwargs):
        self.calls.append((args, kwargs))
        return True


def classes_mixed():
    return [
        {"name": "Dog", "bases": [], "vftables": [
            {"offset": 0, "methods": ["Dog::a", "Dog::b"]}]},
        {"name": "std::vector", "bases": [], "vftables": [
            {"offset": 0, "methods": ["vector::c"]}]},
    ]


class TestChooser(unittest.TestCase):

    def setUp(self):
        self.img, self.expected = harness.build(harness.SI_CLASSES, x64=True)
        self.output = []
        harness.quiet(self._run)

    def _run(self):
        import pyclassinformer.pyclassinformer as pci
        import pyclassinformer.pci_config as pci_config
        pci.run_pci(config=pci_config.pci_config(rtti=False, summary=False))

    def test_chooser_created(self):
        import ida_kernwin
        choosers = [c for c in ida_kernwin.CHOSERS if c.title.startswith("[PyClassInformer]")]
        self.assertEqual(len(choosers), 1)
        chooser = choosers[0]
        self.assertEqual(chooser.title, "[PyClassInformer] 2 vftables")
        self.assertEqual(chooser.OnGetSize(), 2)
        self.assertEqual(len(chooser.cols), len(__import__("pyclassinformer.pci_report",
                                                          fromlist=["COLUMNS"]).COLUMNS))

    def test_rows(self):
        import ida_kernwin
        import pyclassinformer.pci_report as pci_report
        chooser = [c for c in ida_kernwin.CHOSERS if c.title.startswith("[PyClassInformer]")][0]
        row = chooser.OnGetLine(0)
        self.assertEqual(row[0], hex(pci_report.sorted_vftables(chooser.data)[0]))
        # the columns in order: Vftable, Symbol, Methods, Flags, Type, Hierarchy,
        # Offset, Hierarchy Order, Entries, Pure, Ctors, Lib, COL, TD, CHD, BCA
        self.assertEqual(len(row), len(pci_report.COLUMNS))
        self.assertEqual(row[1], "off_1400030E0")           # symbol
        self.assertEqual(row[2], "2")                       # methods
        self.assertEqual(row[4], "Animal")                  # type
        self.assertEqual(row[6], "0x0")                     # offset
        self.assertEqual(row[11], "user")                   # lib/user
        titles = [c["title"] for c in pci_report.COLUMNS]
        # "Entries" is the size of the base class array (the class itself too),
        # so Dog (Dog: Animal) has 2 entries and Animal only 1
        entries = {r[titles.index("Type")]: r[titles.index("Entries")]
                   for r in (chooser.OnGetLine(i) for i in range(chooser.OnGetSize()))}
        self.assertEqual(entries, {"Animal": "1", "Dog": "2"})

    def test_the_base_class_array_is_a_column(self):
        """The list was the only surface that did not name the BCA."""
        import ida_kernwin
        import pyclassinformer.pci_report as pci_report
        chooser = [c for c in ida_kernwin.CHOSERS if c.title.startswith("[PyClassInformer]")][0]
        titles = [c["title"] for c in pci_report.COLUMNS]
        self.assertEqual(titles[-2], "BCA")
        self.assertEqual(chooser.cols[-2][0], "BCA")
        for i in range(chooser.OnGetSize()):
            col = chooser.data[chooser.OnGetEA(i)]
            self.assertEqual(chooser.OnGetLine(i)[titles.index("BCA")], hex(col.chd.bcaea))

    def test_navigation_and_ea(self):
        import ida_kernwin
        import idc
        chooser = [c for c in ida_kernwin.CHOSERS if c.title.startswith("[PyClassInformer]")][0]
        ea = chooser.OnGetEA(0)
        self.assertEqual(ea, chooser.data[ea].vftable)
        del idc.JUMPED[:]
        _, out = harness.capture_stdout(chooser.OnSelectLine, [0])
        self.assertEqual(idc.JUMPED, [ea])
        self.assertEqual(out, "")          # a jump that works says nothing

    def test_a_refused_jump_is_said_once(self):
        """``jumpto()`` answers "``\\return`` success" (kernwin.hpp:5335).

        The answer used to be thrown away: a double-click IDA refuses moved the
        cursor nowhere and said nothing about it (round 90).
        """
        import ida_kernwin
        import pyclassinformer.ida_compat as ida_compat
        chooser = [c for c in ida_kernwin.CHOSERS if c.title.startswith("[PyClassInformer]")][0]
        ea = chooser.OnGetEA(0)
        ida_kernwin.REFUSED_JUMPS.add(ea)
        ida_compat.JUMP_SAID.clear()
        try:
            _, first = harness.capture_stdout(chooser.OnSelectLine, [0])
            _, second = harness.capture_stdout(chooser.OnSelectLine, [0])
        finally:
            ida_kernwin.REFUSED_JUMPS.discard(ea)
            ida_compat.JUMP_SAID.clear()
        self.assertEqual(first.count("[PyClassInformer] Warning:"), 1)
        self.assertIn("could not jump to {:#x}".format(ea), first)
        self.assertIn("jumpto() answered False", first)
        self.assertIn("The cursor did not move", first)
        self.assertEqual(second, "")       # the same row, clicked again

    def test_the_tree_and_the_list_say_a_refused_jump_once_between_them(self):
        """One record for the whole plugin: the sentence is about IDA, not a window.

        ``docs/real-ida-checks.md`` row 9.56 promises the warning "once, however
        often the row is clicked" -- and until round 194 that was true per window:
        the tree and the list each kept their own record, so one database could
        say it twice.  Both read ``ida_compat.JUMP_SAID`` now.
        """
        import ida_kernwin
        import pyclassinformer.ida_compat as ida_compat
        import pyclassinformer.mc_tree as mc_tree
        chooser = [c for c in ida_kernwin.CHOSERS if c.title.startswith("[PyClassInformer]")][0]
        tree = harness.quiet(mc_tree.show_mc_tree_t, chooser.data, {})
        ea = chooser.OnGetEA(0)
        index = [i for i in range(tree.OnGetSize()) if tree.OnGetEA(i) == ea][0]
        ida_kernwin.REFUSED_JUMPS.add(ea)
        ida_compat.JUMP_SAID.clear()
        try:
            _, first = harness.capture_stdout(chooser.OnSelectLine, [0])
            _, second = harness.capture_stdout(tree.OnSelectLine, index)
        finally:
            ida_kernwin.REFUSED_JUMPS.discard(ea)
            ida_compat.JUMP_SAID.clear()
        self.assertEqual(first.count("could not jump"), 1)
        self.assertEqual(second, "")       # the other window is not a second event
        # the name of the function and not its identity: a reload of either
        # module makes a new object, and the name is what says there is no copy
        self.assertEqual(mc_tree._jump.__name__, "jump_to_and_say")

    def test_library_coloring(self):
        import ida_kernwin
        img, expected = harness.build(classes_mixed(), x64=True)
        harness.quiet(self._run)
        chooser = [c for c in ida_kernwin.CHOSERS if c.title.startswith("[PyClassInformer]")][-1]
        colors = {}
        for i in range(chooser.OnGetSize()):
            colors[chooser.data[chooser.OnGetEA(i)].name] = chooser.OnGetLineAttr(i)[0]
        self.assertEqual(colors["std::vector"], chooser.libcolor)
        self.assertEqual(colors["Dog"], chooser.defcolor)
        self.assertNotEqual(chooser.libcolor, chooser.defcolor)

    def test_export_actions_are_available(self):
        import ida_kernwin
        import pyclassinformer.pci_chooser as pci_chooser
        #: ACTIONS is the session's, not the database's: the mock keeps it
        #: across a reset (harness.py:124) and a test that unregisters the
        #: entries leaves it empty, so the three are registered here instead of
        #: being assumed.  Without this the test passed only where an earlier
        #: test had registered them (round 188, found by running the suite
        #: shuffled).
        pci_chooser.register_export_actions(register=True)
        for name, _, _ in pci_chooser.EXPORT_ACTIONS:
            self.assertIn(name, ida_kernwin.ACTIONS)
        chooser = [c for c in ida_kernwin.CHOSERS if c.title.startswith("[PyClassInformer]")][0]
        del ida_kernwin.POPUP_ATTACHMENTS[:]
        chooser.OnPopup(None, 0)
        attached = [a[2] for a in ida_kernwin.POPUP_ATTACHMENTS]
        self.assertIn("pyclassinformer:export_json", attached)

    def test_backwards_compatible_helpers(self):
        import ida_kernwin
        chooser = [c for c in ida_kernwin.CHOSERS if c.title.startswith("[PyClassInformer]")][0]
        ea = chooser.OnGetEA(0)
        self.assertTrue(chooser.get_hierarychy(chooser.data, ea).startswith("Animal"))
        self.assertIsInstance(chooser.get_hierarychy_order(chooser.data, ea), str)


class TestRunPCI(unittest.TestCase):

    def setUp(self):
        self.tmpdir = tempfile.mkdtemp(prefix="pci_ui_")

    def tearDown(self):
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_export_after_run(self):
        img, expected = harness.build(harness.SI_CLASSES, x64=True)
        path = os.path.join(self.tmpdir, "out.json")
        harness.quiet(self._run_with_export, path)
        self.assertTrue(os.path.isfile(path))

    def _run_with_export(self, path):
        import pyclassinformer.pyclassinformer as pci
        import pyclassinformer.pci_config as pci_config
        pci.run_pci(config=pci_config.pci_config(rtti=True, summary=True), export=path)

    def test_summary_and_verbose_output(self):
        img, expected = harness.build(harness.SI_CLASSES, x64=True)
        import pyclassinformer.pyclassinformer as pci
        import pyclassinformer.pci_config as pci_config
        _, output = harness.capture_stdout(
            pci.run_pci, config=pci_config.pci_config(rtti=True, summary=True, verbose=True))
        self.assertIn("PyClassInformer summary", output)
        self.assertIn("virtual methods (2)", output)
        self.assertIn("functions referring to the vftable", output)

    def test_stale_result_is_forgotten(self):
        """A run that finds nothing must clear the result of the previous run."""
        import pyclassinformer.pci_report as pci_report
        import pyclassinformer.pyclassinformer as pci

        img, expected = harness.build(harness.SI_CLASSES, x64=True)
        harness.quiet(pci.run_pci)
        self.assertTrue(pci_report.LAST_RESULT["result"])

        # a database without RTTI
        harness.build([], x64=True)
        result, output = harness.capture_stdout(pci.run_pci)
        self.assertIsNone(result)
        self.assertFalse(pci_report.LAST_RESULT["result"])
        self.assertIsNone(pci_report.export_last(path=os.path.join(self.tmpdir, "stale.json")))

    def test_nothing_found(self):
        img, expected = harness.build([], x64=True)
        import pyclassinformer.pyclassinformer as pci
        result, output = harness.capture_stdout(pci.run_pci)
        self.assertIsNone(result)
        self.assertIn("[PyClassInformer] Nothing found", output)

    def test_the_run_is_framed_by_prefixed_lines(self):
        """The first and the last line of a run carry the prefix, so the
        Output window shows where the plugin started and where it stopped."""
        img, expected = harness.build(harness.SI_CLASSES, x64=True)
        import pyclassinformer.pyclassinformer as pci
        _, output = harness.capture_stdout(pci.run_pci)
        lines = [line for line in output.splitlines() if line.startswith("[PyClassInformer]")]
        self.assertEqual(lines[0], "[PyClassInformer] Starting")
        self.assertEqual(lines[-1], "[PyClassInformer] Done")

    def test_run_returns_tree(self):
        img, expected = harness.build(harness.SI_CLASSES, x64=True)
        tree = harness.quiet(self._run_default)
        self.assertIsNotNone(tree)
        self.assertEqual(tree.title, "[MethodClassifier] 2 vftables")

    def _run_default(self):
        import pyclassinformer.pyclassinformer as pci
        return pci.run_pci()


class TestReportOnlyRun(unittest.TestCase):
    """"Report only", end to end: the sentence, and a database left as it was.

    The option is a plan -- the five writing options off -- and the plan is said
    in the Output window.  A test of the plan alone would not catch a step that
    writes although its option is off, so this one looks at the name and the
    comment of a real (synthetic) run (round 126).
    """

    def _run(self, **kwargs):
        import pyclassinformer.pci_config as pci_config
        return self._run_with(pci_config.pci_config(**kwargs))

    def _run_with(self, config):
        img, expected = harness.build(harness.SI_CLASSES, x64=True,
                                      name_functions=False)
        import ida_bytes
        import ida_name
        import pyclassinformer.pyclassinformer as pci
        ea = list(expected["vftables"])[0]
        method = expected["vftables"][ea]["methods"][0]
        before = ida_name.get_name(method)
        out = harness.capture_stdout(pci.run_pci, config=config)[1]
        return before, ida_name.get_name(method), ida_bytes.get_cmt(ea, False), out

    def test_it_says_so_and_writes_nothing(self):
        before, after, comment, out = self._run(report_only=True)
        self.assertEqual(before, after)          # no name
        self.assertEqual("", comment)            # no comment
        self.assertIn("[PyClassInformer] Report only: no name, comment or folder "
                      "was written to the database.", out)

    def test_a_run_that_found_nothing_does_not_say_it(self):
        """The line describes a plan that was carried out; with no result there
        was no plan to carry out, and "Nothing found" already says why."""
        harness.build([], x64=True)
        import pyclassinformer.pyclassinformer as pci
        import pyclassinformer.pci_config as pci_config
        out = harness.capture_stdout(
            pci.run_pci, config=pci_config.pci_config(report_only=True))[1]
        self.assertIn("Nothing found", out)
        self.assertNotIn("Report only", out)

    def test_a_file_cannot_tick_a_writer_behind_its_own_back(self):
        """The file this round is about, run (round 153).

        A hand-edited ``pci_options.json`` that says "report only" and ticks a
        writing option next to it describes *one* plan -- the read-only one --
        because the answers are handed to the constructor.  Set on a blank
        config they were two, and this run wrote the comment and then said it
        had not.
        """
        import pyclassinformer.pci_config as pci_config
        tmpdir = tempfile.mkdtemp(prefix="pci_ro_file_")
        self.addCleanup(shutil.rmtree, tmpdir, True)
        path = os.path.join(tmpdir, "pci_options.json")
        with open(path, "w", encoding="utf-8") as handle:
            json.dump({"format": pci_config.KIND,
                       "format_version": pci_config.FORMAT_VERSION,
                       "options": {"report_only": True, "annotate": True,
                                   "rnvm": True}}, handle)
        config = pci_config.saved(path)
        self.assertTrue(config.report_only)
        before, after, comment, out = self._run_with(config)
        self.assertEqual(before, after)          # no name
        self.assertEqual("", comment)            # no comment
        self.assertIn("[PyClassInformer] Report only: no name, comment or folder "
                      "was written to the database.", out)

    def test_the_line_is_only_there_when_it_is_true(self):
        """The control: without the option the same run writes both."""
        before, after, comment, out = self._run()
        self.assertNotIn("Report only", out)
        self.assertNotEqual(before, after)
        self.assertNotEqual("", comment)


def classes_with_two_libraries():
    """Two library classes and one of the program's own."""
    return [
        {"name": "Dog", "bases": [], "vftables": [
            {"offset": 0, "methods": ["Dog::a", "Dog::b"]}]},
        {"name": "std::vector", "bases": [], "vftables": [
            {"offset": 0, "methods": ["vector::c"]}]},
        {"name": "std::string", "bases": [], "vftables": [
            {"offset": 0, "methods": ["string::d"]}]},
    ]


class TestTheLibraryFilter(unittest.TestCase):
    """Hide the library classes from the list (round 127).

    On a Microsoft binary most vftables are library code -- ``std::``, MFC --
    and the class a person is looking for is buried in them.  The entry hides
    them from the *window*; the report, the export and the Method Classifier
    tree keep every row, because they are the data and the list is a view.
    """

    def setUp(self):
        harness.reset_modules()
        import pyclassinformer.pci_chooser as pci_chooser
        self.chooser_mod = pci_chooser
        self.assertFalse(pci_chooser.HIDE_LIBRARY["on"],
                         "a session that never asked starts with every row")
        img, _expected = harness.build(classes_with_two_libraries(), x64=True)
        self.result = harness.quiet(harness.parse, img)
        import pyclassinformer.lib_classes_checker as libchk
        libchk.set_libflag(self.result)
        self.chooser = self.chooser_mod.show_pci_chooser_t(self.result)

    def tearDown(self):
        # the view belongs to the session and a test is not one: what this class
        # changed is put back by hand, so the next test starts where a fresh
        # import starts (which is what setUp above checks)
        self.chooser_mod.HIDE_LIBRARY["on"] = False

    def library_rows(self):
        flag = self.chooser.libflag
        return [row for row in self.chooser.rows if row[-2] == flag]

    def test_the_filter_hides_the_library_classes(self):
        import ida_kernwin
        self.assertEqual(len(self.library_rows()), 2)     # the fixture: 2 of 3
        total = len(self.chooser.rows)
        del ida_kernwin.Choose.REFRESHED[:]
        _value, out = harness.capture_stdout(self.chooser.toggle_library_filter)
        self.assertEqual(len(self.chooser.items), total - len(self.library_rows()))
        for row in self.chooser.items:
            self.assertNotEqual(row[-2], self.chooser.libflag)
        self.assertEqual(ida_kernwin.Choose.REFRESHED, [self.chooser])
        # two of the three rows of the fixture are library classes
        self.assertIn("[PyClassInformer] Hiding 2 library classes of 3 rows: the "
                      "report, the export and the tree keep every row.", out)
        self.assertEqual(self.chooser.OnGetSize(), len(self.chooser.items))

    def test_showing_them_again(self):
        total = len(self.chooser.rows)
        harness.quiet(self.chooser.toggle_library_filter)
        _value, out = harness.capture_stdout(self.chooser.toggle_library_filter)
        self.assertEqual(len(self.chooser.items), total)
        self.assertIn("[PyClassInformer] Showing all {} rows again, the library "
                      "classes included.".format(total), out)

    def test_the_data_keeps_every_row(self):
        """The filter is a view: what the export writes must not change.

        The three export entries write ``chooser.data`` and not the rows on
        screen, so the file is compared with the one an unfiltered list writes,
        byte for byte -- a claim about the *export*, not about ``data``.
        """
        import os
        import tempfile
        import ida_kernwin
        before = self.chooser_mod.pci_report.build_json(self.chooser.data)
        folder = tempfile.mkdtemp()
        paths = [os.path.join(folder, name) for name in ("all.csv", "hidden.csv")]
        written = []
        try:
            for n, path in enumerate(paths):
                if n:
                    harness.quiet(self.chooser.toggle_library_filter)
                ida_kernwin.FILE_ANSWER["value"] = path
                harness.quiet(self.chooser_mod.export_action_t("csv").activate, None)
                with open(path, encoding="utf-8") as handle:
                    written.append(handle.read())
        finally:
            ida_kernwin.FILE_ANSWER["value"] = None
        self.assertTrue(written[0].strip())
        self.assertEqual(written[1], written[0])
        self.assertEqual(len(written[0].splitlines()) - 1, len(self.chooser.data))
        self.assertEqual(before,
                         self.chooser_mod.pci_report.build_json(self.chooser.data))
        self.assertEqual(len(self.chooser.data), len(self.chooser.rows))
        self.assertIs(self.chooser.data, self.result)

    def test_a_hidden_row_is_not_a_hidden_index(self):
        """Every index the window asks for still names its own vftable."""
        eAs = [self.chooser.OnGetEA(n) for n in range(self.chooser.OnGetSize())]
        harness.quiet(self.chooser.toggle_library_filter)
        after = [self.chooser.OnGetEA(n) for n in range(self.chooser.OnGetSize())]
        self.assertEqual(after, [ea for ea in eAs if ea in after])
        for n in range(self.chooser.OnGetSize()):
            self.assertEqual(self.chooser.OnGetLine(n), self.chooser.items[n][:-2])
            color, flags = self.chooser.OnGetLineAttr(n)
            self.assertEqual(flags, 0)

    def test_a_new_list_keeps_the_choice(self):
        """A view of the session: the next run does not re-show what was hidden."""
        harness.quiet(self.chooser.toggle_library_filter)
        self.assertTrue(self.chooser_mod.HIDE_LIBRARY["on"])
        # a new run builds a new list; the view of the session is what it opens
        # with (``harness.build`` is a fresh database and resets that view, so
        # the choice is put back the way a session that is still open has it)
        img, _expected = harness.build(classes_with_two_libraries(), x64=True)
        result = harness.quiet(harness.parse, img)
        import pyclassinformer.lib_classes_checker as libchk
        libchk.set_libflag(result)
        self.chooser_mod.HIDE_LIBRARY["on"] = True
        second = self.chooser_mod.show_pci_chooser_t(result)
        self.assertTrue(second.hide_library)
        flag = second.libflag
        library = [row for row in second.rows if row[-2] == flag]
        self.assertEqual(len(library), 2)
        self.assertEqual(len(second.items), len(second.rows) - len(library))
        self.assertTrue(len(second.items) < len(second.rows))

    def test_the_entry_without_a_list_says_so(self):
        import pyclassinformer.pci_chooser as pci_chooser
        saved = dict(pci_chooser.CURRENT)
        pci_chooser.CURRENT["chooser"] = None
        try:
            _value, out = harness.capture_stdout(
                pci_chooser.filter_action_t().activate, None)
        finally:
            pci_chooser.CURRENT.update(saved)
        self.assertIn("[PyClassInformer] Note: the list is not open, so there is "
                      "nothing to filter.", out)
        self.assertEqual(_value, 1)

    def test_the_entry_is_enabled_whether_or_not_a_list_is_open(self):
        """Greyed out it could not be found; the entry says what is wrong."""
        import ida_kernwin
        self.assertEqual(self.chooser_mod.filter_action_t().update(None),
                         ida_kernwin.AST_ENABLE_ALWAYS)
        saved = dict(self.chooser_mod.CURRENT)
        self.chooser_mod.CURRENT["chooser"] = None
        try:
            self.assertEqual(self.chooser_mod.filter_action_t().update(None),
                             ida_kernwin.AST_ENABLE_ALWAYS)
        finally:
            self.chooser_mod.CURRENT.update(saved)

    def test_the_entry_is_registered_and_taken_down(self):
        import ida_kernwin
        name = self.chooser_mod.VIEW_ACTIONS[0][0]
        # a test that unloaded the plugin before this one left the registry empty
        self.chooser_mod.register_export_actions(register=True)
        self.assertIn(name, ida_kernwin.ACTIONS)
        self.chooser_mod.register_export_actions(register=False)
        try:
            self.assertNotIn(name, ida_kernwin.ACTIONS)
        finally:
            self.chooser_mod.register_export_actions(register=True)
        self.assertIn(name, ida_kernwin.ACTIONS)

    def test_the_entry_toggles_the_list_that_is_open(self):
        """``activate()`` is what the context menu calls."""
        import ida_kernwin
        del ida_kernwin.Choose.REFRESHED[:]
        harness.quiet(self.chooser_mod.filter_action_t().activate, None)
        self.assertTrue(self.chooser.hide_library)
        self.assertEqual(len(ida_kernwin.Choose.REFRESHED), 1)


class TestEmptyList(unittest.TestCase):
    """A list without a single vftable must still be constructible."""

    def test_an_empty_result_has_no_rows(self):
        import pyclassinformer.pci_chooser as pci_chooser
        import pyclassinformer.msvc_rtti as msvc_rtti
        chooser = pci_chooser.pci_chooser_t("[PyClassInformer] 0 vftables", {})
        self.assertEqual(chooser.OnGetSize(), 0)
        self.assertEqual(chooser.items, [])
        # the "library" marker is a property of the class, not of an entry
        self.assertEqual(chooser.libflag, msvc_rtti.RTTICompleteObjectLocator.LIBLIB)


class TestColorFallback(unittest.TestCase):
    """When the Functions chooser cannot be read, the plugin falls back to its
    built-in colors (and says so)."""

    def _run(self):
        img, expected = harness.build(harness.SI_CLASSES, x64=True)
        import pyclassinformer.pyclassinformer as pci
        import pyclassinformer.pci_config as pci_config
        return harness.capture_stdout(
            pci.run_pci, config=pci_config.pci_config(rtti=False, summary=False))

    def test_the_built_in_colors_are_used(self):
        """The fallback colors are the constants of get_func_colors, not copies."""
        import pyclassinformer.get_func_colors as get_func_colors
        import pyclassinformer.pci_chooser as pci_chooser
        import pyclassinformer.qtutils as qtutils
        original = get_func_colors.get_gen_lib_func_colors
        original_dark = qtutils.dark_mode_checker_t.is_dark_mode

        def fails():
            raise RuntimeError("the chooser is not available")

        original_gen = get_func_colors.DEFAULT_GEN_COLOR
        original_lib = get_func_colors.DEFAULT_LIB_COLOR
        get_func_colors.get_gen_lib_func_colors = fails
        get_func_colors.DEFAULT_GEN_COLOR = 0x11111111
        get_func_colors.DEFAULT_LIB_COLOR = 0x22222222
        qtutils.dark_mode_checker_t.is_dark_mode = staticmethod(lambda: False)
        try:
            _, output = self._run()
        finally:
            get_func_colors.get_gen_lib_func_colors = original
            get_func_colors.DEFAULT_GEN_COLOR = original_gen
            get_func_colors.DEFAULT_LIB_COLOR = original_lib
            qtutils.dark_mode_checker_t.is_dark_mode = original_dark
        chooser = pci_chooser.CURRENT["chooser"]
        self.assertEqual(chooser.defcolor, 0x11111111)
        self.assertEqual(chooser.libcolor, 0x22222222)
        self.assertIn("obtaining the function colors failed", output)

    def test_the_dark_theme_color_survives_a_failed_chooser_read(self):
        import pyclassinformer.get_func_colors as get_func_colors
        import pyclassinformer.pci_chooser as pci_chooser
        import pyclassinformer.qtutils as qtutils
        original = get_func_colors.get_gen_lib_func_colors
        original_dark = qtutils.dark_mode_checker_t.is_dark_mode

        def fails():
            raise RuntimeError("the chooser is not available")

        get_func_colors.get_gen_lib_func_colors = fails
        qtutils.dark_mode_checker_t.is_dark_mode = staticmethod(lambda: True)
        try:
            self._run()
        finally:
            get_func_colors.get_gen_lib_func_colors = original
            qtutils.dark_mode_checker_t.is_dark_mode = original_dark
        chooser = pci_chooser.CURRENT["chooser"]
        self.assertEqual(chooser.libcolor, get_func_colors.DEFAULT_LIB_COLOR_DARK)
        self.assertEqual(chooser.defcolor, get_func_colors.DEFAULT_GEN_COLOR)


class TestAChooserTheKernelRefuses(unittest.TestCase):
    """``get_chooser_rows()`` answers ``\return Success`` (kernwin.hpp:7460).

    The plugin calls it twice -- ``0`` (a probe: "does this chooser have rows?",
    :7459) and ``GCRF_ALL`` -- and dropped both answers until round 100: a
    ``False`` left the vector holding whatever the call before it put there, so
    the plugin read the *first row* of a chooser it had failed to read, and used
    its color as if it were the color of every function.
    """

    def setUp(self):
        import ida_kernwin
        import pyclassinformer.get_func_colors as get_func_colors
        self.port = get_func_colors
        self.saved_rows = ida_kernwin.CHOOSER_ROWS.get("Functions")
        self.saved_read = ida_kernwin.get_chooser_rows
        self.saved_dark = get_func_colors.qtutils.dark_mode_checker_t.is_dark_mode
        get_func_colors._CHOOSER_REFUSED.clear()
        get_func_colors.qtutils.dark_mode_checker_t.is_dark_mode = \
            staticmethod(lambda: False)
        ida_kernwin.CHOOSER_ROWS["Functions"] = [
            (["WinMain", "00001000", ".text", "8"], 0x33),
            (["main", "00002000", ".text", "16"], 0x44),
        ]

    def tearDown(self):
        import ida_kernwin
        import pyclassinformer.get_func_colors as get_func_colors
        ida_kernwin.get_chooser_rows = self.saved_read
        ida_kernwin.CHOOSER_ROWS["Functions"] = self.saved_rows
        get_func_colors.qtutils.dark_mode_checker_t.is_dark_mode = self.saved_dark
        get_func_colors._CHOOSER_REFUSED.clear()

    def refuse(self, what):
        """Make the kernel answer ``False`` for ``what`` (and only there)."""
        import ida_kernwin
        saved = self.saved_read
        def answering(cri, chooser, what_asked):
            if what_asked == what:
                return False
            return saved(cri, chooser, what_asked)
        ida_kernwin.get_chooser_rows = answering

    def test_a_refused_probe_is_no_rows(self):
        """``False`` on row 0: there is nothing to read, not an empty chooser."""
        self.refuse(0)
        _, out = harness.capture_stdout(self.port.get_chooser_data)
        self.assertIsNone(self.port.get_chooser_data())
        self.assertIn("the rows of the Functions chooser could not be read", out)
        self.assertIn("answered False for row 0", out)
        self.assertIn("this run uses IDA's default colors", out)

    def test_a_refused_full_read_does_not_use_the_probe_row(self):
        """``False`` on ``GCRF_ALL``: the vector still holds row 0, and it is
        *not* the chooser's answer -- the default colors must be used."""
        import pyclassinformer.get_func_colors as get_func_colors
        self.refuse(get_func_colors.ida_kernwin.GCRF_ALL)
        (user, library), out = harness.capture_stdout(
            self.port.get_gen_lib_func_colors)
        self.assertIn("answered False for every row", out)
        self.assertEqual(user, get_func_colors.DEFAULT_GEN_COLOR)
        self.assertEqual(library, get_func_colors.DEFAULT_LIB_COLOR)
        self.assertNotEqual(user, 0x33)

    def test_an_empty_chooser_is_not_a_refusal(self):
        """A chooser with no rows answers ``True`` with an empty vector: that is
        the 9.3 workaround, and it says nothing."""
        import ida_kernwin
        ida_kernwin.CHOOSER_ROWS.pop("Functions")
        _, out = harness.capture_stdout(self.port.get_chooser_data)
        self.assertIsNone(self.port.get_chooser_data())
        self.assertEqual("", out)

    def test_the_refusal_is_said_once_a_session(self):
        self.refuse(0)
        _, first = harness.capture_stdout(self.port.get_chooser_data)
        _, second = harness.capture_stdout(self.port.get_chooser_data)
        self.assertEqual(1, first.count("could not be read"))
        self.assertEqual("", second)

    def test_a_read_that_works_still_reads_every_row(self):
        cri = self.port.get_chooser_data()
        self.assertIsNotNone(cri)
        self.assertEqual(2, cri.size())


class TestTitles(unittest.TestCase):
    """Both widgets say how many vftables they show, in the singular if need be."""

    def _titles(self, classes):
        img, expected = harness.build(classes, x64=True)
        result = harness.quiet(harness.parse, img)
        import pyclassinformer.pci_chooser as pci_chooser
        import pyclassinformer.method_classifier as mc
        import pyclassinformer.pci_config as pci_config
        chooser = pci_chooser.show_pci_chooser_t(result)
        tree = harness.quiet(mc.method_classifier, result, config=pci_config.pci_config())
        return len(result), chooser.title, tree.title

    def test_one_vftable_is_singular(self):
        count, chooser_title, tree_title = self._titles([harness.SI_CLASSES[0]])
        self.assertEqual(count, 1)
        self.assertEqual(chooser_title, "[PyClassInformer] 1 vftable")
        self.assertEqual(tree_title, "[MethodClassifier] 1 vftable")

    def test_many_vftables_are_plural(self):
        count, chooser_title, tree_title = self._titles(harness.MI_CLASSES)
        self.assertEqual(count, 4)
        self.assertEqual(chooser_title, "[PyClassInformer] 4 vftables")
        self.assertEqual(tree_title, "[MethodClassifier] 4 vftables")


class TestThePathsNoRunHadTaken(unittest.TestCase):
    """Eight definitions whose body no run had ever executed (round 191).

    Counting them was a new walk: the coverage JSON of the package says which
    lines ran, and the syntax tree says which definition each line belongs to,
    so "a definition with no line that ran" is a fact, not a guess.  Ten
    definitions were in it.  One was dead (`RTTICompleteObjectLocator.get_refeas`,
    removed); the rest are here -- the tree's own index, the chooser's list
    arguments and its `OnClose()`, the two `update()`s IDA calls, and the
    classifier's fallback for data that has no `refeas`.
    """

    def setUp(self):
        harness.reset_modules()
        import pyclassinformer.mc_tree as mc_tree
        import pyclassinformer.pci_chooser as pci_chooser
        self.mc_tree = mc_tree
        self.pci_chooser = pci_chooser

    # -- the tree's index, which no test builds ---------------------------
    def test_a_dirspec_answers_the_inode_of_an_entry_it_added(self):
        spec = self.mc_tree.my_dirspec_t(None)
        self.assertEqual(0, spec.add_entry("/classes/", "Dog"))
        self.assertEqual(1, spec.add_entry("/classes/", "Animal"))
        self.assertEqual(2, spec.n_inodes())
        self.assertEqual(0, spec.get_inode("/classes/", "Dog"))
        self.assertEqual("Animal", spec.get_name(1))
        import ida_dirtree
        self.assertEqual(ida_dirtree.direntry_t.BADIDX,
                         spec.get_inode("/classes/", "Cat"))

    def test_an_entry_asked_for_twice_is_not_added_twice(self):
        """The second answer is ``-1``: "it is already there"."""
        spec = self.mc_tree.my_dirspec_t(None)
        spec.add_entry("/classes/", "Dog")
        self.assertEqual(-1, spec.add_entry("/classes/", "Dog"))
        self.assertEqual(1, spec.n_inodes())

    def test_a_moved_entry_is_found_under_its_new_folder(self):
        """``update_parent_dir()`` rewrites both halves of the index."""
        spec = self.mc_tree.my_dirspec_t(None)
        spec.add_entry("/classes/", "Dog")
        spec.update_parent_dir(0, "/classes/Animal/")
        import ida_dirtree
        self.assertEqual(ida_dirtree.direntry_t.BADIDX,
                         spec.get_inode("/classes/", "Dog"))
        self.assertEqual(0, spec.get_inode("/classes/Animal/", "Dog"))
        self.assertEqual(("/classes/Animal/", "Dog"), spec.get_name_idx(0))

    def test_a_folder_that_did_not_change_is_left_alone(self):
        spec = self.mc_tree.my_dirspec_t(None)
        spec.add_entry("/classes/", "Dog")
        spec.update_parent_dir(0, "/classes/")
        self.assertEqual(0, spec.get_inode("/classes/", "Dog"))

    def test_an_inode_that_is_not_there_has_no_name(self):
        spec = self.mc_tree.my_dirspec_t(None)
        self.assertIsNone(spec.get_name_idx(-1))
        self.assertIsNone(spec.get_name_idx(7))

    def test_renaming_an_inode_asks_the_base_class(self):
        """``dirspec_t.rename_inode`` is what the tree IDA draws calls."""
        spec = self.mc_tree.my_dirspec_t(None)
        self.assertTrue(spec.rename_inode(0, "Cat"))

    def test_a_row_without_a_name_is_named_after_its_address(self):
        import ida_name
        saved = ida_name.get_short_name
        ida_name.get_short_name = lambda ea: ""
        try:
            self.assertEqual("sub_401000", self.mc_tree.item_name(0x401000))
        finally:
            ida_name.get_short_name = saved

    # -- the chooser's list arguments and its closing ---------------------
    def rows(self):
        img, _expected = harness.build(harness.SI_CLASSES, x64=True)
        result = harness.quiet(harness.parse, img)
        return self.pci_chooser.show_pci_chooser_t(result), result

    def test_the_row_callbacks_get_a_row_and_the_selection_a_list(self):
        """The two shapes the wrapper hands a chooser, and only those.

        Every row callback of both chooser classes is handed an integer --
        ``get_row()``/``get_ea()``/``get_line_attr()`` take ``size_t n``
        (py_kernwin_choose.hpp:55-70) and the calls pass one (:484-485 for the
        colour, :534 for the address) -- while the *selection* callbacks of a
        ``CH_MULTI`` chooser are handed the list of selected rows
        (:752-753).  Three ``isinstance(n, list)`` unwraps in the row callbacks
        of this list said otherwise; nothing could reach them and they are gone
        (round 193).  The selection callback keeps its unwrap, for the wrapper
        that sent the row itself.
        """
        chooser, _result = self.rows()
        self.assertEqual(chooser.OnGetEA(0), chooser.items[0][-1])
        self.assertEqual((chooser.defcolor, 0), chooser.OnGetLineAttr(0))
        saved = self.pci_chooser.ida_compat.jump_to
        try:
            jumped = []
            self.pci_chooser.ida_compat.jump_to = lambda ea: jumped.append(ea) or True
            self.assertEqual(chooser.OnSelectLine([0]), chooser.OnSelectLine(0))
            self.assertEqual([chooser.OnGetEA(0)] * 2, jumped)
        finally:
            self.pci_chooser.ida_compat.jump_to = saved

    def test_a_multiple_selection_chooser_is_refreshed_with_a_list(self):
        """``OnRefresh(sel)``: a list for ``CH_MULTI``, a row for the other kind.

        The wrapper has two classes and two signatures -- ``refresh(sizevec_t *)``
        (py_kernwin_choose.hpp:847-850) and ``refresh(ssize_t)`` -- and the mock
        handed the integer to both until round 193.
        """
        import ida_kernwin
        seen = []

        class Multi(ida_kernwin.Choose):
            def OnGetSize(self):
                return 1

            def OnGetLine(self, n):
                return ["x"]

            def OnRefresh(self, sel):
                seen.append(sel)
                return True

        chooser = Multi("t", [["c", 1]], flags=ida_kernwin.CH_MULTI)
        chooser.Refresh()
        single = Multi("t", [["c", 1]], flags=0)
        single.Refresh()
        self.assertEqual([[-1], -1], seen)

    def test_a_closed_list_is_forgotten(self):
        """``OnClose()`` takes the list out of the session's record -- if it is
        still the one the record names."""
        chooser, _result = self.rows()
        self.assertIs(chooser, self.pci_chooser.CURRENT["chooser"])
        chooser.OnClose()
        self.assertIsNone(self.pci_chooser.CURRENT["chooser"])

    def test_closing_a_list_that_is_not_the_recorded_one_leaves_it(self):
        """The record names the list of *this* database: closing another one
        (or a copy of the same list) must not forget it."""
        chooser, _result = self.rows()
        other = self.pci_chooser.pci_chooser_t("[PyClassInformer] 0 vftables", {})
        self.pci_chooser.CURRENT["chooser"] = chooser
        other.OnClose()
        self.assertIs(chooser, self.pci_chooser.CURRENT["chooser"])

    def test_a_row_that_is_missing_from_the_tree_has_no_directory(self):
        """``mc_tree_t.OnSelectionChange`` skips an inode the tree does not have.

        Unpacking the ``None`` ``get_name_idx()`` answers would be a
        ``TypeError`` inside a UI callback (round 163).
        """
        img, _expected = harness.build(harness.SI_CLASSES, x64=True)
        result = harness.quiet(harness.parse, img)
        tree = harness.quiet(self.mc_tree.show_mc_tree_t, result, {})
        asked = []
        tree.dirspec.get_name_idx = lambda inode: asked.append(inode) or None
        tree.OnSelectionChange(0)             # must not raise
        self.assertEqual([0], asked)

    def test_the_tree_is_a_single_selection_chooser(self):
        """The tree's flags, which decide what its callbacks are handed.

        ``OnGetLineAttr`` had an ``isinstance(n, list)`` unwrap that no run could
        reach: the tree sets ``TREE_FLAGS | CH_ATTRS`` and *not* ``CH_MULTI``, so
        IDA passes an integer -- and the row callbacks of the result list, which
        *is* multiple-selection, are handed an integer as well
        (py_kernwin_choose.hpp:484-485).  Only a *selection* callback is handed
        the list of rows.  The two dead lines are gone (round 193), and this holds
        the reason: if the tree ever becomes multi-select, the unwrap belongs in
        the callbacks that take a selection, not in the ones that take a row.
        """
        import ida_kernwin
        img, _expected = harness.build(harness.SI_CLASSES, x64=True)
        result = harness.quiet(harness.parse, img)
        tree = harness.quiet(self.mc_tree.show_mc_tree_t, result, {})
        self.assertEqual(self.mc_tree.TREE_FLAGS & ida_kernwin.CH_MULTI, 0)
        # the flags the chooser was built with: the tree adds CH_ATTRS, which is
        # what makes IDA ask for a row's colour at all
        self.assertTrue(tree.flags & ida_kernwin.CH_ATTRS)
        self.assertEqual((tree.colors[0], 0), tree.OnGetLineAttr(0))

    def test_a_selection_in_another_folder_moves_the_cached_inode(self):
        """``OnSelectionChange`` follows IDA when the entry was moved.

        The tree caches a path per inode; a drag into another folder makes the
        cached path wrong, and the callback repairs it -- the branch no run had
        taken, because no test ever moved a row (round 193).
        """
        img, _expected = harness.build(harness.SI_CLASSES, x64=True)
        result = harness.quiet(harness.parse, img)
        tree = harness.quiet(self.mc_tree.show_mc_tree_t, result, {})
        moved = []
        tree.dirspec.get_name_idx = lambda inode: ("/classes/", "Dog")
        saved = self.mc_tree.dirtree_utils.get_parent_dir_by_inode
        self.mc_tree.dirtree_utils.get_parent_dir_by_inode = \
            lambda dirtree, inode: "/classes/Animal"
        tree.dirspec.update_parent_dir = lambda inode, folder: moved.append(
            (inode, folder))
        try:
            tree.OnSelectionChange(0)
        finally:
            self.mc_tree.dirtree_utils.get_parent_dir_by_inode = saved
        self.assertEqual([(0, "/classes/Animal/")], moved)

    def test_a_selection_that_did_not_move_is_left_alone(self):
        img, _expected = harness.build(harness.SI_CLASSES, x64=True)
        result = harness.quiet(harness.parse, img)
        tree = harness.quiet(self.mc_tree.show_mc_tree_t, result, {})
        moved = []
        tree.dirspec.get_name_idx = lambda inode: ("/classes/", "Dog")
        saved = self.mc_tree.dirtree_utils.get_parent_dir_by_inode
        self.mc_tree.dirtree_utils.get_parent_dir_by_inode = \
            lambda dirtree, inode: "/classes"
        tree.dirspec.update_parent_dir = lambda inode, folder: moved.append(inode)
        try:
            tree.OnSelectionChange(0)
        finally:
            self.mc_tree.dirtree_utils.get_parent_dir_by_inode = saved
        self.assertEqual([], moved)

    def test_the_renamers_take_a_call_that_carries_no_counters(self):
        """``rename_vfuncs()``/``rename_vftable_ref_funcs()`` default to none.

        Both take ``counters=None`` and make their own dict, and the classifier
        always passes one: the two lines were among the statements §12 of
        `docs/inventory.md` lists as executed by no run (round 219).
        """
        import pyclassinformer.method_classifier as mc
        img, _expected = harness.build(harness.SI_CLASSES, x64=True)
        result = harness.quiet(harness.parse, img)
        paths = mc.get_base_classes(result)
        harness.quiet(mc.rename_vfuncs, paths, result)
        harness.quiet(mc.rename_vftable_ref_funcs, paths, result)
        self.assertTrue(paths)

    def test_a_refused_flag_with_no_counter_dict_is_still_said(self):
        """``_flag_refused(ea, None)`` counts in a dict of its own and prints."""
        import pyclassinformer.method_classifier as mc
        _answer, out = harness.capture_stdout(mc._flag_refused, 0x1000, None)
        self.assertIn("IDA refused to mark the function at 0x1000", out)
        self.assertIn("it is still user code", out)

    # -- the classifier's fallback for data without `refeas` --------------
    def test_the_classifier_reads_the_xrefs_when_the_data_has_none(self):
        """A caller that passes data from an older version has no ``refeas``.

        ``method_classifier.get_ref_funcs()`` then asks the database for the data
        references to the vftable -- the branch (`method_classifier.py:90-97`)
        that no run had ever executed: the two call sites and the one test that
        read it all pass a parse result, whose ``refeas`` is there.
        """
        import idautils
        import pyclassinformer.method_classifier as mc
        img, _expected = harness.build(harness.SI_CLASSES, x64=True)
        result = harness.quiet(harness.parse, img)
        vftable = sorted(result)[0]
        col = result[vftable]
        wanted = sorted(col.refeas)
        self.assertTrue(wanted, "the fixture should have constructors")
        # a duplicate, and a reference into no function: both are dropped
        xrefs = wanted + wanted[:1] + [vftable]
        saved = idautils.DataRefsTo
        try:
            idautils.DataRefsTo = lambda ea, flags=0: iter(xrefs)
            col.refeas = []                   # what an older version passes
            self.assertEqual(wanted, mc.get_ref_funcs(result, vftable))
            idautils.DataRefsTo = lambda ea, flags=0: iter([vftable])
            self.assertEqual([], mc.get_ref_funcs(result, vftable))
        finally:
            idautils.DataRefsTo = saved
            harness.reset_modules()

    def test_the_model_answers_the_data_walk_the_fallback_stands_on(self):
        """The mock's own ``DataRefsTo()``, which only a patched copy had run.

        The fallback test below replaces it (`idautils.DataRefsTo = lambda ...`),
        so the model's walk over the reference store was never executed by
        anything: the round-215 measurement of `tests/mock_ida` found it among
        the twenty-two model functions no line reached then (twenty-one now),
        and a model that is only ever replaced cannot be wrong in a way a test
        would see.  Asking it
        directly found that it was: the real function yields from
        ``xrefblk_t.drefs_to()`` (idautils.py:80-94), the generator `xref.i:43`
        builds from ``get_first_dref_to()``/``get_next_dref_to()`` yields the
        from-address of *every* data reference type (`dr_O` = 1 through `dr_I` =
        5, xref.hpp:66-84), and the model asked for ``dr_O`` alone -- so the
        write reference a constructor makes to the vftable was dropped.
        """
        import idautils
        import pyclassinformer.method_classifier as mc
        img, _expected = harness.build(harness.SI_CLASSES, x64=True)
        result = harness.quiet(harness.parse, img)
        vftables = sorted(result)
        vftable = vftables[0]
        #: one constructor from each of the fixture's two classes: the model
        #: must answer both, whichever kind of reference each one is
        first = sorted(result[vftables[0]].refeas)[0]
        second = sorted(result[vftables[1]].refeas)[0]
        img.img.add_xref(first, vftable, 1)     # dr_O: a data offset
        img.img.add_xref(second, vftable, 2)    # dr_W: a data write
        img.img.add_xref(vftable, first, 0x12)  # fl_CF: code, not data
        self.assertEqual({first, second}, set(idautils.DataRefsTo(vftable)))
        #: and the package's fallback, which is where the model is used
        result[vftable].refeas = []
        self.assertEqual({first, second}, set(mc.get_ref_funcs(result, vftable)))

    def test_data_that_still_has_its_refeas_is_answered_from_them(self):
        import pyclassinformer.method_classifier as mc
        img, _expected = harness.build(harness.SI_CLASSES, x64=True)
        result = harness.quiet(harness.parse, img)
        vftable = sorted(result)[0]
        col = result[vftable]
        self.assertEqual(list(col.refeas), mc.get_ref_funcs(result, vftable))


class TestEveryExportLabelATestQuotes(unittest.TestCase):
    """A menu label a test quotes is one of the three the chooser registers.

    Round 201: three tests in `test_qtutils` read `... report as text.` -- one
    period where the chooser writes an ellipsis -- and nothing noticed, because
    the label is a string constant on both sides and a constant that no test
    compares with the chooser is free to drift.  The three labels share a
    prefix, which is what makes the rule mechanical: a constant that starts
    with it must be one of the registered labels, the `{}` template with one of
    the three words in it, or that label cut short with `...`.

    The other menu entries (`Yet Another RTTI Parser`, `Preview ...`) are
    checked where they are registered: `test_the_three_export_actions_are_
    registered` compares the label with `ida_kernwin.ACTIONS[name].label`, and
    `tests/test_port.py` holds the words the report and the port file use.  The
    family with a shared prefix is the one a reader can get wrong by one
    character and by memory alone.
    """

    PREFIX = "PyClassInformer: Export RTTI report as "

    def labels(self):
        import pyclassinformer.pci_chooser as chooser
        return [label for _name, label, _fmt in chooser.EXPORT_ACTIONS]

    def test_no_test_writes_a_label_the_chooser_does_not_write(self):
        import ast
        labels = self.labels()
        self.assertEqual(3, len(labels))
        bad = []
        for path in sorted(os.listdir(harness.HERE)):
            if not (path.startswith("test_") and path.endswith(".py")):
                continue
            with open(os.path.join(harness.HERE, path), encoding="utf-8") as handle:
                tree = ast.parse(handle.read(), path)
            for node in ast.walk(tree):
                if not isinstance(node, ast.Constant):
                    continue
                text = node.value
                if not isinstance(text, str) or not text.startswith(self.PREFIX):
                    continue
                if text == self.PREFIX:   # this rule's own prefix
                    continue
                if text in labels:
                    continue
                if "{}" in text and any(
                        text.replace("{}", word) in labels
                        for word in ("JSON", "CSV", "text")):
                    continue
                if text.endswith("...") and any(
                        label.startswith(text[:-3]) for label in labels):
                    continue
                bad.append("{}:{}: {!r}".format(path, node.lineno, text))
        self.assertEqual([], bad, "a label no action writes:\n" + "\n".join(bad))


class TestExportActions(unittest.TestCase):
    """The export actions of the result list: registered, in the menu, and
    removed when the plugin is unloaded."""

    def setUp(self):
        harness.reset_modules()
        import pyclassinformer.pci_chooser as pci_chooser
        self.chooser = pci_chooser
        # the module registers them when it is imported; a reset clears the
        # registries of the mock, so register them the way the plugin does
        pci_chooser.register_export_actions(register=True)

    def test_the_three_export_actions_are_registered(self):
        import ida_kernwin
        self.assertEqual(len(self.chooser.EXPORT_ACTIONS), 3)
        for name, label, fmt in self.chooser.EXPORT_ACTIONS:
            self.assertIn(name, ida_kernwin.ACTIONS, name)
            self.assertEqual(ida_kernwin.ACTIONS[name].label, label)
            self.assertIn(("PyClassInformer/", name), ida_kernwin.MENU_ATTACHMENTS)
            self.assertEqual(label, "PyClassInformer: Export RTTI report as {}...".format(
                {"json": "JSON", "csv": "CSV", "txt": "text"}[fmt]))

    def test_registering_twice_does_not_duplicate_the_menu_entries(self):
        """The plugin may be reloaded: one menu entry per action, always."""
        import ida_kernwin
        self.chooser.register_export_actions(register=True)
        for name, _, _ in self.chooser.EXPORT_ACTIONS:
            self.assertEqual(
                len([m for m in ida_kernwin.MENU_ATTACHMENTS if m[1] == name]), 1, name)

    def test_the_actions_are_gone_after_unregistering(self):
        import ida_kernwin
        self.chooser.register_export_actions(register=False)
        for name, _, _ in self.chooser.EXPORT_ACTIONS:
            self.assertNotIn(name, ida_kernwin.ACTIONS)
            self.assertNotIn(("PyClassInformer/", name), ida_kernwin.MENU_ATTACHMENTS)

    def test_they_are_in_the_context_menu_of_the_list(self):
        import ida_kernwin
        img, expected = harness.build(harness.SI_CLASSES, x64=True)
        result = harness.quiet(harness.parse, img)
        chooser = self.chooser.show_pci_chooser_t(result)
        del ida_kernwin.POPUP_ATTACHMENTS[:]
        chooser.OnPopup(chooser, "popup_handle")
        attached = [name for widget, handle, name in ida_kernwin.POPUP_ATTACHMENTS]
        for name, _, _ in self.chooser.EXPORT_ACTIONS:
            self.assertIn(name, attached)

    def test_an_action_without_data_says_so(self):
        import pyclassinformer.pci_report as pci_report
        pci_report.remember(None)
        self.chooser.CURRENT["chooser"] = None
        action = self.chooser.export_action_t("json")
        _, output = harness.capture_stdout(action.activate, None)
        self.assertIn("Nothing to export", output)

    def test_a_list_whose_rows_cannot_be_read_exports_nothing(self):
        """The window outlives the database it was built from, and raises.

        ``CURRENT["chooser"]`` keeps the last list; asking it for its rows after
        the database is gone raises rather than answering None, and the answer
        has to be the same one as "no list at all" -- the sentence a person can
        act on -- instead of a traceback from a menu entry (round 158).
        """
        import pyclassinformer.pci_chooser as pci_chooser
        import pyclassinformer.pci_report as pci_report
        pci_report.remember(None)

        class Gone(object):
            database = None

            @property
            def data(self):
                raise RuntimeError("the database is gone")

        pci_chooser.CURRENT["chooser"] = Gone()
        try:
            action = pci_chooser.export_action_t("json")
            answer, out = harness.capture_stdout(action.activate, None)
        finally:
            pci_chooser.CURRENT["chooser"] = None
        self.assertEqual(answer, 1)
        self.assertIn("Nothing to export", out)

    def test_a_list_of_another_database_is_not_exported(self):
        """A window can outlive the ``File > Open`` that showed another database.

        Its rows are still the old database's addresses and classes, and an
        export that wrote them would carry A's report under B's menu (round 140).
        """
        import ida_kernwin
        import ida_loader
        import pyclassinformer.pci_report as pci_report
        img, _expected = harness.build(harness.SI_CLASSES, x64=True)
        result = harness.quiet(harness.parse, img)
        pci_report.remember(result)
        self.chooser.show_pci_chooser_t(result)
        target = os.path.join(tempfile.mkdtemp(), "another.json")
        saved_answer = ida_kernwin.FILE_ANSWER["value"]
        saved_path = ida_loader.IDB_PATH
        ida_loader.IDB_PATH = "/tmp/another-database.i64"
        ida_kernwin.FILE_ANSWER["value"] = target
        try:
            action = self.chooser.export_action_t("json")
            _, out = harness.capture_stdout(action.activate, None)
            written = os.path.exists(target)
        finally:
            ida_loader.IDB_PATH = saved_path
            ida_kernwin.FILE_ANSWER["value"] = saved_answer
        self.assertFalse(written, "the rows of another database were exported")
        self.assertIn("the last run was in another database", out)

    def test_the_report_of_another_database_is_not_exported_from_the_chooser(self):
        """The export action's fallback is ``last_result()``, not the session's.

        "No chooser and no run here" is not the same as "never ran" when the
        plugin *was* run -- in another database (round 139).
        """
        import ida_loader
        import pyclassinformer.pci_report as pci_report
        img, _expected = harness.build(harness.SI_CLASSES, x64=True)
        result = harness.quiet(harness.parse, img)
        pci_report.remember(result)
        self.chooser.CURRENT["chooser"] = None
        action = self.chooser.export_action_t("json")
        saved = ida_loader.IDB_PATH
        ida_loader.IDB_PATH = "/tmp/another-database.i64"
        try:
            _, out = harness.capture_stdout(action.activate, None)
        finally:
            ida_loader.IDB_PATH = saved
        self.assertIn("the last run was in another database", out)

    def test_a_second_load_of_the_plugin_says_nothing(self):
        """A False for an action this session registered is "already there".

        IDA loads a plugin again when its file changes, and ``register_action()``
        then answers False because the name is taken -- by this plugin.  That is
        not a failure, and saying so would be wrong (round 88).
        """
        _, out = harness.capture_stdout(self.chooser.register_export_actions, True)
        self.assertEqual(out, "")

    def test_an_answer_of_false_is_read(self):
        """``register_action()`` is "``\\return`` success" (kernwin.hpp:5645, :5647).

        A False is not an exception: it is the ordinary answer when the name is
        already in use.  The old code waited for an exception, so a menu entry
        IDA refused was simply missing from the PyClassInformer menu (round 88).
        """
        import ida_kernwin
        import pyclassinformer.ida_compat as ida_compat
        saved = ida_kernwin.register_action
        ida_kernwin.register_action = lambda desc: False
        try:
            ok, why = ida_compat.register_menu_action(
                "pyclassinformer:round88a", "Round 88", None, "PyClassInformer/", 0)
        finally:
            ida_kernwin.register_action = saved
            ida_compat._registry()["actions"].discard("pyclassinformer:round88a")
        self.assertFalse(ok)
        self.assertIn("another action may already be using that name", why)
        self.assertNotIn("pyclassinformer:round88a", ida_kernwin.MENU_ATTACHMENTS)

    def test_a_name_that_cannot_be_taken_back_is_reported(self):
        """The retry is a call of its own: it can raise, and then the caller says so."""
        import ida_kernwin
        import pyclassinformer.ida_compat as ida_compat
        name = "pyclassinformer:round104a"
        saved_register = ida_kernwin.register_action
        saved_unregister = ida_kernwin.unregister_action

        def refused(desc):
            return False

        def cannot_be_unregistered(aname):
            raise RuntimeError("there is no action called " + aname)

        ida_kernwin.register_action = refused
        ida_kernwin.unregister_action = cannot_be_unregistered
        try:
            ok, why = ida_compat.register_menu_action(
                name, "Round 104", None, "PyClassInformer/", 0)
        finally:
            ida_kernwin.register_action = saved_register
            ida_kernwin.unregister_action = saved_unregister
            ida_compat._registry()["actions"].discard(name)
        self.assertFalse(ok)
        self.assertIn("another action may already be using that name", why)

    def test_an_entry_that_cannot_be_added_is_undone(self):
        """The SDK's own helper does the cleanup: ``kernwin.hpp:5821-5827``.

        "if ( !attach_action_to_menu(...) ) { unregister_action(name); return
        false; }" -- an action that never reached a menu is a name nobody can
        invoke, so it is not left registered.
        """
        import ida_kernwin
        import pyclassinformer.ida_compat as ida_compat
        saved = ida_kernwin.attach_action_to_menu
        name = "pyclassinformer:round88b"
        ida_kernwin.attach_action_to_menu = lambda path, aname, flags=0: False
        try:
            ok, why = ida_compat.register_menu_action(
                name, "Round 88", None, "PyClassInformer/", 0)
            still_registered = name in ida_kernwin.ACTIONS
        finally:
            ida_kernwin.attach_action_to_menu = saved
            ida_compat._registry()["actions"].discard(name)
            ida_compat._registry()["attaches"].discard(("PyClassInformer/", name))
            ida_kernwin.ACTIONS.pop(name, None)
        self.assertFalse(ok)
        self.assertIn("its menu entry could not be added", why)
        self.assertFalse(still_registered)

    def test_the_export_entries_are_reported_when_the_answer_is_no(self):
        """The whole path: a refused attach names every entry, once."""
        import ida_kernwin
        saved = ida_kernwin.attach_action_to_menu
        self.chooser.register_export_actions(register=False)
        self.chooser._REGISTER_FAILED.clear()
        ida_kernwin.attach_action_to_menu = lambda path, name, flags=0: False
        try:
            _, out = harness.capture_stdout(self.chooser.register_export_actions, True)
            _, again = harness.capture_stdout(self.chooser.register_export_actions, True)
            left = [name for name, _label, _fmt in self.chooser.EXPORT_ACTIONS
                    if name in ida_kernwin.ACTIONS]
        finally:
            ida_kernwin.attach_action_to_menu = saved
            self.chooser._REGISTER_FAILED.clear()
            self.chooser.register_export_actions(register=True)
        self.assertEqual(len([line for line in out.splitlines()
                              if "could not be registered" in line]),
                         len(self.chooser.EXPORT_ACTIONS))
        self.assertIn("its menu entry could not be added", out)
        self.assertEqual(left, [])              # not left half-registered
        self.assertEqual(again, "")             # and said once

    def test_a_refused_action_is_named(self):
        """A menu entry that did not make it must not just be missing."""
        import ida_kernwin
        saved = ida_kernwin.register_action
        self.chooser._REGISTER_FAILED.clear()

        def boom(desc):
            raise ValueError("the action is taken")

        ida_kernwin.register_action = boom
        try:
            _, out = harness.capture_stdout(self.chooser.register_export_actions, True)
        finally:
            ida_kernwin.register_action = saved
            self.chooser._REGISTER_FAILED.clear()
        lines = [l for l in out.splitlines() if "could not be registered" in l]
        # one line per action, and each line names the entry the user misses --
        # including the view entry of round 127, which is registered here too
        self.assertEqual(len(lines), len(self.chooser.EXPORT_ACTIONS) + 1)
        for name, label, _ in self.chooser.EXPORT_ACTIONS:
            self.assertTrue(
                len([l for l in lines if label in l]) == 1,
                "no warning named the action {}".format(label))
        self.assertIn("(ValueError: the action is taken)", lines[0])
        self.assertIn("PyClassInformer menu", lines[0])
        self.assertIn("[PyClassInformer] Warning:", lines[0])

    def test_the_registration_warning_is_said_once(self):
        import ida_kernwin
        saved = ida_kernwin.register_action
        self.chooser._REGISTER_FAILED.clear()

        def boom(desc):
            raise ValueError("the action is taken")

        ida_kernwin.register_action = boom
        try:
            _, first = harness.capture_stdout(self.chooser.register_export_actions, True)
            _, second = harness.capture_stdout(self.chooser.register_export_actions, True)
        finally:
            ida_kernwin.register_action = saved
            self.chooser._REGISTER_FAILED.clear()
        self.assertIn("could not be registered", first)
        self.assertEqual(second, "")

    def test_a_failed_unregister_says_nothing(self):
        """Nothing the user can see is missing at shutdown."""
        import ida_kernwin
        saved = ida_kernwin.unregister_action

        def boom(name):
            raise ValueError("already gone")

        ida_kernwin.unregister_action = boom
        try:
            _, out = harness.capture_stdout(self.chooser.register_export_actions, False)
        finally:
            ida_kernwin.unregister_action = saved
        self.assertEqual(out, "")

    def test_the_popup_order_is_the_three_port_actions(self):
        """``POPUP_PORT_ORDER`` names the ``what`` of the three port entries.

        ``_popup_entries()`` walks the order and *skips* a name
        ``PORT_ACTIONS`` does not have (``pci_chooser.py:236``), which is what
        a drift between the two hand-written lists would meet: one of the three
        port entries would leave the right-click menu without a word, and no
        test compared the lists (round 265).  The guard stays -- it is what a
        drift meets -- but a drift is now a failure here instead of a menu
        entry that is quietly not there.
        """
        import pyclassinformer.pci_chooser as pci_chooser
        import pyclassinformer.pci_port as pci_port
        # the same three, in the order round 103 gave the menu (which is not
        # the order ``PORT_ACTIONS`` registers them in): what matters is that no
        # name is on one side only
        self.assertEqual(set(pci_chooser.POPUP_PORT_ORDER),
                         {what for _name, _label, what in pci_port.PORT_ACTIONS})
        self.assertEqual(3, len(set(pci_chooser.POPUP_PORT_ORDER)))

    def test_a_refused_context_menu_is_said_once(self):
        import ida_kernwin
        saved = ida_kernwin.attach_action_to_popup
        self.chooser._POPUP_WARNED.clear()

        def boom(widget, handle, name):
            raise ValueError("no popup")

        ida_kernwin.attach_action_to_popup = boom
        try:
            _, first = harness.capture_stdout(self.chooser.pci_chooser_t.OnPopup,
                                              None, None, None)
            _, second = harness.capture_stdout(self.chooser.pci_chooser_t.OnPopup,
                                               None, None, None)
        finally:
            ida_kernwin.attach_action_to_popup = saved
            self.chooser._POPUP_WARNED.clear()
        # one sentence for the three entries, and not one per right-click
        self.assertEqual(first.count("[PyClassInformer] Warning:"), 1)
        self.assertIn("(ValueError: no popup)", first)
        self.assertIn("PyClassInformer menu", first)
        self.assertEqual(second, "")

    def test_a_popup_entry_that_answers_false_is_said(self):
        """``attach_action_to_popup()`` is "``\\return`` success" (kernwin.hpp:6088).

        A ``False`` is not an exception, and the old code only collected the
        exceptions: the context menu would be missing the export entries with
        nothing said (round 89).
        """
        import ida_kernwin
        saved = ida_kernwin.attach_action_to_popup
        self.chooser._POPUP_WARNED.clear()
        ida_kernwin.attach_action_to_popup = lambda widget, handle, name: False
        try:
            _, first = harness.capture_stdout(self.chooser.pci_chooser_t.OnPopup,
                                              None, None, None)
            _, second = harness.capture_stdout(self.chooser.pci_chooser_t.OnPopup,
                                               None, None, None)
        finally:
            ida_kernwin.attach_action_to_popup = saved
            self.chooser._POPUP_WARNED.clear()
        self.assertEqual(first.count("[PyClassInformer] Warning:"), 1)
        self.assertIn("attach_action_to_popup answered False", first)
        self.assertIn("The same entries are in the PyClassInformer menu", first)
        self.assertEqual(second, "")

    def test_a_reload_of_the_module_says_nothing(self):
        """A plugin reload re-executes this module; the entries stay.

        ``ida_idaapi.require()`` reloads what it is given -- "if it does exist,
        'reload()'s it" (py_idaapi.py:60) -- and ``_load_export_actions()`` does
        exactly that.  The record of what this session registered therefore
        lives outside the module (``ida_compat._registry()``): a module-level set
        came back empty on every reload and reported the plugin's own entries as
        somebody else's (round 89).
        """
        import importlib
        import ida_kernwin
        before = list(ida_kernwin.MENU_ATTACHMENTS)
        _, out = harness.capture_stdout(importlib.reload, self.chooser)
        self.assertEqual(out, "")
        self.assertEqual(ida_kernwin.MENU_ATTACHMENTS, before)
        for name, _label, _fmt in self.chooser.EXPORT_ACTIONS:
            self.assertIn(name, ida_kernwin.ACTIONS, name)

    def test_unloading_the_plugin_removes_them(self):
        import ida_kernwin
        import importlib
        import sys
        if harness.ROOT not in sys.path:
            sys.path.insert(0, harness.ROOT)
        plugin = importlib.import_module("pyclassinformer_plugin")
        entry = plugin.PLUGIN_ENTRY()
        entry.init()
        names = [name for name, _, _ in self.chooser.EXPORT_ACTIONS]
        for name in names:
            self.assertIn(name, ida_kernwin.ACTIONS)
        entry.term()
        for name in names:
            self.assertNotIn(name, ida_kernwin.ACTIONS)
            self.assertNotIn(("PyClassInformer/", name), ida_kernwin.MENU_ATTACHMENTS)


class TestWhatTheLoadSaysNow(unittest.TestCase):
    """Six handlers of the load, the menu and the teardown that said nothing.

    Each guards a call this plugin cannot repair: the icon file, the timer a
    previous load left running, the hook that enables the toolbar, the record of
    ``create_menu()``'s answer that the report quotes, the module-level hook
    that gives the entry its icon, and the icon update itself (which fires on
    every update of the action list, so it is said once).  Round 165 gave each a line, so a session
    where one of them failed no longer looks like a session where none did.
    """

    def setUp(self):
        harness.reset_modules()
        self.plugin = importlib.import_module("pyclassinformer_plugin")

    def tearDown(self):
        harness.reset_modules()

    def test_an_icon_that_cannot_be_loaded_is_said(self):
        import ida_kernwin
        saved = ida_kernwin.load_custom_icon

        def boom(**kwargs):
            raise RuntimeError("no pixmap")

        ida_kernwin.load_custom_icon = boom
        try:
            value, out = harness.capture_stdout(self.plugin._load_icon)
        finally:
            ida_kernwin.load_custom_icon = saved
        self.assertEqual(-1, value)
        self.assertIn("pci_icon.png", out, "the line says which file it wanted")
        self.assertIn("could not be loaded (no pixmap)", out)
        self.assertIn("The entries are there without it.", out)

    def test_a_timer_that_cannot_be_stopped_is_said(self):
        import ida_kernwin

        class Watch(object):
            def stop(self):
                raise RuntimeError("timer gone")

        setattr(ida_kernwin, self.plugin._WATCH, Watch())
        try:
            _value, out = harness.capture_stdout(self.plugin._stop_the_watch)
        finally:
            delattr(ida_kernwin, self.plugin._WATCH)
        self.assertIn("the timer of a previous load could not be stopped "
                      "(timer gone)", out)
        self.assertIn("It keeps calling what it was left with.", out)

    def test_a_toolbar_hook_that_cannot_be_installed_is_said(self):
        import ida_kernwin
        import pyclassinformer.qtutils as qtutils
        saved = qtutils.enable_toolbar_t

        def boom(name):
            raise RuntimeError("no ui hooks")

        entry = self.plugin.PLUGIN_ENTRY()
        qtutils.enable_toolbar_t = boom
        del ida_kernwin.MESSAGES[:]
        try:
            entry.attach_to_menu_and_toolbar()
        finally:
            qtutils.enable_toolbar_t = saved
            self.plugin.pci_plugmod_t().detatch_from_menu_and_toolbar()
        self.assertIsNone(entry.ph)
        self.assertTrue([line for line in ida_kernwin.MESSAGES
                         if "the toolbar hook could not be installed" in line],
                        ida_kernwin.MESSAGES)

    def test_an_answer_that_cannot_be_recorded_is_said(self):
        """The record lives on IDA's module; a SWIG module can refuse it."""

        class Refusing(object):
            def __init__(self):
                self.messages = []

            def __setattr__(self, name, value):
                if name == "messages":
                    object.__setattr__(self, name, value)
                    return
                raise RuntimeError("read only")

            def msg(self, text):
                self.messages.append(text)

        stub = Refusing()
        saved = self.plugin.ida_kernwin
        self.plugin.ida_kernwin = stub
        try:
            self.plugin.pci_plugin_t.make_the_menu()
        finally:
            self.plugin.ida_kernwin = saved
        self.assertTrue([line for line in stub.messages
                         if "could not be recorded (read only)" in line],
                        stub.messages)
        self.assertTrue([line for line in stub.messages
                         if "the report will not say which answer it gave" in line],
                        stub.messages)

    def test_a_hook_that_cannot_be_installed_is_said(self):
        """The module-level hook: without it the entry never gets an icon."""
        import ida_kernwin
        saved = ida_kernwin.UI_Hooks.hook

        def boom(self):
            if type(self).__name__ == "register_icon":
                raise RuntimeError("no ui hooks")
            return saved(self)

        ida_kernwin.UI_Hooks.hook = boom
        sys.modules.pop("pyclassinformer_plugin", None)
        try:
            module, out = harness.capture_stdout(
                lambda: importlib.import_module("pyclassinformer_plugin"))
        finally:
            ida_kernwin.UI_Hooks.hook = saved
        self.assertIsNone(module.ri)
        self.assertIn("could not be installed (no ui hooks)", out)
        self.assertIn("The menu entry has no icon.", out)

    def test_an_icon_that_cannot_be_set_is_said_once(self):
        """The hook fires on every update: one line, then the hook stays."""
        import ida_kernwin
        saved = ida_kernwin.update_action_icon

        def boom(action, icon):
            raise RuntimeError("no icon")

        hook = self.plugin.pci_plugin_t.register_icon()
        ida_kernwin.update_action_icon = boom
        try:
            _value, first = harness.capture_stdout(hook.updated_actions)
            _value, second = harness.capture_stdout(hook.updated_actions)
        finally:
            ida_kernwin.update_action_icon = saved
        self.assertIn("could not be set (no icon)", first)
        self.assertIn("The hook stays and tries again.", first)
        self.assertNotIn("could not be set", second)


class TestWhereTheEntriesAre(unittest.TestCase):
    """The JSON door has to be *findable*, and its absence explainable.

    A user was told there is a menu entry for the JSON import, looked for it in
    the result window, found none, and reported the entry as missing (round
    103).  Three things came out of that:

    * the entries of :mod:`pyclassinformer.pci_port` are in the context menu of
      the list as well, the import first -- the window shows the classes, so it
      is where a person looks;
    * a load *after* a load keeps them: IDA collects the previous plugin object
      at any time, and its ``__del__`` ran after the new ``init()`` and took the
      new entries out of the menu again.  The hotkey still worked, so the
      plugin looked loaded and had no entries at all;
    * ``report_menu_entries()`` answers "where is it" in one line per entry,
      from the session's own record.
    """

    def setUp(self):
        harness.reset_modules()
        self.plugin = importlib.import_module("pyclassinformer_plugin")
        self.entry = self.plugin.PLUGIN_ENTRY()
        self.entry.init()

    def tearDown(self):
        self.entry.term()
        harness.reset_modules()

    def test_the_hotkey_entry_runs_the_plugin_it_belongs_to(self):
        """``exec_pci_action.activate``/``update`` (round 191).

        IDA calls both when the menu entry or ``Alt+Shift+L`` is used; no run had
        ever executed either body, so the way an entry asks its plugin to run was
        unproven.  ``activate`` holds a *weak* reference: a plugin that IDA has
        already collected is a ``None``, and that must not be an error.
        """
        import ida_kernwin
        ran = []

        class Plugin(object):
            class plugin_mod(object):
                @staticmethod
                def run(arg):
                    ran.append(arg)

        plugin = Plugin()                     # the caller keeps it alive
        action = self.entry.exec_pci_action(plugin)
        self.assertEqual(ida_kernwin.AST_ENABLE_ALWAYS, action.update(None))
        action.activate(None)                 # the context is not read
        self.assertEqual([None], ran)

    def test_an_entry_whose_plugin_is_gone_does_nothing(self):
        import gc

        class Plugin(object):
            """A plugin IDA has already collected."""
        plugin = Plugin()
        action = self.entry.exec_pci_action(plugin)
        del plugin
        gc.collect()
        self.assertIsNone(action.v())
        action.activate(None)                 # must not raise

    def test_the_export_entry_is_always_enabled(self):
        """``export_action_t.update`` -- the third ``update()`` no run had taken."""
        import ida_kernwin
        import pyclassinformer.pci_chooser as pci_chooser
        action = pci_chooser.export_action_t("json")
        self.assertEqual(ida_kernwin.AST_ENABLE_ALWAYS, action.update(None))

    def test_the_context_menu_offers_the_import_first(self):
        import pyclassinformer.pci_chooser as pci_chooser
        import pyclassinformer.pci_port as pci_port
        entries = pci_chooser.popup_entries()
        names = [name for name, _label in entries]
        import_name = [name for name, _label, what in pci_port.PORT_ACTIONS
                       if what == "apply"][0]
        self.assertEqual(names[0], import_name)
        # all three port entries, then all three export ones, then the view entry
        # of round 127 (the list itself: hide the library classes)
        self.assertEqual(names[3:6], [name for name, _l, _f in pci_chooser.EXPORT_ACTIONS])
        self.assertEqual(names[6:], [name for name, _l, _w in pci_chooser.VIEW_ACTIONS])
        self.assertEqual(len(names), 7)

    def test_the_popup_attaches_them_all(self):
        import ida_kernwin
        import pyclassinformer.pci_chooser as pci_chooser
        img, _expected = harness.build(harness.SI_CLASSES, x64=True)
        result = harness.quiet(harness.parse, img)
        chooser = pci_chooser.show_pci_chooser_t(result)
        del ida_kernwin.POPUP_ATTACHMENTS[:]
        chooser.OnPopup(chooser, "popup_handle")
        attached = [name for _widget, _handle, name in ida_kernwin.POPUP_ATTACHMENTS]
        self.assertEqual(attached, [name for name, _l in pci_chooser.popup_entries()])

    def test_without_the_port_module_the_export_entries_are_still_offered(self):
        """A chooser opens even when the parser cannot be imported."""
        import sys
        import pyclassinformer.pci_chooser as pci_chooser
        saved = sys.modules.get("pyclassinformer.pci_port")
        sys.modules["pyclassinformer.pci_port"] = None   # `import` raises
        try:
            names = [name for name, _label in pci_chooser.popup_entries()]
        finally:
            if saved is None:
                del sys.modules["pyclassinformer.pci_port"]
            else:
                sys.modules["pyclassinformer.pci_port"] = saved
        self.assertEqual(names, [name for name, _l, _f in pci_chooser.EXPORT_ACTIONS]
                         + [name for name, _l, _w in pci_chooser.VIEW_ACTIONS])

    def test_the_context_menu_of_a_window_the_old_copy_opened(self):
        """A reload does not close the result list: its menu must still work.

        The chooser was made by the previous copy, and ``OnPopup()`` asks for
        ``popup_entries()`` -- names, which the new copy has just re-registered
        with handlers of its own (round 105).
        """
        import ida_kernwin
        import pyclassinformer.pci_chooser as pci_chooser
        img, _expected = harness.build([harness.SI_CLASSES[0]], x64=True)
        result = harness.quiet(harness.parse, img)
        chooser = pci_chooser.show_pci_chooser_t(result)
        self.entry.init()                      # a reload, with the window open
        del ida_kernwin.POPUP_ATTACHMENTS[:]
        chooser.OnPopup(None, object())
        names = [name for _widget, _handle, name in ida_kernwin.POPUP_ATTACHMENTS]
        self.assertEqual(names, [name for name, _label in pci_chooser.popup_entries()])
        for name in names:
            self.assertIn(name, ida_kernwin.ACTIONS)

    def test_the_report_says_where_each_entry_is(self):
        value, out = harness.capture_stdout(self.plugin.report_menu_entries)
        self.assertIsNone(value)
        lines = out.splitlines()
        self.assertIn("loaded from", lines[0])
        # the header of the record itself: no assertion named it until round 181,
        # where the sentence walk was found to have accepted a paragraph about an
        # old bug (and, after that was fixed, an unrelated phrase that happens to
        # share twelve letters) as proof that a test reads it
        self.assertIn("the entries of this session:", out)
        # one line per entry, and every line says the entry is in the menu
        entries = [line for line in lines if line.startswith("  ")]
        self.assertEqual(len(entries), len(self.plugin._menu_entries()))
        for line in entries:
            self.assertIn("in the menu", line)
        self.assertIn("PyClassInformer: Import the RTTI names from a JSON file...",
                      out)
        self.assertIn("right-click menu", out)

    def test_the_report_names_an_entry_that_is_not_there(self):
        """``_menu_entries()`` is ``(where, label, name)``; unregister by name."""
        import ida_kernwin
        import pyclassinformer.ida_compat as ida_compat
        import pyclassinformer.pci_chooser as pci_chooser
        for where, _label, name in self.plugin._menu_entries():
            ida_compat.unregister_menu_action(name, where)
        # the view entries are not menu entries: they are still registered here,
        # and the plugin's term() is what takes them down (round 127)
        self.assertEqual(sorted(ida_kernwin.ACTIONS),
                         sorted(name for name, _l, _w in pci_chooser.VIEW_ACTIONS))
        _value, out = harness.capture_stdout(self.plugin.report_menu_entries)
        self.assertIn("not registered -- the Output window says what IDA answered",
                      out)
        self.assertNotIn(" in the menu", out)

    def test_a_second_load_keeps_the_entries(self):
        """The old load's teardown must not take the new load's entries away."""
        import ida_kernwin
        import pyclassinformer.pci_chooser as pci_chooser
        before = sorted(ida_kernwin.ACTIONS)
        self.entry.init()          # the same plugin object loaded again
        self.assertEqual(sorted(ida_kernwin.ACTIONS), before)
        self.assertEqual(len(ida_kernwin.MENU_ATTACHMENTS),
                         len(self.plugin._menu_entries()))
        # ... and the *previous* plugmod's __del__ is the real case: it is
        # collected here, after the new init has registered everything.  The
        # view entries have no menu attachment, so they are counted apart
        self.assertEqual(len(ida_kernwin.ACTIONS),
                         len(self.plugin._menu_entries()) + len(pci_chooser.VIEW_ACTIONS))

    def test_a_new_load_owns_the_entries_until_it_is_unloaded(self):
        import ida_kernwin
        import pyclassinformer.ida_compat as ida_compat
        self.entry.term()
        self.assertEqual(ida_kernwin.ACTIONS, {})
        self.assertEqual(ida_kernwin.MENU_ATTACHMENTS, [])
        # the *record* has to go with them, or a reload's False is read as
        # "attached by an earlier load" and the entry never comes back -- for
        # the plugin's own entry as much as for the six others
        for name, _label, _where in (("pyclassinformer:execute", "", ""),
                                     ("pyclassinformer:port_apply", "", ""),
                                     ("pyclassinformer:export_json", "", "")):
            self.assertEqual((False, False),
                             ida_compat.menu_action_state(name, "PyClassInformer/"),
                             name)

    def test_the_owner_is_marked_while_a_load_is_in_progress(self):
        """``init()`` claims the entries *before* it registers them.

        An old plugmod collected in the middle of a load finds ``False`` in the
        owner and leaves the entries alone; without the mark it would find
        itself and take out what the new load has just put in.
        """
        seen = []
        original = self.entry.attach_to_menu_and_toolbar

        def observe():
            seen.append(self.plugin._entry_owner())
            return original()

        self.entry.attach_to_menu_and_toolbar = observe
        try:
            self.entry.init()
        finally:
            del self.entry.attach_to_menu_and_toolbar
        self.assertEqual(seen, [False])
        self.assertIs(self.plugin._entry_owner(), self.entry.plugin_mod)

    def test_entries_taken_out_during_the_load_are_put_back(self):
        """The screenshot of round 111: three entries of seven were left.

        A copy written before the owner record (round 103) removes all seven
        from its own teardown, and IDA collects that object *while* the new
        init() is registering: what was registered before that moment is gone,
        what came after survives.  The user saw exactly the three export ones.

        The thief here is ``ida_compat.unregister_menu_action()``, which also
        clears the session's record -- and that is *not* what a copy written
        before round 103 does: it calls ``ida_kernwin`` directly, and the record
        goes on saying "attached" (round 112).  This test passed because of
        that, and the one below is the real thief.
        """
        import ida_kernwin
        import pyclassinformer.ida_compat as ida_compat
        real = self.plugin._load_export_actions
        done = []

        def export_with_an_old_teardown():
            if not done:                      # the old object is collected once
                done.append(True)
                for name in ("pyclassinformer:execute", "pyclassinformer:port_save",
                             "pyclassinformer:port_check", "pyclassinformer:port_apply"):
                    ida_compat.unregister_menu_action(name, "PyClassInformer/")
            return real()

        self.plugin._load_export_actions = export_with_an_old_teardown
        try:
            _value, out = harness.capture_stdout(self.entry.init)
        finally:
            self.plugin._load_export_actions = real
        self.assertIn("had been taken out while this load was running", out)
        self.assertIn("they are back now", out)
        self.assertEqual(self.plugin.pci_plugin_t.missing_entries(self.entry), [])
        self.assertEqual(len(ida_kernwin.MENU_ATTACHMENTS), 7)
        self.assertIn("The JSON entries (import, preview, save) are in the PyClassInformer menu", out)

    def test_entries_that_cannot_be_put_back_are_said_to_be_missing(self):
        """A teardown that keeps taking them out: say so, do not claim them.

        No number of passes can beat a thief that is still there; the message
        says how many are still out and the banner does not claim all seven
        (rounds 110 and 113).

        The thief sits on the step that registers the plugin's own entry and
        takes it out again right after the registration -- a copy of the plugin
        that is still alive would do that at any moment.  (Round 111's version
        of this test put the thief inside ``_load_export_actions``, which the
        repair no longer calls when no *export* entry is missing.)
        """
        import ida_kernwin

        def register_and_lose_the_plugin_entry(only=()):
            self.plugin.pci_plugin_t.attach_to_menu_and_toolbar(
                self.entry, only)
            ida_kernwin.detach_action_from_menu("PyClassInformer/",
                                                "pyclassinformer:execute")
            ida_kernwin.unregister_action("pyclassinformer:execute")

        real = self.entry.attach_to_menu_and_toolbar
        self.entry.attach_to_menu_and_toolbar = register_and_lose_the_plugin_entry
        try:
            _value, out = harness.capture_stdout(self.entry.init)
        finally:
            self.entry.attach_to_menu_and_toolbar = real
        self.assertIn("could not be put back", out)
        self.assertNotIn("The JSON entries (import, preview, save) are in the PyClassInformer menu",
                         out)
        self.assertIn("Only 6 of the 7 entries are in the PyClassInformer menu", out)

    def test_a_normal_load_has_nothing_to_put_back(self):
        """``missing_entries()`` is empty and nothing is said about a repair."""
        _value, out = harness.capture_stdout(self.entry.init)
        self.assertEqual(self.plugin.pci_plugin_t.missing_entries(self.entry), [])
        self.assertNotIn("had been taken out while this load was running", out)

    def test_the_repair_sees_a_teardown_that_leaves_the_record_alone(self):
        """The real thief of round 112: a copy written before round 103.

        It takes the entries down through ``ida_kernwin`` --
        ``detach_action_from_menu()`` and ``unregister_action()`` -- which the
        session's record never hears about.  The repair of round 111 asked the
        record, found nothing missing, said nothing, and the user's menu stayed
        at three entries out of seven.
        """
        import ida_kernwin
        import pyclassinformer.ida_compat as ida_compat
        taken = ("pyclassinformer:execute", "pyclassinformer:port_save",
                 "pyclassinformer:port_check", "pyclassinformer:port_apply")
        for name in taken:
            ida_kernwin.detach_action_from_menu("PyClassInformer/", name)
            ida_kernwin.unregister_action(name)
        # the record still claims them: that is the whole difficulty
        for name in taken:
            self.assertEqual(ida_compat.menu_action_state(name, "PyClassInformer/"),
                             (True, True), name)
        self.assertEqual(sorted(self.plugin.pci_plugin_t.missing_entries(self.entry)),
                         sorted(taken))
        self.assertEqual(self.entry.put_the_entries_back(), len(taken))
        self.assertEqual(self.plugin.pci_plugin_t.missing_entries(self.entry), [])
        self.assertEqual(len(ida_kernwin.MENU_ATTACHMENTS), 7)
        for name in taken:
            self.assertIn(name, ida_kernwin.ACTIONS)

    def test_a_teardown_that_leaves_the_record_alone_is_seen_during_the_load(self):
        """The same thief, this time landing in the middle of ``init()``.

        The shape of the user's menu: whatever was registered before the
        teardown is gone, whatever came after survives -- four of seven here,
        because the strike lands between the export entries and the port ones.
        Which three survive depends on the order the copy that is *running*
        registers them, which is why the report prints the version and the date
        of the file it was read from.
        """
        import ida_kernwin
        real = self.plugin._load_port_actions
        done = []

        def ports_with_a_pre_103_teardown():
            if not done:
                done.append(True)
                for name in ("pyclassinformer:execute", "pyclassinformer:export_json",
                             "pyclassinformer:export_csv", "pyclassinformer:export_text"):
                    ida_kernwin.detach_action_from_menu("PyClassInformer/", name)
                    ida_kernwin.unregister_action(name)
            return real()

        self.plugin._load_port_actions = ports_with_a_pre_103_teardown
        try:
            _value, out = harness.capture_stdout(self.entry.init)
        finally:
            self.plugin._load_port_actions = real
        self.assertIn("4 of the 7 entries had been taken out while this load was running",
                      out)
        self.assertIn("they are back now", out)
        self.assertEqual(len(ida_kernwin.MENU_ATTACHMENTS), 7)
        self.assertIn("The JSON entries (import, preview, save) are in the PyClassInformer menu", out)

    def test_a_teardown_after_the_load_is_repaired_by_the_watch(self):
        """Nothing says *when* IDA collects the old object (round 112).

        If it is after ``init()`` has returned, the repair at the end of
        ``init()`` has already run -- so a timer looks again, once a second
        (``register_timer()``, kernwin.hpp:5575-5592), and repairs what it
        finds.
        """
        import ida_kernwin
        self.assertEqual(len(ida_kernwin.TIMERS), 1)     # the watch is up
        taken = ("pyclassinformer:execute", "pyclassinformer:port_save",
                 "pyclassinformer:port_check", "pyclassinformer:port_apply")
        for name in taken:
            ida_kernwin.detach_action_from_menu("PyClassInformer/", name)
            ida_kernwin.unregister_action(name)
        _answer, out = harness.capture_stdout(harness.tick_timers)
        self.assertIn("4 of the 7 entries were taken out after this load finished", out)
        self.assertIn("they are back now", out)
        self.assertEqual(len(ida_kernwin.MENU_ATTACHMENTS), 7)
        self.assertEqual(self.plugin.pci_plugin_t.missing_entries(self.entry), [])

    def test_a_teardown_the_watch_cannot_repair_says_so_and_stops(self):
        """One sentence about it, not ten: the entry IDA refuses stays out."""
        import ida_kernwin
        real = self.plugin._put_back_port_actions

        def unregister_the_plugin_entry_again(only=()):
            real(only)
            ida_kernwin.detach_action_from_menu("PyClassInformer/",
                                                "pyclassinformer:execute")
            ida_kernwin.unregister_action("pyclassinformer:execute")

        for name in ("pyclassinformer:execute", "pyclassinformer:port_save"):
            ida_kernwin.detach_action_from_menu("PyClassInformer/", name)
            ida_kernwin.unregister_action(name)
        self.plugin._put_back_port_actions = unregister_the_plugin_entry_again
        try:
            _answer, out = harness.capture_stdout(harness.tick_timers, 4)
        finally:
            self.plugin._put_back_port_actions = real
        self.assertEqual(out.count("could not be put back"), 1)
        self.assertIn("could not be put back", out)
        self.assertEqual(dict(ida_kernwin.TIMERS), {})      # it stopped itself

    def test_the_watch_stops_when_the_plugin_is_torn_down(self):
        """A pending tick must not put entries back for an unloaded plugin."""
        import ida_kernwin
        self.entry.term()
        self.assertEqual(dict(ida_kernwin.TIMERS), {})
        ida_kernwin.unregister_action("pyclassinformer:export_json")
        harness.tick_timers()
        self.assertNotIn("pyclassinformer:export_json", ida_kernwin.ACTIONS)

    def test_the_watch_gives_up_after_its_looks(self):
        """Ten looks, then it unregisters itself by answering -1."""
        import ida_kernwin
        harness.tick_timers(self.plugin.WATCH_LOOKS - 1)
        self.assertEqual(len(ida_kernwin.TIMERS), 1)
        harness.tick_timers(1)
        self.assertEqual(dict(ida_kernwin.TIMERS), {})

    def test_the_watch_asks_to_be_woken_once_a_second(self):
        """The interval is the constant, and the callback agrees with it.

        ``WATCH_INTERVAL_MS`` was the one named number of the plugin with no
        sentence anywhere (round 195): the timer was registered with it and
        nothing compared the two.  A timer's callback answers the interval it
        wants next (``kernwin.hpp:5583-5584``), so the registration and every look
        after it have to answer the same number.
        """
        import ida_kernwin
        self.assertEqual([self.plugin.WATCH_INTERVAL_MS],
                         list(ida_kernwin.TIMERS.values()))
        timer = list(ida_kernwin.TIMERS)[0]
        self.assertEqual(self.plugin.WATCH_INTERVAL_MS, timer.interval)
        # one look, with every entry in place: it asks to be called again
        self.assertEqual(self.plugin.WATCH_INTERVAL_MS, timer.callback())
        self.assertEqual(1000, self.plugin.WATCH_INTERVAL_MS)

    def test_the_watch_looks_ten_times_and_then_stops(self):
        """``WATCH_LOOKS``: ten looks at one a second, and the tenth is the last.

        The test above pins the *interval*; the *count* had nothing.  A watch
        built the plain way carries the constant as a default argument, so
        nothing said what the number was, and the timer would have stopped a
        look early or late without a word.  What it waits for is one event --
        IDA collecting the plugin object of an older copy -- and a load is over
        long before ten seconds are up, so the ninth look still asks to be
        called again and the tenth does not.
        """
        watch = self.plugin._entry_watch_t(self.entry)
        self.assertEqual(10, self.plugin.WATCH_LOOKS)
        self.assertEqual(self.plugin.WATCH_LOOKS, watch.looks)
        try:
            for look in range(1, 10):
                self.assertEqual(self.plugin.WATCH_INTERVAL_MS, watch.tick(),
                                 "look %d of ten still asks for another" % (look,))
            self.assertEqual(-1, watch.tick(), "the tenth look is the last")
        finally:
            watch.stop()

    def test_a_watch_of_an_older_load_leaves_a_newer_one_alone(self):
        """A tick can land after a newer load has registered the entries.

        The watch belongs to the load that started it; putting an entry back
        then would mean registering into a menu that is somebody else's.
        """
        import ida_kernwin
        stale = self.plugin._entry_watch_t(self.entry)
        newer = self.plugin.PLUGIN_ENTRY()
        newer.init()
        try:
            ida_kernwin.detach_action_from_menu("PyClassInformer/",
                                                "pyclassinformer:export_csv")
            ida_kernwin.unregister_action("pyclassinformer:export_csv")
            self.assertEqual(stale.tick(), -1)
            self.assertNotIn("pyclassinformer:export_csv", ida_kernwin.ACTIONS)
        finally:
            newer.term()

    def test_a_watch_whose_plugin_is_gone_stops(self):
        """IDA keeps the callback alive; the load's own object need not live."""
        entry = self.plugin.PLUGIN_ENTRY()
        watch = self.plugin._entry_watch_t(entry)
        del entry
        self.assertEqual(watch.tick(), -1)
        self.assertIsNone(watch.timer)

    def test_a_text_mode_ida_has_no_watch(self):
        """``register_timer()`` is GUI-only: a nullptr is a text-mode IDA."""
        import ida_kernwin
        ida_kernwin.HEADLESS[0] = True
        try:
            _value, out = harness.capture_stdout(self.entry.init)
        finally:
            ida_kernwin.HEADLESS[0] = False
        self.assertEqual(dict(ida_kernwin.TIMERS), {})
        self.assertNotIn("were taken out", out)
        self.assertEqual(len(ida_kernwin.MENU_ATTACHMENTS), 7)

    def test_a_failing_watch_says_so_and_stops(self):
        """IDAPython prints its own line and drops the timer; say what failed."""
        import ida_kernwin
        original = self.plugin.pci_plugin_t.missing_entries

        def no_menu(entry):
            raise RuntimeError("no menu")

        self.plugin.pci_plugin_t.missing_entries = no_menu
        try:
            _answer, out = harness.capture_stdout(harness.tick_timers)
        finally:
            self.plugin.pci_plugin_t.missing_entries = original
        self.assertIn("the watch of the menu entries stopped (RuntimeError: no menu)",
                      out)
        self.assertIn("report_menu_entries() says what is there", out)
        self.assertEqual(dict(ida_kernwin.TIMERS), {})

    def test_a_module_that_did_not_import_is_not_called_a_teardown(self):
        """Its entries were never registered: that is a missing folder."""
        import sys
        import ida_kernwin
        saved = sys.modules.get("pyclassinformer.pci_port")
        sys.modules["pyclassinformer.pci_port"] = None
        try:
            _value, out = harness.capture_stdout(self.entry.init)
        finally:
            if saved is None:
                del sys.modules["pyclassinformer.pci_port"]
            else:
                sys.modules["pyclassinformer.pci_port"] = saved
        self.assertNotIn("had been taken out while this load was running", out)
        self.assertEqual(dict(ida_kernwin.TIMERS), {})
        self.assertIn("Only 4 of the 7 entries are in the PyClassInformer menu", out)

    def test_a_second_teardown_does_nothing(self):
        """``term()`` arrives twice: from IDA, and from ``__del__`` later."""
        import ida_kernwin
        import pyclassinformer.pci_chooser as pci_chooser
        self.entry.term()
        pci_chooser.register_export_actions(register=True)   # a later import
        self.entry.plugin_mod.term()                         # ``__del__``
        for name, _label, _what in pci_chooser.EXPORT_ACTIONS:
            self.assertIn(name, ida_kernwin.ACTIONS, name)

    def test_a_repair_step_that_raises_is_named_and_the_others_still_run(self):
        """One step failing must not cost the other two their pass."""
        import ida_kernwin
        real = self.plugin._put_back_export_actions

        def export_raises(only=()):
            raise RuntimeError("no export module")

        for name in ("pyclassinformer:execute", "pyclassinformer:export_json"):
            ida_kernwin.detach_action_from_menu("PyClassInformer/", name)
            ida_kernwin.unregister_action(name)
        self.plugin._put_back_export_actions = export_raises
        try:
            out_count, out = harness.capture_stdout(self.entry.put_the_entries_back)
        finally:
            self.plugin._put_back_export_actions = real
        self.assertEqual(out_count, 2)                 # what was missing to begin with
        self.assertIn("could not put the entries back (RuntimeError: no export module)",
                      out)
        # said once, not once per pass (round 113)
        self.assertEqual(out.count("could not put the entries back"), 1)
        self.assertIn("pyclassinformer:execute", ida_kernwin.ACTIONS)
        self.assertEqual([name for name in self.plugin.pci_plugin_t.missing_entries(self.entry)],
                         ["pyclassinformer:export_json"])

    def test_only_the_entry_that_is_gone_is_registered_again(self):
        """One lost entry costs one registration, not the whole menu (round 113).

        Measured on round 112's code: one lost entry produced three calls of
        each of the three steps and 38 ``detach_action_from_menu()`` calls --
        every entry, three times, taken down and put back while the user may be
        looking at the menu.
        """
        import ida_kernwin
        detaches = []
        real_detach = ida_kernwin.detach_action_from_menu

        def detach(menu_path, name):
            detaches.append(name)
            return real_detach(menu_path, name)

        ida_kernwin.detach_action_from_menu = detach
        try:
            ida_kernwin.unregister_action("pyclassinformer:export_json")
            ida_kernwin.detach_action_from_menu("PyClassInformer/",
                                                "pyclassinformer:export_json")
            del detaches[:]
            self.assertEqual(self.entry.put_the_entries_back(), 1)
        finally:
            ida_kernwin.detach_action_from_menu = real_detach
        # the lost name is registered, not "taken back and registered": IDA no
        # longer has it, so `register_action()` answers True.  What matters is
        # that no *other* entry was touched.
        self.assertEqual([name for name in detaches
                          if name != "pyclassinformer:export_json"], [])
        self.assertEqual(self.plugin.pci_plugin_t.missing_entries(self.entry), [])

    def test_the_repair_stops_after_the_pass_that_worked(self):
        """Two lost entries, one pass: the second pass is not run (round 113)."""
        import ida_kernwin
        calls = {"attach": 0, "export": 0, "port": 0}
        real_attach = self.entry.attach_to_menu_and_toolbar
        real_export = self.plugin._put_back_export_actions
        real_port = self.plugin._put_back_port_actions

        def count(key, real):
            def step(only=()):
                calls[key] += 1
                return real(only)
            return step

        self.entry.attach_to_menu_and_toolbar = count("attach", real_attach)
        self.plugin._put_back_export_actions = count("export", real_export)
        self.plugin._put_back_port_actions = count("port", real_port)
        try:
            for name in ("pyclassinformer:execute", "pyclassinformer:export_csv"):
                ida_kernwin.detach_action_from_menu("PyClassInformer/", name)
                ida_kernwin.unregister_action(name)
            self.assertEqual(self.entry.put_the_entries_back(), 2)
        finally:
            self.entry.attach_to_menu_and_toolbar = real_attach
            self.plugin._put_back_export_actions = real_export
            self.plugin._put_back_port_actions = real_port
        self.assertEqual(calls, {"attach": 1, "export": 1, "port": 1})
        self.assertEqual(len(ida_kernwin.MENU_ATTACHMENTS), 7)

    def test_a_pass_that_does_not_help_ends_the_repair(self):
        """Two lost, one re-lost at the end of every pass: two passes, not three.

        The thief sits on the *last* step, so each pass ends with one entry out
        no matter what the pass did -- the second pass cannot help, and a third
        one cannot either (round 113).
        """
        import ida_kernwin
        passes = []
        real_port = self.plugin._put_back_port_actions

        def ports_then_lose_one(only=()):
            passes.append(sorted(only))
            real_port(only)
            ida_kernwin.detach_action_from_menu("PyClassInformer/",
                                                "pyclassinformer:port_save")
            ida_kernwin.unregister_action("pyclassinformer:port_save")

        self.plugin._put_back_port_actions = ports_then_lose_one
        try:
            for name in ("pyclassinformer:execute", "pyclassinformer:port_save"):
                ida_kernwin.detach_action_from_menu("PyClassInformer/", name)
                ida_kernwin.unregister_action(name)
            out = self.entry.put_the_entries_back()
        finally:
            self.plugin._put_back_port_actions = real_port
        self.assertEqual(out, 2)
        self.assertEqual(len(passes), 2)          # 2 -> 1 (helped), 1 -> 1 (not)

    def test_nothing_missing_is_no_work_at_all(self):
        """A clean load does not touch the menu a second time (round 113)."""
        import ida_kernwin
        detaches = []
        real_detach = ida_kernwin.detach_action_from_menu

        def detach(menu_path, name):
            detaches.append(name)
            return real_detach(menu_path, name)

        ida_kernwin.detach_action_from_menu = detach
        try:
            self.assertEqual(self.entry.put_the_entries_back(), 0)
        finally:
            ida_kernwin.detach_action_from_menu = real_detach
        self.assertEqual(detaches, [])

    def test_a_destructor_does_not_raise(self):
        """``__del__`` runs while IDA shuts down; `ida_kernwin` may be gone.

        Round 190 gave this test an assertion.  It held only that nothing was
        raised, which a destructor that never called ``term()`` would pass too;
        now the raising owner has to be *asked*, and the entries have to still be
        there -- a teardown that stopped on its first question may not have taken
        anything down on its way out.
        """
        import ida_kernwin
        plugin_mod = self.entry.plugin_mod
        asked = []

        def no_kernwin(entry=None):
            asked.append(entry)
            raise RuntimeError("ida_kernwin is gone")

        real = self.plugin._entry_owner
        self.plugin._entry_owner = no_kernwin
        try:
            plugin_mod.__del__()            # must not raise
        finally:
            self.plugin._entry_owner = real
        self.assertEqual(1, len(asked), "the destructor should ask for the teardown")
        self.assertIn("pyclassinformer:execute", ida_kernwin.ACTIONS,
                      "a teardown that raised must not have taken the entry down")

    def test_a_reload_installs_the_handlers_of_the_new_copy(self):
        """The entry must run the code that is loaded now, not the old object.

        A reload replaces this plugin's modules, so ``export_action_t`` and
        ``port_action_t`` are *new* classes afterwards -- and the handlers the
        previous copy registered are instances of the old ones, with the old
        ``activate()`` body.  ``register_action()`` answers ``False`` for a name
        in the record as well, and that was read as "already registered, nothing
        to do", so an updated copy kept running the old handlers (round 105).
        """
        import ida_kernwin
        import pyclassinformer.pci_chooser as pci_chooser
        import pyclassinformer.pci_port as pci_port
        previous = self.plugin.PLUGIN_ENTRY()
        previous.init()
        before = dict((name, desc.handler)
                      for name, desc in ida_kernwin.ACTIONS.items())
        self.entry.init()
        for name, handler in before.items():
            self.assertIsNot(ida_kernwin.ACTIONS[name].handler, handler, name)
        self.assertIs(type(ida_kernwin.ACTIONS["pyclassinformer:export_json"].handler),
                      pci_chooser.export_action_t)
        self.assertIs(type(ida_kernwin.ACTIONS["pyclassinformer:port_apply"].handler),
                      pci_port.port_action_t)
        self.assertIs(ida_kernwin.ACTIONS["pyclassinformer:execute"].handler.v(),
                      self.entry)

    def test_a_reload_leaves_one_entry_each_even_if_ida_keeps_the_old_one(self):
        """``unregister_action()`` detaching the entry is not documented.

        It is "Delete a previously-registered action" (kernwin.hpp:5653); taking
        the item down is ``detach_action_from_menu()`` (kernwin.hpp:5763).  The
        take-back therefore
        detaches first (round 106), and this models an IDA that keeps the
        attachment *and* adds a second item when the same action is attached
        again -- without the detach every reload would double the entries.
        """
        import ida_kernwin
        saved_unregister = ida_kernwin.unregister_action
        saved_attach = ida_kernwin.attach_action_to_menu

        def unregister_that_keeps_the_item(name):
            ida_kernwin.ACTIONS.pop(name, None)
            return True

        def attach_that_adds_another_item(path, name, flags=0):
            ida_kernwin.MENU_ATTACHMENTS.append((path, name))
            return True

        ida_kernwin.unregister_action = unregister_that_keeps_the_item
        ida_kernwin.attach_action_to_menu = attach_that_adds_another_item
        try:
            self.entry.init()                       # a reload of all seven
        finally:
            ida_kernwin.unregister_action = saved_unregister
            ida_kernwin.attach_action_to_menu = saved_attach
        pairs = list(ida_kernwin.MENU_ATTACHMENTS)
        self.assertEqual(sorted(pairs), sorted(set(pairs)), pairs)
        self.assertEqual(len(pairs), 7, pairs)

    def test_every_entry_is_named_after_the_plugin(self):
        """The README says all seven start with "PyClassInformer: " (round 104).

        Six did and the plugin's own did not; the sentence is now checked here,
        so a rename cannot quietly make the README wrong again.
        """
        import ida_kernwin
        import pyclassinformer.pci_chooser as pci_chooser
        labels = [desc.label for desc in ida_kernwin.ACTIONS.values()]
        # the seven menu entries and the one view entry of round 127
        self.assertEqual(len(labels),
                         len(self.plugin._menu_entries()) + len(pci_chooser.VIEW_ACTIONS))
        for label in labels:
            self.assertTrue(label.startswith("PyClassInformer: "), label)
        self.assertEqual(len(set(labels)), len(labels))   # and all different

    def test_a_name_an_older_copy_left_behind_is_taken_back(self):
        """Updating the plugin files leaves the old copy's actions registered.

        ``register_action()`` answers ``False`` for a name somebody holds, and
        the name holder here is this plugin's *previous* load: the six JSON and
        export entries were reported as refused and never reached the menu while
        the old ones stayed, pointing at the old code (round 104).
        """
        import ida_kernwin
        import pyclassinformer.ida_compat as ida_compat
        previous = self.plugin.PLUGIN_ENTRY()
        previous.init()                    # a load whose record is about to be lost
        record = ida_compat._registry()
        record["actions"].clear()
        record["attaches"].clear()
        import pyclassinformer.pci_chooser as pci_chooser
        _value, out = harness.capture_stdout(self.entry.init)
        self.assertNotIn("Warning", out)
        self.assertEqual(len(ida_kernwin.ACTIONS),
                         len(self.plugin._menu_entries()) + len(pci_chooser.VIEW_ACTIONS))
        self.assertEqual(len(ida_kernwin.MENU_ATTACHMENTS),
                         len(self.plugin._menu_entries()))
        self.assertIs(self.plugin._entry_owner(), self.entry.plugin_mod)

    def test_a_name_that_is_somebody_elses_is_reported(self):
        """The name is taken back once; a second refusal is somebody else's."""
        import ida_kernwin
        import pyclassinformer.ida_compat as ida_compat
        import pyclassinformer.pci_chooser as pci_chooser
        record = ida_compat._registry()
        saved = ida_kernwin.register_action
        name = "pyclassinformer:export_json"
        record["actions"].discard(name)
        record["attaches"].discard(("PyClassInformer/", name))
        pci_chooser._REGISTER_FAILED.discard(name)
        ida_kernwin.register_action = lambda desc: False
        try:
            _value, out = harness.capture_stdout(pci_chooser.register_export_actions,
                                                 True)
        finally:
            ida_kernwin.register_action = saved
            pci_chooser._REGISTER_FAILED.discard(name)
        self.assertIn("could not be registered (another action may already be "
                      "using that name -- an older copy of PyClassInformer that is "
                      "still loaded is the usual cause, and restarting IDA is the "
                      "way out)", out)

    def test_the_entries_of_a_module_that_will_not_import_are_skipped(self):
        """``_menu_entries()`` is a report: one broken module must not stop it."""
        import builtins
        saved = builtins.__import__

        def failing(name, *args, **kwargs):
            if name == "pyclassinformer.pci_port":
                raise ImportError("not on this machine")
            return saved(name, *args, **kwargs)

        builtins.__import__ = failing
        try:
            entries = self.plugin._menu_entries()
        finally:
            builtins.__import__ = saved
        self.assertEqual([name for _where, _label, name in entries],
                         ["pyclassinformer:execute", "pyclassinformer:export_json",
                          "pyclassinformer:export_csv", "pyclassinformer:export_text"])

    def test_the_report_still_says_who_loaded_without_a_version(self):
        """The version line is a nicety; the report is not (round 104 coverage)."""
        import sys
        saved = sys.modules.get("pyclassinformer.pci_report", "absent")
        sys.modules["pyclassinformer.pci_report"] = None   # makes the import fail
        try:
            _value, out = harness.capture_stdout(self.plugin.report_menu_entries)
        finally:
            if saved == "absent":
                sys.modules.pop("pyclassinformer.pci_report", None)
            else:
                sys.modules["pyclassinformer.pci_report"] = saved
        self.assertTrue(out.startswith("[PyClassInformer], loaded from "), out)
        self.assertNotIn("[PyClassInformer]  ", out)

    def test_the_banner_says_where_the_entries_are(self):
        _value, out = harness.capture_stdout(self.entry.init)
        self.assertIn("The JSON entries (import, preview, save) are in "
                      "the PyClassInformer menu and in the right-click menu of the "
                      "result list.", out)

    def test_the_report_names_an_entry_that_is_registered_but_not_in_the_menu(self):
        """The record is the only signal there is; it can say "registered, no item".

        That is the state after IDA takes an entry out of the menu on its own --
        the action stays registered, the menu does not have it, and nothing
        raises (round 108 covers the third state of the report).
        """
        import ida_kernwin
        import pyclassinformer.ida_compat as ida_compat
        name = "pyclassinformer:export_json"
        where = "PyClassInformer/"
        ida_compat.unregister_menu_action(name, where)
        ok, _why = ida_compat.register_menu_action(
            name, "PyClassInformer: Export RTTI report as JSON...", None, where, 0)
        self.assertTrue(ok)
        ida_kernwin.detach_action_from_menu(where, name)      # IDA takes the item
        ida_compat._registry()["attaches"].discard((where, name))
        _value, out = harness.capture_stdout(self.plugin.report_menu_entries)
        self.assertIn("registered, but not in the menu", out)

    def test_the_load_says_which_copy_it_is(self):
        """The Output window of a load has to name the file it was read from.

        Two rounds were spent guessing which copy a screenshot came from: the
        banner and the help said nothing about the file or its date (round 114).
        """
        _value, out = harness.capture_stdout(self.entry.init)
        self.assertIn("[PyClassInformer] version ", out)
        self.assertIn("pyclassinformer_plugin.py", out)
        self.assertRegex(out, r"pyclassinformer_plugin\.py \(\d{4}-\d{2}-\d{2} ")
        self.assertIn("IDA 9.5.241209", out)

    def test_the_banner_names_what_is_missing_and_why(self):
        """Not only "4 of the 7": which four, and the answer for each.

        A screenshot that says "only some entries are there" cost three rounds;
        the line now names them, with the reason the two questions give
        (round 114).
        """
        import ida_kernwin
        for name in ("pyclassinformer:execute", "pyclassinformer:port_save"):
            ida_kernwin.detach_action_from_menu("PyClassInformer/", name)
            ida_kernwin.unregister_action(name)
        _value, out = harness.capture_stdout(self.entry.say_where_the_entries_are)
        self.assertIn("Only 5 of the 7 entries are in the PyClassInformer menu", out)
        self.assertIn("pyclassinformer:execute (IDA has no action by that name)", out)
        self.assertIn("pyclassinformer:port_save (IDA has no action by that name)", out)

    def test_the_banner_says_which_answer_each_missing_entry_gave(self):
        """The reason is the record's, then IDA's -- the two questions, again."""
        import ida_kernwin
        import pyclassinformer.ida_compat as ida_compat
        # registered by this session, but not attached any more: the record's answer
        ida_kernwin.detach_action_from_menu("PyClassInformer/", "pyclassinformer:port_check")
        ida_compat._registry()["attaches"].discard(
            ("PyClassInformer/", "pyclassinformer:port_check"))
        _value, out = harness.capture_stdout(self.entry.say_where_the_entries_are)
        self.assertIn("pyclassinformer:port_check (registered, but not in the menu)", out)

    def test_repair_menu_puts_back_what_the_watch_could_not_see(self):
        """A console call repairs a session that is already running."""
        import ida_kernwin
        for name in ("pyclassinformer:execute", "pyclassinformer:port_apply"):
            ida_kernwin.detach_action_from_menu("PyClassInformer/", name)
            ida_kernwin.unregister_action(name)
        _value, out = harness.capture_stdout(self.plugin.repair_menu)
        self.assertIn("2 of the 7 entries were not in the PyClassInformer menu; 2 are back now", out)
        self.assertIn("pyclassinformer_plugin.py", out)      # which copy said so
        self.assertEqual(self.plugin.pci_plugin_t.missing_entries(self.entry), [])
        self.assertEqual(len(ida_kernwin.MENU_ATTACHMENTS), 7)

    def test_repair_menu_reports_what_stays_out(self):
        """An entry IDA will not take back is named, with its reason."""
        import ida_kernwin
        import pyclassinformer.ida_compat as ida_compat
        real = ida_compat.register_menu_action

        ida_kernwin.unregister_action("pyclassinformer:export_text")
        ida_kernwin.detach_action_from_menu("PyClassInformer/", "pyclassinformer:export_text")

        def refuses(name, *args, **kwargs):
            if name == "pyclassinformer:export_text":
                return (False, "no")
            return real(name, *args, **kwargs)

        ida_compat.register_menu_action = refuses
        try:
            _value, out = harness.capture_stdout(self.plugin.repair_menu)
        finally:
            ida_compat.register_menu_action = real
        self.assertIn("1 of the 7 entries were not in the PyClassInformer menu", out)
        self.assertIn("0 are back now", out)
        self.assertIn("still missing: pyclassinformer:export_text", out)
        # the record still lists the name from the load, so the reason is IDA's:
        # a registration that was refused leaves the old record behind
        self.assertIn("pyclassinformer:export_text (IDA has no action by that name)",
                      out)

    def test_a_name_the_record_never_registered_says_so(self):
        """The record's first answer: this session has no registration of it."""
        import pyclassinformer.ida_compat as ida_compat
        for where, _label, name in self.plugin._menu_entries():
            ida_compat.unregister_menu_action(name, where)
        _value, out = harness.capture_stdout(self.entry.say_where_the_entries_are)
        self.assertIn("Only 0 of the 7 entries are in the PyClassInformer menu", out)
        self.assertIn("pyclassinformer:execute (not registered)", out)
        self.assertNotIn("(IDA has no action by that name)", out)

    def test_repair_menu_with_nothing_missing_says_so(self):
        _value, out = harness.capture_stdout(self.plugin.repair_menu)
        self.assertIn("all 7 entries are in the PyClassInformer menu; nothing to repair", out)

    def test_repair_menu_without_a_load_says_so(self):
        """No load, nothing to repair -- and it does not raise."""
        import ida_kernwin
        saved = getattr(ida_kernwin, self.plugin._PLUGIN_OBJECT, "absent")
        if saved != "absent":
            delattr(ida_kernwin, self.plugin._PLUGIN_OBJECT)
        try:
            _value, out = harness.capture_stdout(self.plugin.repair_menu)
        finally:
            if saved != "absent":
                setattr(ida_kernwin, self.plugin._PLUGIN_OBJECT, saved)
        self.assertIn("nothing to repair", out)
        self.assertIn("is PyClassInformer in Edit > Plugins at all", out)

    def test_the_load_detaches_and_attaches_every_entry_again(self):
        """``True`` from ``attach_action_to_menu()`` is not "an item is drawn".

        A real IDA 9.5 answered ``True`` for all seven entries, had a label for
        all seven, and showed three of them in *Edit/Plugins* (round 114).  What
        a menu shows cannot be asked, so the load writes the menu again -- detach,
        then attach -- and says that it did (round 115).
        """
        import ida_kernwin
        _value, out = harness.capture_stdout(self.entry.init)
        self.assertIn("the 7 entries were detached from the menu and attached "
                      "again: IDA answered True for every one", out)
        self.assertEqual(len(ida_kernwin.MENU_ATTACHMENTS), 7)

    def test_every_entry_is_detached_before_it_is_attached(self):
        """The order is the whole point: an attach without the detach adds a
        second item when the first one is still there."""
        import ida_kernwin
        calls = []
        real_detach = ida_kernwin.detach_action_from_menu
        real_attach = ida_kernwin.attach_action_to_menu

        def detach(path, name):
            calls.append(("detach", name, None))
            return real_detach(path, name)

        def attach(path, name, flags=0):
            calls.append(("attach", name, flags))
            return real_attach(path, name, flags)

        ida_kernwin.detach_action_from_menu = detach
        ida_kernwin.attach_action_to_menu = attach
        try:
            answers = self.entry.attach_the_entries_again()
        finally:
            ida_kernwin.detach_action_from_menu = real_detach
            ida_kernwin.attach_action_to_menu = real_attach
        names = [name for name, _detached, _attached, _note in answers]
        self.assertEqual(names, [name for _w, _l, name in self.plugin._menu_entries()])
        for name in names:
            self.assertLess(calls.index(("detach", name, None)),
                            calls.index(("attach", name, ida_kernwin.SETMENU_APP)))
        # every one of the seven is attached with SETMENU_APP, the flag the six
        # entries of the two modules are attached with (kernwin.hpp:139)
        self.assertEqual([flags for what, _name, flags in calls if what == "attach"],
                         [ida_kernwin.SETMENU_APP] * 7)

    def test_an_entry_ida_will_not_attach_again_is_named(self):
        """Which of the two calls was refused is the thing to write down."""
        import ida_kernwin
        saved = ida_kernwin.attach_action_to_menu
        ida_kernwin.attach_action_to_menu = \
            lambda path, name, flags=0: name != "pyclassinformer:port_save"
        try:
            _value, out = harness.capture_stdout(self.entry.init)
        finally:
            ida_kernwin.attach_action_to_menu = saved
        self.assertIn("the attach answered False for 1 of the 7 entries", out)
        # ``register_menu_action()`` takes the action back when the attach is
        # refused (the SDK's own helper does: kernwin.hpp:5823-5826), so by the
        # time the menu is written again, IDA has no action of that name left to
        # attach -- and the pass says that instead of pretending it tried
        self.assertIn("pyclassinformer:port_save (no action by that name)", out)
        # ... and the banner does not claim an entry that is not in the menu
        self.assertIn("Only 6 of the 7 entries are in the PyClassInformer menu", out)
        self.assertIn("pyclassinformer:port_save (not registered)", out)

    def test_a_detach_that_raises_does_not_stop_the_attach(self):
        """A raise is one answer, not a reason to skip the call that puts it
        back -- and a ``False`` attach after a refused detach is not evidence
        that an entry is missing."""
        import ida_kernwin
        saved = ida_kernwin.detach_action_from_menu

        def raises(path, name):
            raise RuntimeError("no menu")

        ida_kernwin.detach_action_from_menu = raises
        try:
            _value, out = harness.capture_stdout(self.entry.init)
        finally:
            ida_kernwin.detach_action_from_menu = saved
        self.assertIn("(detach raised, attach False)", out)
        self.assertEqual(len(ida_kernwin.MENU_ATTACHMENTS), 7)
        self.assertIn("The JSON entries (import, preview, save) are in the PyClassInformer menu",
                      out)

    def test_repair_menu_writes_the_menu_again_when_nothing_is_missing(self):
        """The state that has no symptom to ask about: everything answers True."""
        _value, out = harness.capture_stdout(self.plugin.repair_menu)
        self.assertIn("nothing to repair", out)
        self.assertIn("each of the seven is detached from the menu and attached "
                      "again now", out)
        # ... and it reads the menu afterwards, so one command has one answer
        self.assertIn("the menu itself cannot be read here (no Qt in this "
                      "session)", out)
        self.assertIn("IDA answered True for every one", out)

    def test_an_entry_ida_has_no_action_for_is_not_attempted(self):
        """``attach_action_to_menu()`` takes an action *name*: a record of a
        registration is not a name IDA has."""
        import ida_kernwin
        import pyclassinformer.ida_compat as ida_compat
        where = self.plugin.pci_plugin_t.menu_path
        ida_compat.unregister_menu_action("pyclassinformer:execute", where)
        answers = {name: note for name, _d, _a, note in
                   self.entry.attach_the_entries_again()}
        self.assertEqual(answers["pyclassinformer:execute"],
                         "no action by that name")
        self.assertNotIn((where, "pyclassinformer:execute"),
                         ida_kernwin.MENU_ATTACHMENTS)

    def test_the_load_creates_its_own_menu(self):
        """IDA documents the Edit and Plugins submenus as not to be changed.

        "You should not change top level menu, or the Edit,Plugins submenus"
        (kernwin.hpp:5739-5741) -- so the seven entries get a menu this plugin
        makes: ``create_menu()`` just *before* View (kernwin.hpp:5699-5701
        inserts a named menu "before it"), the shape of the SDK's own
        example (plugins/idapython/examples/ui/misc/add_menus.py:22, round 116).
        """
        import ida_kernwin
        self.assertEqual(ida_kernwin.MENUS.get("pyclassinformer"),
                         ("PyClassInformer", "View"))
        # ... and it is there *before* the first entry is attached into it: an
        # attach to a path that does not exist yet is the state round 109 spent
        # a round on
        seen = []
        ida_kernwin.MENUS.clear()          # as a fresh IDA session starts
        saved = ida_kernwin.attach_action_to_menu

        def watching(path, name, flags=0):
            seen.append(bool(ida_kernwin.MENUS))
            return saved(path, name, flags)

        ida_kernwin.attach_action_to_menu = watching
        try:
            self.entry.init()
        finally:
            ida_kernwin.attach_action_to_menu = saved
        self.assertTrue(seen)
        self.assertTrue(all(seen), "an entry was attached before the menu existed")

    def test_the_entries_are_attached_to_that_menu(self):
        """Not one of them is in ``Edit/Plugins/`` any more."""
        import ida_kernwin
        names = [name for _where, _label, name in self.plugin._menu_entries()]
        self.assertEqual(sorted(ida_kernwin.MENU_ATTACHMENTS),
                         sorted(("PyClassInformer/", name) for name in names))
        self.assertEqual([], [pair for pair in ida_kernwin.MENU_ATTACHMENTS
                              if pair[0] == "Edit/Plugins/"])

    def test_a_teardown_step_that_raises_does_not_stop_the_rest(self):
        """The five steps are independent: one refusal may not leave the menu."""
        import ida_kernwin
        import pyclassinformer.ida_compat as ida_compat
        saved = ida_compat.unregister_menu_action

        def boom(*args, **kwargs):
            raise RuntimeError("the kernel said no")

        ida_compat.unregister_menu_action = boom
        try:
            self.plugin.pci_plugmod_t().detatch_from_menu_and_toolbar()
        finally:
            ida_compat.unregister_menu_action = saved
        self.assertEqual({}, ida_kernwin.MENUS)

    def test_a_session_without_the_icon_does_not_free_one(self):
        """``free_custom_icon()`` is called for an icon this session made.

        ``act_icon`` is ``-1`` or ``None`` when ``load_custom_icon()`` answered
        nothing -- a build without the icon file, a text-mode IDA -- and
        ``pyclassinformer_plugin.py:1151`` is the branch that then frees
        nothing; every test around this one sets ``0x1234``, so the branch had
        never run (round 265).  A rejection would be caught anyway, so the test
        asks whether the call happened at all.
        """
        import ida_kernwin
        saved, calls = ida_kernwin.free_custom_icon, []
        ida_kernwin.free_custom_icon = lambda icon: calls.append(icon) or True
        try:
            for icon in (None, -1):
                plugmod = self.plugin.pci_plugmod_t()
                plugmod.act_icon = icon
                plugmod.detatch_from_menu_and_toolbar()
        finally:
            ida_kernwin.free_custom_icon = saved
        self.assertEqual([], calls)

    def test_an_icon_that_cannot_be_freed_is_not_an_error(self):
        """``free_custom_icon()`` is a courtesy; a refusal has nothing to report."""
        import ida_kernwin
        saved = ida_kernwin.free_custom_icon

        def boom(icon):
            raise RuntimeError("not an icon of this session")

        plugmod = self.plugin.pci_plugmod_t()
        plugmod.act_icon = 0x1234
        ida_kernwin.free_custom_icon = boom
        try:
            plugmod.detatch_from_menu_and_toolbar()
        finally:
            ida_kernwin.free_custom_icon = saved
        self.assertEqual({}, ida_kernwin.MENUS)

    def test_the_teardown_deletes_the_menu(self):
        import ida_kernwin
        self.entry.term()
        self.assertEqual({}, ida_kernwin.MENUS)

    def test_a_reload_does_not_complain_about_the_menu(self):
        """``create_menu()`` answers False for a menu that is already there."""
        import ida_kernwin
        ida_kernwin.MENUS.clear()          # this session's menu was never made
        self.plugin.pci_plugin_t.make_the_menu()
        _value, out = harness.capture_stdout(self.plugin.pci_plugin_t.make_the_menu)
        self.assertNotIn("the menu could not be created", out)
        self.assertEqual(1, len(ida_kernwin.MENUS))

    def test_attaching_again_makes_the_menu_again(self):
        """A session that lost the menu must not lose the entries with it."""
        import ida_kernwin
        ida_kernwin.MENUS.clear()
        self.entry.attach_the_entries_again()
        self.assertEqual(("PyClassInformer", "View"),
                         ida_kernwin.MENUS.get("pyclassinformer"))

    def test_a_menu_that_cannot_be_made_is_said(self):
        import ida_kernwin
        saved = ida_kernwin.create_menu
        ida_kernwin.MENUS.clear()

        def refuses(name, label, menupath=None):
            raise RuntimeError("no menu bar")

        ida_kernwin.create_menu = refuses
        try:
            _value, out = harness.capture_stdout(self.plugin.pci_plugin_t.make_the_menu)
        finally:
            ida_kernwin.create_menu = saved
        self.assertIn("the menu could not be created (RuntimeError: no menu bar)", out)

    def test_the_report_says_when_the_menu_cannot_be_read(self):
        """No Qt (idalib, text mode) is "not read", never "holds nothing"."""
        _value, out = harness.capture_stdout(self.plugin.report_menu_entries)
        self.assertIn("the menu itself cannot be read here (no Qt in this "
                      "session)", out)

    def test_every_entry_label_starts_with_the_menu_name(self):
        """The Qt probe of round 116 finds the menu *by* these labels."""
        import pyclassinformer.ida_compat as ida_compat
        labels = [label for _name, label, _path in self.plugin._menu_entries()]
        self.assertEqual(7, len(labels))
        self.assertEqual(7, len(set(labels)))       # no two the same text
        for label in labels:
            self.assertTrue(label.startswith(ida_compat.MENU_LABEL + ":"),
                            label)
        # ... and the path is that label: a menu is named by its label in a path
        self.assertEqual(ida_compat.MENU_LABEL + "/", ida_compat.MENU_PATH)

    def test_the_report_says_what_create_menu_answered(self):
        """A ``False`` on a fresh start is not the reload it is meant to be."""
        import ida_kernwin
        self.assertEqual((True, ""),
                         getattr(ida_kernwin, self.plugin._MENU_ANSWER))
        _value, out = harness.capture_stdout(self.plugin.report_menu_entries)
        self.assertIn("create_menu() answered True", out)

    def test_the_load_reads_the_menus_too(self):
        """The Output window of a load carries the Qt answer, not only the report."""
        _value, out = harness.capture_stdout(self.entry.init)
        self.assertIn("the menu itself cannot be read here (no Qt in this "
                      "session)", out)          # what a session without Qt says
        self.assertIn("create_menu() answered", out)

    def test_an_empty_menu_of_ours_is_said_as_empty(self):
        saved = self.plugin.qtutils.menus_holding
        self.plugin.qtutils.menus_holding = \
            lambda prefix: [("PyClassInformer", [])]
        try:
            _value, out = harness.capture_stdout(self.plugin.report_menu_entries)
        finally:
            self.plugin.qtutils.menus_holding = saved
        self.assertIn("PyClassInformer: (no items)", out)
        self.assertIn("0 of the 7 labels are in a menu text for text", out)
        self.assertIn("the other 7 are not", out)

    def test_the_report_lists_what_ida_s_menu_holds(self):
        """The one question the action API cannot answer, asked of the menu.

        A real IDA 9.5 answered True to all fourteen calls of round 115 and drew
        three of the seven entries (round 116).
        """
        labels = [label for _where, label, _name in self.plugin._menu_entries()]
        menus = [("Plugins", labels[:3] + ["something else"])]
        saved = self.plugin.qtutils.menus_holding
        self.plugin.qtutils.menus_holding = lambda prefix: menus
        try:
            _value, out = harness.capture_stdout(self.plugin.report_menu_entries)
        finally:
            self.plugin.qtutils.menus_holding = saved
        self.assertIn("what IDA's menus hold now (read from Qt)", out)
        self.assertIn("Plugins: %s | something else" % " | ".join(labels[:3]), out)
        self.assertIn("3 of the 7 labels are in a menu text for text", out)
        self.assertIn("the other 4 are not:", out)
        self.assertIn(labels[3], out.split("the other 4 are not:")[1])

    def test_the_report_says_when_no_menu_holds_the_entries(self):
        saved = self.plugin.qtutils.menus_holding
        self.plugin.qtutils.menus_holding = lambda prefix: []
        try:
            _value, out = harness.capture_stdout(self.plugin.report_menu_entries)
        finally:
            self.plugin.qtutils.menus_holding = saved
        self.assertIn('no menu of this IDA holds an item starting with '
                      '"PyClassInformer"', out)

    def test_the_report_says_which_copy_and_which_ida(self):
        """The first two things to rule out, and neither is in the record.

        A copy that was not replaced, or an IDA that is not the one the user
        thinks: the report names the file (with its date) and the kernel version
        before it says anything about the entries (round 109).
        """
        import ida_kernwin
        _value, out = harness.capture_stdout(self.plugin.report_menu_entries)
        lines = out.splitlines()
        self.assertTrue(lines[0].startswith("[PyClassInformer] 1.1, loaded from "),
                        lines[0])
        self.assertIn("IDA %s" % ida_kernwin.get_kernel_version(), lines[1])
        self.assertIn("pyclassinformer_plugin.py", lines[1])
        self.assertRegex(lines[1], r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}\)")

    def test_the_date_of_the_plugin_file_is_said_even_when_unreadable(self):
        """``_file_date()`` is a line of the report; it may not raise."""
        self.assertIn("date not readable", self.plugin._file_date("/no/such/file.py"))

    def test_the_report_asks_ida_and_not_only_the_record(self):
        """IDA can answer one question about an action: the name and its label.

        The record says what *this session* did; ``get_action_label()``
        (kernwin.hpp:6235-6240) says what IDA has *now*.  A name that was taken
        out behind the plugin's back is the state the record cannot show, and it
        is exactly a missing entry (round 109).
        """
        import ida_kernwin
        import pyclassinformer.ida_compat as ida_compat
        name = "pyclassinformer:port_apply"
        where = "PyClassInformer/"
        _value, before = harness.capture_stdout(self.plugin.report_menu_entries)
        self.assertNotIn("IDA has no action", before)
        ida_kernwin.unregister_action(name)       # IDA drops it, the record does not
        _value, after = harness.capture_stdout(self.plugin.report_menu_entries)
        self.assertIn("IDA has no action by that name", after)
        self.assertEqual(ida_compat.menu_action_state(name, where), (True, True))
        self.assertIsNone(ida_compat.action_label_in_ida(name))
        # and a load puts it back: init() registers every name again, so the
        # banner that follows is telling the truth by the time it prints
        harness.capture_stdout(self.entry.init)
        self.assertIsNotNone(ida_compat.action_label_in_ida(name))

    def test_the_report_shows_a_label_that_is_not_this_copy(self):
        """A different label is a different copy: that is how an old one shows."""
        import ida_kernwin
        import pyclassinformer.ida_compat as ida_compat
        saved = ida_kernwin.ACTIONS["pyclassinformer:execute"].label
        ida_kernwin.ACTIONS["pyclassinformer:execute"].label = "Yet Another RTTI Parser"
        try:
            _value, out = harness.capture_stdout(self.plugin.report_menu_entries)
            self.assertEqual(ida_compat.action_label_in_ida("pyclassinformer:execute"),
                             "Yet Another RTTI Parser")
        finally:
            ida_kernwin.ACTIONS["pyclassinformer:execute"].label = saved
        self.assertIn("IDA's label is 'Yet Another RTTI Parser'", out)

    def test_the_label_is_read_whatever_the_typemap_returns(self):
        """The SDK shows the ``%apply``, not the typemap: three shapes to accept.

        A refusal may be ``None`` or an empty string, and a build without the
        ``result`` typemap answers the C++ ``bool``.  None of those may be read
        as a label, and only the first two mean "no such action" (round 109).
        """
        import ida_kernwin
        import pyclassinformer.ida_compat as ida_compat
        saved = ida_kernwin.get_action_label
        try:
            for answer, expected in (("", None), (None, None), (False, None),
                                     (True, True),
                                     ("PyClassInformer: x", "PyClassInformer: x")):
                ida_kernwin.get_action_label = lambda name, a=answer: a
                self.assertIs(ida_compat.action_label_in_ida("pyclassinformer:execute"),
                              expected)
            ida_kernwin.get_action_label = lambda name: ""
            _value, out = harness.capture_stdout(self.plugin.report_menu_entries)
            ida_kernwin.get_action_label = lambda name: True
            _value, boolean = harness.capture_stdout(self.plugin.report_menu_entries)
        finally:
            ida_kernwin.get_action_label = saved
        self.assertIn("IDA has no action by that name", out)
        self.assertNotIn("IDA's label is", out)
        # a bool is "IDA has it, label unreadable": no note, and no "label is True"
        self.assertNotIn("IDA has no action", boolean)
        self.assertNotIn("IDA's label is", boolean)

    def test_an_ida_without_get_action_label_says_nothing_extra(self):
        """IDA 7.x has no ``get_action_label()``; that is not "no such action".

        ``False`` from ``action_label_in_ida()`` means the call is missing, and
        the banner must not read it as seven missing entries (round 109).
        """
        import ida_kernwin
        saved = ida_kernwin.get_action_label
        del ida_kernwin.get_action_label
        try:
            _value, out = harness.capture_stdout(self.plugin.report_menu_entries)
            _value, banner = harness.capture_stdout(self.entry.init)
        finally:
            ida_kernwin.get_action_label = saved
        self.assertNotIn("IDA has no action", out)
        self.assertNotIn("Only", banner)
        self.assertIn("The JSON entries (import, preview, save) are in the PyClassInformer menu",
                      banner)

    def test_a_module_that_will_not_import_is_named_by_the_report(self):
        """A copy without its folder is the one case a count cannot show by names.

        ``_menu_entries()`` returns one line per *importable* module, so the
        report said "the entries of this session:" and listed one, as if the
        other six had never existed (round 108).
        """
        import builtins
        saved = builtins.__import__

        def failing(name, *args, **kwargs):
            if name == "pyclassinformer.pci_port":
                raise ImportError("No module named 'pyclassinformer.pci_port'")
            return saved(name, *args, **kwargs)

        builtins.__import__ = failing
        try:
            _value, loaded = harness.capture_stdout(self.plugin.PLUGIN_ENTRY().init)
            _value, out = harness.capture_stdout(self.plugin.report_menu_entries)
            entries = self.plugin._menu_entries()
            failures = list(self.plugin._IMPORT_FAILURES)
        finally:
            builtins.__import__ = saved
        self.assertEqual([module for module, _error in failures],
                         ["pyclassinformer.pci_port"])
        self.assertIn("pyclassinformer.pci_port could not be imported", out)
        self.assertIn("is the pyclassinformer folder next to", out)
        self.assertNotIn("the JSON entries are also in the right-click menu", out)
        self.assertEqual(len(entries), 4)          # its three cannot be named
        self.assertIn("Only 4 of the 7 entries are in the PyClassInformer menu", loaded)
        self.assertNotIn("The JSON entries (import, preview, save) are in "
                         "PyClassInformer menu", loaded)

    def test_the_banner_does_not_claim_an_entry_that_is_not_there(self):
        """The sentence is printed for the entries that made it, not for all.

        A copy whose folder was not replaced, or an IDA that refused a name, got
        the sentence of round 103 right below the warning that the entries were
        missing -- the banner asserted what the line above had just denied
        (round 108).
        """
        import ida_kernwin
        saved = ida_kernwin.register_action

        def refuses_the_port_ones(desc):
            if desc.name.startswith("pyclassinformer:port"):
                return False
            return saved(desc)

        ida_kernwin.register_action = refuses_the_port_ones
        try:
            _value, out = harness.capture_stdout(self.plugin.PLUGIN_ENTRY().init)
        finally:
            ida_kernwin.register_action = saved
        self.assertNotIn("The JSON entries (import, preview, save) are in "
                         "PyClassInformer menu", out)
        self.assertIn("Only 4 of the 7 entries are in the PyClassInformer menu", out)
        self.assertIn("report_menu_entries() lists them", out)

    def test_a_teardown_after_an_unload_is_harmless(self):
        self.entry.term()
        self.entry.term()          # __del__ may run as well
        import ida_kernwin
        self.assertEqual(ida_kernwin.ACTIONS, {})


class TestOptionsEntry(unittest.TestCase):
    """The menu entry: ask the options, then run (or say why nothing ran)."""

    def setUp(self):
        harness.reset_modules()
        self.plugin = __import__("importlib").import_module("pyclassinformer_plugin")
        import pyclassinformer.pci_config_form as pci_config_form
        import pyclassinformer.pyclassinformer as pci_core
        self.form_mod = pci_config_form
        self.core = pci_core
        self.calls = []
        self.original_core = pci_core.run_pci
        self.original_show = pci_config_form.pci_form_t.show
        # the entry writes the answers of the dialog to a file; a test must
        # never write the one of the machine it runs on (round 124)
        import pyclassinformer.pci_config as pci_config
        self.config_mod = pci_config
        self.tmpdir = tempfile.mkdtemp(prefix="pci_entry_")
        self.options = os.path.join(self.tmpdir, "pci_options.json")
        self.original_path = pci_config.PATH
        pci_config.PATH = self.options

    def tearDown(self):
        self.core.run_pci = self.original_core
        self.form_mod.pci_form_t.show = self.original_show
        self.config_mod.PATH = self.original_path
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def _run(self, show):
        self.form_mod.pci_form_t.show = staticmethod(show)

        def fake_run(config=None, icon=-1):
            self.calls.append(config)
        self.core.run_pci = fake_run
        # the entry point requires (and so reloads) the modules it runs: the
        # doubles above are pinned first, or the reload would re-define them
        undo = harness.pin_modules()
        try:
            self.output = harness.capture_stdout(
                lambda: self.plugin.pci_plugmod_t.run_pci())[1]
        finally:
            undo()

    def test_the_chosen_options_are_used(self):
        import pyclassinformer.pci_config as pci_config
        config = pci_config.pci_config(alldata=True, verbose=True)
        self._run(lambda: config)
        self.assertEqual(self.calls, [config])
        self.assertEqual(self.output, "")

    def test_cancelling_runs_nothing(self):
        self._run(lambda: None)
        self.assertEqual(self.calls, [])
        self.assertEqual(self.output.strip(), "[PyClassInformer] Canceled")

    def test_the_answers_of_the_dialog_are_the_next_dialog(self):
        """Round 124: twelve boxes, re-ticked on every run, are eleven too many.

        The answers are written next to the module and the next dialog starts
        with them, so a second run is a look at the dialog and Enter.
        """
        import pyclassinformer.pci_config as pci_config
        config = pci_config.pci_config(alldata=True, verbose=True, annotate=False)
        self._run(lambda: config)
        self.assertEqual(self.calls, [config])
        self.assertTrue(os.path.isfile(self.options))
        saved = pci_config.saved(self.options)
        self.assertTrue(saved.alldata)
        self.assertTrue(saved.verbose)
        self.assertFalse(saved.annotate)

    def test_an_unticks_the_box_and_the_file_is_not_written(self):
        import pyclassinformer.pci_config as pci_config
        self._run(lambda: pci_config.pci_config(remember=False))
        self.assertEqual(len(self.calls), 1)          # the run still happened
        self.assertFalse(os.path.exists(self.options))

    def test_a_file_that_cannot_be_written_says_so_and_the_run_goes_on(self):
        import pyclassinformer.pci_config as pci_config
        pci_config.PATH = self.tmpdir             # a directory, not a file
        self._run(lambda: pci_config.pci_config(verbose=True))
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(self.output.count("Warning:"), 1)
        self.assertIn("the options could not be saved to {}".format(self.tmpdir),
                      self.output)

    def test_a_cancelled_dialog_writes_nothing(self):
        self._run(lambda: None)
        self.assertEqual(self.calls, [])
        self.assertFalse(os.path.exists(self.options))

    def test_a_dialog_that_cannot_open_is_a_warning_not_a_crash(self):
        def boom():
            raise RuntimeError("no Qt")
        self._run(boom)
        self.assertEqual(self.calls, [])
        self.assertIn("Warning: could not show the options", self.output)
        self.assertIn("no Qt", self.output)
        self.assertIn("Nothing was done", self.output)


class TestHierarchyFromTypesTree(unittest.TestCase):
    """The Method Classifier shows a base class only the types know."""

    DAMAGED = [{"name": "Dog", "bases": [], "vftables": [
        {"offset": 0, "methods": ["Dog::speak"]}], "bad_chd_signature": True}]

    def _tree(self, bases=None):
        def setup(img):
            if bases is not None:
                harness.define_class_type("Dog", bases)

        img, expected = harness.build(self.DAMAGED, x64=True, extra_setup=setup)
        result = harness.quiet(harness.parse, img)
        import pyclassinformer.method_classifier as mc
        import pyclassinformer.pci_config as pci_config
        return harness.quiet(mc.method_classifier, result,
                             config=pci_config.pci_config(rnvm=False, rncd=False))

    def _names(self, tree):
        return [tree.items[i][1] for i in range(tree.OnGetSize())]

    def test_the_base_class_gets_a_row(self):
        import ida_idaapi
        tree = self._tree(["Animal"])
        names = self._names(tree)
        self.assertIn("base class from types: Animal", names)
        index = names.index("base class from types: Animal")
        # a type has no address: the row says so instead of inventing one
        self.assertEqual(tree.items[index][0], "")
        self.assertEqual(tree.OnGetEA(index), ida_idaapi.BADADDR)
        # the descriptor still says why it was ignored
        self.assertTrue([n for n in names
                         if n.startswith("CHD at") and "ignored, signature 0x1" in n], names)

    def test_without_a_type_there_is_no_such_row(self):
        tree = self._tree(None)
        self.assertFalse([n for n in self._names(tree) if "from types" in n])


class TestMethodClassifier(unittest.TestCase):

    def test_renaming(self):
        img, expected = harness.build(classes_mixed(), x64=True, name_functions=False)
        result = harness.quiet(harness.parse, img)
        import pyclassinformer.lib_classes_checker as libchk
        libchk.set_libflag(result)
        import pyclassinformer.method_classifier as mc
        import pyclassinformer.pci_config as pci_config
        harness.quiet(mc.method_classifier, result,
                      config=pci_config.pci_config())

        import ida_funcs
        for ea, col in result.items():
            for vfea in col.vfeas:
                name = ida_funcs.get_func_name(vfea)
                self.assertTrue(name.startswith(col.name.split("<")[0] + "::"), name)
            for funcea in col.refeas:
                self.assertTrue(ida_funcs.get_func_name(funcea).startswith(
                    col.name.split("<")[0] + "::"))

    def test_func_lib_flag(self):
        img, expected = harness.build(classes_mixed(), x64=True, name_functions=False)
        result = harness.quiet(harness.parse, img)
        import pyclassinformer.lib_classes_checker as libchk
        libchk.set_libflag(result)
        import pyclassinformer.method_classifier as mc
        import pyclassinformer.pci_config as pci_config
        harness.quiet(mc.method_classifier, result, config=pci_config.pci_config())

        import ida_funcs
        for ea, col in result.items():
            for vfea in col.vfeas:
                f = ida_funcs.get_func(vfea)
                if col.name.startswith("std::"):
                    self.assertTrue(f.flags & ida_funcs.FUNC_LIB, col.name)
                else:
                    self.assertFalse(f.flags & ida_funcs.FUNC_LIB, col.name)

    def test_a_library_flag_ida_refuses_is_said(self):
        """``funcs.hpp:915``: the answer is "success", and it was not read here.

        The flag is what the colour, the *Lib* column and the port file's
        ``library`` field read, so a refusal is a class that stays user code --
        and this path wrote it and said nothing, while the port path had counted
        it since round 84 (round 97).
        """
        img, expected = harness.build(classes_mixed(), x64=True, name_functions=False)
        result = harness.quiet(harness.parse, img)
        import ida_funcs
        import pyclassinformer.lib_classes_checker as libchk
        import pyclassinformer.method_classifier as mc
        libchk.set_libflag(result)
        vector = [col for col in result.values() if col.name == "std::vector"][0]
        saved = ida_funcs.set_func_flags
        ida_funcs.set_func_flags = lambda *args: False
        try:
            counters = {}
            _renamed, output = harness.capture_stdout(
                mc.rename_funcs, vector.vfeas, "std::vector::", is_lib=True,
                counters=counters)
        finally:
            ida_funcs.set_func_flags = saved
        self.assertEqual(counters.get("lib_refused", 0), 1)
        self.assertIn("IDA refused to mark the function at {:#x} as a library "
                      "function; it is still user code.".format(vector.vfeas[0]),
                      output)
        for vfea in vector.vfeas:
            self.assertFalse(ida_funcs.get_func_flags(vfea) & ida_funcs.FUNC_LIB)

    def test_the_refusals_past_the_fifth_are_a_count(self):
        """A database may refuse hundreds: five lines and a count, not a wall."""
        library = "std::big"
        img, expected = harness.build(
            [{"name": library, "bases": [], "vftables": [
                {"offset": 0, "methods": [library + "::m{}".format(i)
                                          for i in range(7)]}]}],
            x64=True, name_functions=False)
        result = harness.quiet(harness.parse, img)
        import ida_funcs
        import pyclassinformer.lib_classes_checker as libchk
        import pyclassinformer.method_classifier as mc
        import pyclassinformer.pci_config as pci_config
        libchk.set_libflag(result)
        saved = ida_funcs.set_func_flags
        ida_funcs.set_func_flags = lambda *args: False
        try:
            _tree, output = harness.capture_stdout(
                mc.method_classifier, result, config=pci_config.pci_config())
        finally:
            ida_funcs.set_func_flags = saved
        column = [col for col in result.values() if col.name == library][0]
        total = len(column.vfeas) + len(column.refeas)
        self.assertGreater(total, mc.MAX_WARNINGS)
        self.assertEqual(output.count("IDA refused to mark the function"),
                         mc.MAX_WARNINGS)
        self.assertIn("and {} more functions IDA would not mark as library."
                      .format(total - mc.MAX_WARNINGS), output)
        # the numbers themselves, not only the constant: every figure above is
        # derived from `mc.MAX_WARNINGS`, so moving it moved the test with it and
        # the classifier's own copy of 5 was the one site of §5 no test could see
        # (round 227).  Seven functions, five spelled out, two counted.
        self.assertEqual(5, mc.MAX_WARNINGS)
        self.assertEqual(8, total)
        self.assertEqual(5, output.count("IDA refused to mark the function"))
        self.assertIn("and 3 more functions IDA would not mark as library.", output)

    def test_an_empty_virtual_method_gets_the_class_prefix(self):
        """IDA names an empty function "nullsub_3": it belongs to its class too."""
        img, expected = harness.build(classes_mixed(), x64=True, name_functions=False)
        result = harness.quiet(harness.parse, img)
        import ida_funcs
        import image
        import pyclassinformer.method_classifier as mc
        vfea = list(result.values())[0].vfeas[0]
        # IDA's own name for an empty function, and IDA's own *kind* of name: a
        # dummy name comes from the analysis, not from a script -- a set_name()
        # call would make it a user name (bytes.hpp:943) and the classifier
        # would rightly leave it alone (round 83)
        image.IMAGE.set_name(vfea, "nullsub_3", "dummy")
        self.assertEqual(mc.rename_funcs([vfea], "Dog::"), 1)
        self.assertEqual(ida_funcs.get_func_name(vfea), "Dog::nullsub_3")

    def test_a_prefix_is_not_added_to_a_name_this_database_holds(self):
        """No ``SN_FORCE``: the alternative would be ``Dog::nullsub_3_1``.

        ``name.hpp``, line 81: the flag answers a duplicate with "variations with a
        numerical suffix like '_123'".  The classifier does not pass it, so a
        name another address holds is a failure and the function keeps its own
        (round 80).
        """
        img, expected = harness.build(classes_mixed(), x64=True, name_functions=False)
        result = harness.quiet(harness.parse, img)
        import ida_funcs
        import ida_name
        import image
        import pyclassinformer.method_classifier as mc
        vfea = list(result.values())[0].vfeas[0]
        other = list(result.values())[-1].vfeas[0]
        # a dummy name, so that the duplicate is the *only* reason the function
        # keeps it: a set_name() call would make it a user name, and the
        # classifier would not touch it whatever the other address holds
        image.IMAGE.set_name(vfea, "nullsub_3", "dummy")
        ida_name.set_name(other, "Dog::nullsub_3", ida_name.SN_NOWARN)
        self.assertEqual(mc.rename_funcs([vfea], "Dog::"), 0)
        self.assertEqual(ida_funcs.get_func_name(vfea), "nullsub_3")

    def test_a_name_the_user_set_is_left_alone(self):
        img, expected = harness.build(classes_mixed(), x64=True, name_functions=False)
        result = harness.quiet(harness.parse, img)
        import ida_funcs
        import ida_name
        import pyclassinformer.method_classifier as mc
        vfea = list(result.values())[0].vfeas[0]
        ida_name.set_name(vfea, "MyMethod", ida_name.SN_NOCHECK | ida_name.SN_FORCE)
        self.assertEqual(mc.rename_funcs([vfea], "Dog::"), 0)
        self.assertEqual(ida_funcs.get_func_name(vfea), "MyMethod")

    def test_a_user_name_that_looks_like_an_id_name_is_left_alone(self):
        """The classifier asks the database, not the first characters (§4.42).

        ``sub_parse_header`` is a name somebody wrote; IDA's own ``sub_140001000``
        is a dummy name (bytes.hpp:927) and may be replaced.  A prefix cannot tell
        them apart, and the classifier used to decide by the prefix.
        """
        img, expected = harness.build(classes_mixed(), x64=True, name_functions=False)
        result = harness.quiet(harness.parse, img)
        import ida_funcs
        import ida_name
        import pyclassinformer.method_classifier as mc
        vfea = list(result.values())[0].vfeas[0]
        self.assertTrue(ida_name.set_name(vfea, "sub_parse_header"))
        self.assertEqual(mc.rename_funcs([vfea], "Dog::"), 0)
        self.assertEqual(ida_funcs.get_func_name(vfea), "sub_parse_header")

    def _classifier_without_the_name_predicates(self, name):
        """``(renamed, the name now)`` for one slot on an IDA that cannot answer.

        ``name_kind()`` answers ``None`` when any of its three predicates is
        missing (``ida_compat.name_kind()``), which is what an IDA too old to
        have them is, and then the fallback prefix decides.  The three are put
        back whatever the test does.
        """
        img, expected = harness.build(classes_mixed(), x64=True, name_functions=False)
        result = harness.quiet(harness.parse, img)
        import ida_bytes
        import ida_funcs
        import image
        import pyclassinformer.method_classifier as mc
        vfea = list(result.values())[0].vfeas[0]
        image.IMAGE.set_name(vfea, name, "dummy")
        saved = {key: getattr(ida_bytes, key)
                 for key in ("has_dummy_name", "has_auto_name", "has_user_name")}
        for key in saved:
            delattr(ida_bytes, key)
        try:
            renamed = mc.rename_funcs([vfea], "Dog::")
            return renamed, ida_funcs.get_func_name(vfea)
        finally:
            for key, value in saved.items():
                setattr(ida_bytes, key, value)

    def test_a_name_ida_made_is_renamed_when_nobody_can_be_asked(self):
        """The fallback held three prefixes; IDA's own list has seven (round 266).

        ``AUTO_NAME_PREFIXES`` is in ``ida_compat`` now, beside ``name_kind()``,
        and ``thunk_`` and the ``j_`` forms are in it: a method IDA had named
        ``thunk_140001020`` used to keep that name for ever on a database whose
        predicates are missing, while the port called the same name IDA's own --
        two modules, one rule, two answers.  No test entered the fallback before
        these, which is why the classifier's three prefixes could sit in the
        source unanswered.
        """
        for name in ("thunk_140001020", "j_sub_401000", "j_nullsub_2"):
            renamed, now = self._classifier_without_the_name_predicates(name)
            self.assertEqual(1, renamed, name)
            self.assertEqual("Dog::" + name, now, name)

    def test_a_name_a_person_wrote_is_kept_when_nobody_can_be_asked(self):
        """``unknown_`` is wider than IDA's ``unknown_libname_`` (round 266).

        The fallback cannot be right in both directions (round 83, and the
        docstring of ``ida_compat.is_auto_name()``): a name somebody wrote that
        *does* begin with one of the prefixes is still renamed on a database that
        cannot be asked.  What it must not do is rename a name that begins with
        none of them, and ``unknown_thing`` began with the classifier's own
        ``unknown_``, which IDA never writes by itself.
        """
        renamed, now = self._classifier_without_the_name_predicates("unknown_thing")
        self.assertEqual(0, renamed)
        self.assertEqual("unknown_thing", now)

    def test_the_two_modules_ask_one_question_about_a_name(self):
        """The classifier's fallback and the port's answer agree (round 266).

        ``test_ida_compat`` holds the list itself; this is the *caller*: with the
        predicates gone, a name the port calls IDA's own is a name the classifier
        replaces, and one it does not is one the classifier keeps.
        """
        import pyclassinformer.pci_port as pci_port
        for name in ("thunk_140001020", "j_unknown_libname_9", "unknown_libname_7",
                     "unknown_thing", "MyMethod"):
            renamed, now = self._classifier_without_the_name_predicates(name)
            self.assertEqual(1 if pci_port.is_auto_name(name) else 0, renamed, name)

    def test_a_slot_inside_a_function_is_named_at_the_functions_start(self):
        """``set_name()``: "tail bytes can't have names" (name.hpp:39).

        A vftable slot that points into the middle of a function cannot carry a
        name of its own -- the name belongs to the function's start, and the model
        used to accept it at the slot, so a classifier that named the wrong
        address looked exactly like a correct one (round 84).  The same address
        is the one ``set_func_flags()`` wants (funcs.hpp:913).
        """
        img, expected = harness.build(classes_mixed(), x64=True, name_functions=False)
        result = harness.quiet(harness.parse, img)
        import ida_funcs
        import pyclassinformer.method_classifier as mc
        vfea = list(result.values())[0].vfeas[0]
        ida_funcs.del_func(vfea)
        ida_funcs.add_func(vfea - 8, vfea + 8)
        self.assertTrue(mc.rename_func(vfea, "Dog::", "speak", is_lib=True))
        self.assertEqual(ida_funcs.get_func_name(vfea - 8), "Dog::speak")
        self.assertTrue(ida_funcs.get_func_flags(vfea - 8) & ida_funcs.FUNC_LIB)

    def test_a_slot_that_is_not_a_function_is_not_named(self):
        """The empty answer, not ``None``: ``get_func_name()`` returns a length.

        ``funcs.hpp:516`` -- "``\\return`` length of the function name", so no
        function at the address is a length of zero.  The model answered ``None``
        and the guard here tested ``is None``: a vftable slot that points at
        something that is not a function was given a method's name (round 85).
        """
        img, expected = harness.build(classes_mixed(), x64=True, name_functions=False)
        result = harness.quiet(harness.parse, img)
        import ida_funcs
        import ida_name
        import pyclassinformer.method_classifier as mc
        vfea = list(result.values())[0].vfeas[0]
        ida_funcs.del_func(vfea)
        before = ida_name.get_name(vfea)
        self.assertEqual("", ida_funcs.get_func_name(vfea))
        self.assertFalse(mc.rename_func(vfea, "Dog::", "speak"))
        self.assertEqual(ida_name.get_name(vfea), before)

    def test_disabled_config_does_nothing(self):
        img, expected = harness.build(classes_mixed(), x64=True, name_functions=False)
        result = harness.quiet(harness.parse, img)
        import pyclassinformer.method_classifier as mc
        import pyclassinformer.pci_config as pci_config
        tree = harness.quiet(mc.method_classifier, result,
                             config=pci_config.pci_config(exana=False, mvvm=False, mvcd=False,
                                                          rnvm=False, rncd=False))
        self.assertIsNone(tree)

    def test_the_order_of_the_paths_does_not_depend_on_the_order_of_the_result(self):
        img, expected = harness.build(harness.MI_CLASSES, x64=True)
        result = harness.quiet(harness.parse, img)
        import pyclassinformer.method_classifier as mc
        paths = mc.get_base_classes(result)
        rule = lambda ea: (len(paths[ea]), [bcd.name for bcd in paths[ea]], ea)
        self.assertEqual(list(paths), sorted(result, key=rule))
        shuffled = dict(reversed(list(result.items())))
        self.assertEqual(list(mc.get_base_classes(shuffled)), list(paths))

    def test_get_base_classes_sorted(self):
        img, expected = harness.build(harness.MI_CLASSES, x64=True)
        result = harness.quiet(harness.parse, img)
        import pyclassinformer.method_classifier as mc
        paths = mc.get_base_classes(result)
        self.assertEqual(set(paths), set(result))
        for ea, path in paths.items():
            # the path is reversed: top-most base first, the class of the
            # vftable (or the base subobject that owns it) last
            self.assertTrue(path)
        derived = {result[ea].offset: [b.name for b in path]
                   for ea, path in paths.items() if result[ea].name == "Derived"}
        self.assertEqual(derived[0][-1], "Derived")
        self.assertEqual(derived[8][-1], "Base2")


class TestMethodTree(unittest.TestCase):

    def setUp(self):
        self.img, self.expected = harness.build(harness.MI_CLASSES, x64=True)
        self.result = harness.quiet(harness.parse, self.img)
        import pyclassinformer.method_classifier as mc
        import pyclassinformer.pci_config as pci_config
        self.tree = harness.quiet(mc.method_classifier, self.result,
                                  config=pci_config.pci_config())

    def _rows(self):
        return [self.tree.OnGetLine(i) for i in range(self.tree.OnGetSize())]

    def test_the_folders_are_created_level_by_level(self):
        """The tree builds "/classes/.../" on a dirtree that wants each level."""
        import ida_dirtree
        import pyclassinformer.mc_tree as mc_tree
        import pyclassinformer.method_classifier as mc

        original = ida_dirtree.dirtree_t
        created = {}

        def factory(dirspec):
            tree = StrictTree(original(dirspec))
            created["tree"] = tree
            return tree

        paths = mc.get_base_classes(self.result)
        ida_dirtree.dirtree_t = factory
        try:
            tree = harness.quiet(mc_tree.show_mc_tree_t, self.result, paths)
        finally:
            ida_dirtree.dirtree_t = original
        strict = created["tree"]
        self.assertTrue(strict.calls)
        self.assertTrue(tree.OnGetSize() > 0)
        for index, path in enumerate(strict.calls):
            parts = path.strip("/").split("/")
            parent = "/" if len(parts) == 1 else "/" + "/".join(parts[:-1]) + "/"
            if parent != "/":
                self.assertIn(parent, strict.calls[:index], path)
        self.assertEqual(sorted(strict.calls), sorted(set(strict.calls)))

    def test_tree_has_items(self):
        rows = self._rows()
        self.assertTrue(any(r[1].startswith("vtable__") for r in rows))
        self.assertTrue(any("COL at" in r[1] for r in rows))
        self.assertTrue(any("TD at" in r[1] for r in rows))
        self.assertTrue(any("CHD at" in r[1] for r in rows))

    def test_rtti_items_point_to_the_structures(self):
        rows = self._rows()
        eas = {r[0] for r in rows}
        for info in self.expected["vftables"].values():
            self.assertIn(hex(info["td"]), eas)
            self.assertIn(hex(info["chd"]), eas)

    def test_no_duplicated_folder(self):
        """The tree must not contain 'virtual methods/virtual methods/'."""
        for dirpath, _ in self.tree.dirspec.inodes:
            self.assertFalse(dirpath.endswith("virtual methods/virtual methods/"), dirpath)

    def test_col_item_points_to_the_locator(self):
        rows = self._rows()
        eas = {r[0] for r in rows}
        for col in self.result.values():
            expected = "COL at {:#x}".format(col.ea)
            if col.offset:
                expected += " (+{:#x})".format(col.offset)
            self.assertIn(expected, [r[1] for r in rows])
            self.assertIn(hex(col.ea), eas)

    def _paths(self):
        out = {}
        for i in range(self.tree.OnGetSize()):
            dirpath, name = self.tree.dirspec.get_name_idx(i)
            out.setdefault(dirpath, []).append(name)
        return out

    def test_every_vftable_of_the_database_has_a_row(self):
        """One row per vftable, and no two rows with one name.

        A row is added only when the folder takes a new name: a name it already
        holds answers -1, and the row is then in neither the folder nor the
        list (see the fifth shape of `test_the_missing_shapes.py`, round 273).
        This is the invariant that keeps that from happening quietly: the number
        of ``vtable__`` rows is the number of vftables of the run.
        """
        names = [row[1] for row in self._rows() if row[1].startswith("vtable__")]
        self.assertEqual(len(self.result), len(names))
        self.assertEqual(len(names), len(set(names)))
        # the second vftable of the multiple-inheritance fixture is one of them,
        # and its row carries the subobject the hierarchy names
        self.assertIn("vtable__Derived for Base2 (+0x8)", names)

    def test_the_vftable_of_a_base_subobject_has_its_own_folder(self):
        """The secondary vftable and its methods name the subobject offset."""
        paths = self._paths()
        self.assertIn("vtable__Derived for Base2 (+0x8)",
                      paths["/Derived/vftable/"])
        self.assertEqual(paths["/Derived/virtual methods/for Base2 (+0x8)/"],
                         ["Derived::b1"])
        # no doubled "virtual methods/virtual methods" folder (older versions)
        self.assertFalse([d for d in paths if d.count("virtual methods") > 1], paths)

    def test_bcd_items_are_reachable(self):
        """Every base class descriptor of the hierarchy is a jumpable item."""
        rows = self._rows()
        texts = {r[1]: r[0] for r in rows}
        bcds = [bcd for col in self.result.values() for bcd in col.bases]
        self.assertTrue(bcds)
        for bcd in bcds:
            # the item names the base class descriptor and the type descriptor
            # it points at, so both can be reached from the hierarchy folder
            key = "BCD at {:#x} (TD {:#x})".format(bcd.ea, bcd.tdea)
            self.assertIn(key, texts, bcd.name)
            self.assertEqual(texts[key], hex(bcd.ea))

    def test_chd_item_counts_the_hierarchy_entries(self):
        rows = [r[1] for r in self._rows()]
        derived = [text for text in rows if text.startswith("CHD at")]
        self.assertTrue(any("(3 entries)" in text for text in derived), derived)
        self.assertTrue(any("(1 entry)" in text for text in derived), derived)

    def test_the_vftable_rows_carry_the_numbers_of_the_list(self):
        """One row per vftable, with the numbers of the result list.

        The tree leaves a zero blank (a tree with a column of zeros is hard to
        read); the list prints it.  Everything else is the same text.
        """
        import pyclassinformer.pci_chooser as pci_chooser
        chooser = pci_chooser.pci_chooser_t("[t]", self.result)
        listed = {chooser.OnGetLine(i)[0]: chooser.OnGetLine(i)
                  for i in range(chooser.OnGetSize())}
        rows = [r for r in self._rows() if r[1].startswith("vtable__")]
        self.assertEqual(len(rows), len(self.result))
        for row in rows:
            import pyclassinformer.pci_report as pci_report
            idx = {c["key"]: j for j, c in enumerate(pci_report.COLUMNS)}
            vftable, _name, offset, cd_offset, flags, entries, pure, ctors = row[:8]
            reference = listed[vftable]
            self.assertEqual(offset, reference[idx["offset"]], vftable)
            self.assertEqual(flags, reference[idx["flags"]], vftable)
            self.assertEqual(entries, reference[idx["bases"]], vftable)
            self.assertEqual(pure or "0", reference[idx["pure"]], vftable)
            self.assertEqual(ctors or "0", reference[idx["refs"]], vftable)

    def test_every_slot_of_the_result_is_in_the_folder_of_its_vftable(self):
        """The tree and the parser show the same virtual methods."""
        import ida_name
        paths = self._paths()
        for vftable, col in self.result.items():
            owner = col.get_owner_name(self.result)
            folder = "/{}/virtual methods/".format(col.name)
            if owner != col.name:
                folder += "for {} (+{:#x})/".format(owner, col.offset)
            self.assertEqual(paths.get(folder), [ida_name.get_short_name(ea) for ea in col.vfeas],
                             (vftable, folder))

    def test_the_rows_of_a_library_class_are_colored(self):
        """The README promises the coloring on the list and on the tree."""
        img, expected = harness.build(classes_mixed(), x64=True)
        result = harness.quiet(harness.parse, img)
        import pyclassinformer.lib_classes_checker as libchk
        libchk.set_libflag(result)
        import pyclassinformer.method_classifier as mc
        import pyclassinformer.pci_config as pci_config
        tree = harness.quiet(mc.method_classifier, result,
                             config=pci_config.pci_config(),
                             libcolor=0x11, defcolor=0x22)
        rows = [tree.OnGetLine(i) for i in range(tree.OnGetSize())]
        colors = [tree.OnGetLineAttr(i) for i in range(tree.OnGetSize())]
        self.assertEqual(len(colors), len(rows))
        colors_of = {}
        for row, color in zip(rows, colors):
            colors_of.setdefault(row[1], color)
        vector_rows = [name for name in colors_of if name.startswith(("std::", "vector::", "vtable__std"))]
        self.assertTrue(vector_rows, list(colors_of)[:5])
        for name in vector_rows:
            self.assertEqual(colors_of[name], (0x11, 0), name)
        dog_rows = [name for name in colors_of if name.startswith(("Dog::", "vtable__Dog"))]
        self.assertTrue(dog_rows)
        for name in dog_rows:
            self.assertEqual(colors_of[name], (0x22, 0), name)

    def test_the_library_state_is_a_column(self):
        """The tree said "lib" with a color and nothing about "unknown"."""
        import pyclassinformer.lib_classes_checker as libchk
        import pyclassinformer.mc_tree as mc_tree
        import pyclassinformer.pci_chooser as pci_chooser
        import pyclassinformer.pci_report as pci_report
        import pyclassinformer.method_classifier as mc
        import pyclassinformer.pci_config as pci_config

        img, expected = harness.build(classes_mixed(), x64=True)
        result = harness.quiet(harness.parse, img)
        lib_column = [title for title, _ in mc_tree.COLUMNS].index("Lib")
        list_column = {c["key"]: j for j, c in enumerate(pci_report.COLUMNS)}["lib"]

        def compare():
            tree = harness.quiet(mc.method_classifier, result,
                                 config=pci_config.pci_config())
            chooser = pci_chooser.pci_chooser_t("[t]", result)
            listed = {chooser.OnGetLine(i)[0]: chooser.OnGetLine(i)
                      for i in range(chooser.OnGetSize())}
            pairs = []
            for i in range(tree.OnGetSize()):
                row = tree.OnGetLine(i)
                if row[0] in listed and row[1].startswith("vtable__"):
                    pairs.append((row[lib_column], listed[row[0]][list_column]))
            return pairs

        # before the classification the answer is "unknown" on both surfaces
        pairs = compare()
        self.assertTrue(pairs)
        for tree_cell, list_cell in pairs:
            self.assertEqual(tree_cell, "unknown")
            self.assertEqual(list_cell, "unknown")
        # after it, the two say the same word for every row
        libchk.set_libflag(result)
        pairs = compare()
        self.assertTrue(pairs)
        self.assertTrue(all(tree_cell == list_cell for tree_cell, list_cell in pairs),
                        pairs)

    def test_the_type_descriptor_item_names_the_mangled_name(self):
        """The mangled name is the only searchable handle on the descriptor."""
        rows = [r[1] for r in self._rows()]
        for col in self.result.values():
            if col.td is not None and col.td.mangled:
                self.assertIn("TD at {:#x} ({})".format(col.tdea, col.td.mangled),
                              rows)

    def test_the_base_class_array_item_names_the_dropped_entries(self):
        """A damaged array says which entries it could not give (round 43)."""
        img, expected = harness.build(harness.MI_CLASSES, x64=True)
        bca = expected["classes"]["Derived"]["bca"]
        img.img.write_uint(bca + 4, 0, 4)        # one entry points nowhere
        result = harness.quiet(harness.parse, img)
        import pyclassinformer.method_classifier as mc
        import pyclassinformer.pci_config as pci_config
        tree = harness.quiet(mc.method_classifier, result, config=pci_config.pci_config())
        names = [tree.dirspec.get_name_idx(i)[1] for i in range(tree.OnGetSize())]
        self.assertIn("BCA at {:#x}; skipped: 1 entry (invalid pointer)".format(bca),
                      names)

    def test_a_from_types_base_class_is_not_jumped_to(self):
        """An item without an address (the base class of a PDB) does not jump."""
        import idc
        harness.define_class_type("Dog", ["Animal"])
        img, expected = harness.build([{"name": "Dog", "bases": [], "vftables": [
            {"offset": 0, "methods": ["Dog::s"]}], "bad_chd_signature": True}], x64=True,
            extra_setup=lambda i: harness.define_class_type("Dog", ["Animal"]))
        result = harness.quiet(harness.parse, img)
        import pyclassinformer.method_classifier as mc
        import pyclassinformer.pci_config as pci_config
        tree = harness.quiet(mc.method_classifier, result, config=pci_config.pci_config())
        index = [i for i in range(tree.OnGetSize())
                 if tree.items[i][1].startswith("base class from types")]
        self.assertTrue(index, [tree.items[i][1] for i in range(tree.OnGetSize())])
        before = list(idc.JUMPED)
        tree.OnSelectLine(index[0])
        self.assertEqual(list(idc.JUMPED), before)

    def test_an_unnamed_function_still_gets_a_row_name(self):
        """A row without a name cannot be searched for, so it borrows the
        address, the way IDA names a function it has no name for."""
        img, expected = harness.build(harness.MI_CLASSES, x64=True, name_functions=False)
        result = harness.quiet(harness.parse, img)
        import pyclassinformer.method_classifier as mc
        import pyclassinformer.pci_config as pci_config
        tree = harness.quiet(mc.method_classifier, result,
                             config=pci_config.pci_config(rnvm=False, rncd=False))
        rows = [tree.OnGetLine(i) for i in range(tree.OnGetSize())]
        self.assertTrue(rows)
        for row in rows:
            self.assertTrue(row[1], row)
        self.assertTrue(any(r[1].startswith("sub_") for r in rows), rows[:5])

    def test_only_unusual_flags_appear_in_a_folder_name(self):
        """HASPCHD is set on every entry MSVC writes, so it earns no place in
        the tree; a bit that says something new does."""
        img, expected = harness.build(harness.MI_CLASSES, x64=True)
        # the hierarchy entry of Base2 in Derived's base class array
        bcd_ea = expected["classes"]["Derived"]["bcds"][2]
        img.img.write_uint(bcd_ea + 20, 0x41, 4)      # HASPCHD | NOTVISIBLE
        result = harness.quiet(harness.parse, img)
        import pyclassinformer.method_classifier as mc
        import pyclassinformer.pci_config as pci_config
        tree = harness.quiet(mc.method_classifier, result, config=pci_config.pci_config())
        dirs = [dirpath for dirpath, _ in tree.dirspec.inodes]
        self.assertFalse([d for d in dirs if "[h]" in d], dirs)
        self.assertTrue([d for d in dirs if "Base2 (8,-1,0) [NOTVISIBLE]" in d], dirs)

    def test_ea_column_is_the_last_field(self):
        for i in range(self.tree.OnGetSize()):
            self.assertEqual(self.tree.OnGetEA(i), self.tree.items[i][-1])

    def test_dirtree_can_be_walked_recursively(self):
        """dirtree_utils.get_full_paths() must find every item of the tree."""
        import pyclassinformer.dirtree_utils as dirtree_utils
        paths = [path for path, de, cur in
                 dirtree_utils.get_full_paths(self.tree.dirtree, recurse=True)]
        self.assertEqual(sorted(paths), sorted(self.tree.dirtree.entries))
        for folder in ("virtual methods/", "vftable/", "RTTI/"):
            self.assertTrue(any(folder in path for path in paths), folder)
        # the items are files, so a non recursive walk from the root finds none
        self.assertEqual(list(dirtree_utils.get_full_paths(self.tree.dirtree)), [])

    def test_tree_callbacks_match_the_documented_contract(self):
        """CH_HAS_DIRTREE needs OnGetDirTree() and OnIndexToInode().

        The official wrapper (`pywraps/py_kernwin_choose.hpp`) wires the two
        callbacks to CH_HAS_DIRTREE, and the official
        `chooser_with_folders.py` returns the (dirspec, dirtree) pair from
        OnGetDirTree() so that the dirspec stays alive.
        """
        import ida_dirtree
        dirspec, dirtree = self.tree.OnGetDirTree()
        self.assertIs(dirspec, self.tree.dirspec)
        self.assertIs(dirtree, self.tree.dirtree)
        self.assertIsInstance(dirtree, ida_dirtree.dirtree_t)
        self.assertIs(dirtree.dirspec, dirspec)
        # every row index maps to the inode that carries its name
        for n in range(self.tree.OnGetSize()):
            inode = self.tree.OnIndexToInode(n)
            self.assertEqual(inode, n)
            dirpath, name = dirspec.get_name_idx(inode)
            self.assertEqual(self.tree.OnGetLine(n)[1], name)

    def test_the_editing_callbacks_answer_nothing_changed(self):
        """``(Choose.NOTHING_CHANGED, sel)`` is the documented "as it was".

        ``CH_RENAME_IS_EDIT`` is set, so F2 does reach ``OnEditLine()``
        (``kernwin.hpp:3251``), and the answer of the editing callbacks is the
        pair the SDK's own example returns (``choose.py:105-119``).  The three
        bodies were an empty ``pass`` -- ``None`` -- until round 163.
        """
        import ida_kernwin
        nothing = ida_kernwin.Choose.NOTHING_CHANGED
        for callback in (self.tree.OnInsertLine, self.tree.OnDeleteLine,
                         self.tree.OnEditLine):
            self.assertEqual((nothing, 0), callback(0))
            self.assertEqual((nothing, [3]), callback([3]))
        # ``None`` is the SDK's own answer for a refresh ("call standard")
        self.assertIsNone(self.tree.OnRefresh(0))

    def test_the_change_constants_are_the_sdk_numbers(self):
        """``py_kernwin_choose.py:101-104``: 0, 1 and 2, not the answer tuples.

        The model defined ``NOTHING_CHANGED``/``ALL_CHANGED`` as the one-tuple
        the examples *return* until round 163, so the plugin's own
        ``(Choose.NOTHING_CHANGED, )`` was a tuple inside a tuple and nothing
        could tell it from the right answer.
        """
        import ida_kernwin
        self.assertEqual(0, ida_kernwin.Choose.NOTHING_CHANGED)
        self.assertEqual(1, ida_kernwin.Choose.ALL_CHANGED)
        self.assertEqual(2, ida_kernwin.Choose.SELECTION_CHANGED)

    def test_the_dirspec_prints_no_attribute_and_unlinks_nothing(self):
        """``get_attrs()`` answers a string; ``unlink_inode()`` has no work.

        ``dirtree.hpp:146`` returns a ``qstring``, so the empty answer is ``""``
        and not the ``None`` an empty body gave (round 163); ``unlink_inode()``
        is the SDK's own empty default (``dirtree.hpp:156``).
        """
        self.assertEqual("", self.tree.dirspec.get_attrs(0))
        self.assertIsNone(self.tree.dirspec.unlink_inode(0))

    def test_a_selection_without_an_entry_is_skipped(self):
        """A row IDA names that has no inode must not raise in the callback."""
        before = list(self.tree.dirspec.inodes)
        self.tree.OnSelectionChange(len(before) + 100)
        self.assertEqual(before, self.tree.dirspec.inodes)
        # ... and a real row still moves its entry to the folder it is in
        self.tree.OnSelectionChange(0)

    def test_item_can_be_located_by_inode(self):
        """dirtree_utils.get_abs_path_by_inode()/get_parent_dir_by_inode()."""
        import pyclassinformer.dirtree_utils as dirtree_utils
        dirpath, name = self.tree.dirspec.inodes[0]
        inode = self.tree.dirspec.get_inode(dirpath, name)
        abs_path = dirtree_utils.get_abs_path_by_inode(self.tree.dirtree, inode)
        self.assertTrue(abs_path.endswith("/" + name), abs_path)
        self.assertEqual(dirtree_utils.get_parent_dir_by_inode(self.tree.dirtree, inode),
                         dirpath.rstrip("/"))


class StrictTree(object):
    """A dirtree that only creates a folder whose parent already exists.

    ``dirtree_t.mkdir()`` creates one folder, so PyClassInformer has to ask for
    every level of "/classes/<class>/virtual methods/".  The mock tree creates
    the levels by itself, which would hide a missing call, so this wrapper
    refuses a folder whose parent is absent and records every call.
    """

    def __init__(self, tree):
        self.tree = tree
        self.calls = []

    def mkdir(self, path):
        path = "/" + path.strip("/") + "/"
        self.calls.append(path)
        parent = "/" + "/".join(path.strip("/").split("/")[:-1])
        if parent != "/" and parent not in self.tree.dirs:
            return -1
        return self.tree.mkdir(path)

    def __getattr__(self, name):
        return getattr(self.tree, name)


class TestClassFolders(unittest.TestCase):
    """The class folders are created level by level, and only once."""

    def _parse(self, classes=None):
        img, expected = harness.build(classes or harness.SI_CLASSES, x64=True)
        result = harness.quiet(harness.parse, img)
        import pyclassinformer.method_classifier as method_classifier
        return result, method_classifier.get_base_classes(result)

    def _tree(self, kind):
        import ida_dirtree
        return StrictTree(ida_dirtree.get_std_dirtree(kind))

    def test_the_classes_folder_is_created_before_the_class_folder(self):
        result, paths = self._parse()
        import pyclassinformer.method_classifier as method_classifier
        tree = self._tree(1)
        method_classifier.change_dir_of_vfuncs(paths, result, tree)
        self.assertIn("/classes", tree.tree.dirs)
        self.assertIn("/classes/Animal", tree.tree.dirs)
        self.assertIn("/classes/Animal/virtual methods", tree.tree.dirs)

    def test_the_ctor_folder_is_created_too(self):
        result, paths = self._parse()
        import pyclassinformer.method_classifier as method_classifier
        tree = self._tree(1)
        method_classifier.change_dir_of_ctors_dtors(paths, result, tree)
        self.assertIn("/classes/Animal/possible ctors or dtors", tree.tree.dirs)

    def test_the_folders_are_asked_for_once(self):
        """A class with several vftables must not create its folder twice."""
        result, paths = self._parse(harness.MI_CLASSES)
        import pyclassinformer.method_classifier as method_classifier
        tree = self._tree(1)
        method_classifier.change_dir_of_vfuncs(paths, result, tree)
        self.assertTrue(tree.calls, "no folder was created")
        self.assertEqual(sorted(tree.calls), sorted(set(tree.calls)))

    def test_every_folder_is_created_after_its_parent(self):
        """The strict tree refuses a folder without a parent: none may be refused."""
        result, paths = self._parse(harness.MI_CLASSES)
        import pyclassinformer.method_classifier as method_classifier
        tree = self._tree(1)
        method_classifier.change_dir_of_vfuncs(paths, result, tree)
        self.assertTrue(tree.calls)
        for index, path in enumerate(tree.calls):
            parts = path.strip("/").split("/")
            parent = "/" if len(parts) == 1 else "/" + "/".join(parts[:-1]) + "/"
            if parent != "/":
                self.assertIn(parent, tree.calls[:index], path)


class RefusesToMove(object):
    """A dirtree whose rename() does nothing."""

    def __init__(self, tree):
        self.tree = tree
        self.calls = []

    def rename(self, old, new):
        self.calls.append((old, new))
        return -1

    def __getattr__(self, name):
        return getattr(self.tree, name)


class MovesButSaysNo(object):
    """A dirtree whose rename() moves the entry and still reports a failure."""

    def __init__(self, tree):
        self.tree = tree

    def rename(self, old, new):
        self.tree.rename(old, new)
        return -1

    def __getattr__(self, name):
        return getattr(self.tree, name)


class TestMoveInto(unittest.TestCase):
    """A move counts only when the tree shows the entry in its new folder."""

    def setUp(self):
        self.img, self.expected = harness.build(harness.SI_CLASSES, x64=True)
        self.result = harness.quiet(harness.parse, self.img)
        import pyclassinformer.method_classifier as mc
        self.paths = mc.get_base_classes(self.result)

    def _tree(self):
        import ida_dirtree
        return ida_dirtree.get_std_dirtree(ida_dirtree.DIRTREE_FUNCS)

    def test_a_move_that_worked_is_counted(self):
        import pyclassinformer.method_classifier as mc
        tree = self._tree()
        moved = mc.change_dir_of_vfuncs(self.paths, self.result, tree)
        self.assertTrue(moved)
        import pyclassinformer.dirtree_utils as dirtree_utils
        paths = {path for path, de, cur in dirtree_utils.get_full_paths(tree, recurse=True)}
        self.assertIn("/classes/Animal/virtual methods/Animal::speak", paths)

    def test_a_ctor_that_is_not_a_function_is_not_moved_from_the_root(self):
        """The empty answer again, and the root of the tree (§4.44).

        Read as a name, the empty answer makes a path of ``"/"`` -- which is what
        the tree answers for an entry it does not know -- and the move would
        rename the *root* into the class folder.  A ctor address that holds no
        function is skipped, not moved.
        """
        import ida_dirtree
        import ida_funcs
        import pyclassinformer.method_classifier as mc
        tree = ida_dirtree.get_std_dirtree(ida_dirtree.DIRTREE_FUNCS)
        ctor = None
        for vftable_ea in self.paths:
            refs = mc.get_ref_funcs(self.result, vftable_ea)
            if refs:
                ctor = refs[0]
                break
        self.assertIsNotNone(ctor)
        ida_funcs.del_func(ctor)
        self.assertEqual("", ida_funcs.get_func_name(ctor))
        moved_from = []
        saved = mc.move_into
        mc.move_into = lambda *args: moved_from.append(args[1]) or False
        try:
            mc.change_dir_of_ctors_dtors(self.paths, self.result, tree)
        finally:
            mc.move_into = saved
        self.assertNotIn("/", moved_from)

    def test_a_slot_with_no_function_is_made_one_and_then_moved(self):
        """``get_func_name()`` answers `""` there, not ``None`` (§4.44).

        That empty answer is what sends the slot through ``add_func()``; read as
        a name, it becomes a path of ``"/"`` and the slot is left where it was --
        without a function and without a folder.
        """
        import ida_funcs
        import pyclassinformer.dirtree_utils as dirtree_utils
        import pyclassinformer.method_classifier as mc
        animal = [col for col in self.result.values() if col.name == "Animal"][0]
        slot = animal.vfeas[0]
        ida_funcs.del_func(slot)
        self.assertEqual("", ida_funcs.get_func_name(slot))
        tree = self._tree()
        mc.change_dir_of_vfuncs(self.paths, self.result, tree)
        self.assertIsNotNone(ida_funcs.get_func(slot))
        self.assertTrue(
            dirtree_utils.get_abs_path_by_inode(tree, slot).startswith(
                "/classes/Animal/virtual methods/"),
            dirtree_utils.get_abs_path_by_inode(tree, slot))

    def test_a_refused_move_is_not_counted_and_is_reported(self):
        import pyclassinformer.method_classifier as mc
        tree = RefusesToMove(self._tree())
        moved, output = harness.capture_stdout(
            mc.change_dir_of_vfuncs, self.paths, self.result, tree)
        self.assertEqual(moved, 0)
        self.assertIn("could not move /Animal::speak into /classes/Animal/virtual methods/",
                      output)

    def test_a_move_is_believed_by_the_tree_not_by_the_return_value(self):
        """The return code of rename() differs between IDA versions: the tree is
        asked where the entry is now."""
        import pyclassinformer.method_classifier as mc
        import pyclassinformer.dirtree_utils as dirtree_utils
        base = self._tree()
        moved, output = harness.capture_stdout(
            mc.change_dir_of_vfuncs, self.paths, self.result, MovesButSaysNo(base))
        self.assertTrue(moved)
        self.assertNotIn("could not move", output)
        paths = {path for path, de, cur in dirtree_utils.get_full_paths(base, recurse=True)}
        self.assertIn("/classes/Animal/virtual methods/Animal::speak", paths)

    def test_an_entry_the_tree_does_not_know_is_reported(self):
        import pyclassinformer.method_classifier as mc

        class UnknownTree(object):
            def rename(self, old, new):
                return True

            def find_entry(self, de):
                return None

        ok, output = harness.capture_stdout(
            mc.move_into, UnknownTree(), "/Animal::speak", 0x1000,
            "/classes/Animal/virtual methods/")
        self.assertFalse(ok)
        self.assertIn("the tree shows it at nowhere", output)


class TestFolderNames(unittest.TestCase):
    """A folder name is short and unique, so the tree stays searchable."""

    def test_a_short_name_is_kept(self):
        import pyclassinformer.mc_tree as mc_tree
        self.assertEqual(mc_tree.sanitize_name("Animal"), "Animal")
        self.assertEqual(mc_tree.sanitize_name("std::vector<int>"), "std::vector<int>")

    def test_a_separator_cannot_start_a_new_folder(self):
        """The separator is replaced, and the folder says it is not the name.

        ``NS/A::b`` and ``NS_A::b`` would both read ``NS_A::b`` and the tree
        would list the methods of one class under the other (round 148), so a
        name that had to be changed carries a digest of the name it has.
        """
        import pyclassinformer.mc_tree as mc_tree
        one = mc_tree.sanitize_name("NS/A::b")
        self.assertTrue(one.startswith("NS_A::b+"), one)
        self.assertTrue(len(one) <= 255, len(one))
        # the same class always gets the same folder
        self.assertEqual(one, mc_tree.sanitize_name("NS/A::b"))
        self.assertNotEqual(one, mc_tree.sanitize_name("NS_A::b"))
        self.assertTrue(mc_tree.sanitize_name("NS\\A").startswith("NS_A+"))
        # a NUL would end the name where the dirtree reads it as a C string
        self.assertTrue(mc_tree.sanitize_name("NS\0A").startswith("NS_A+"))

    def test_an_empty_name_gets_a_placeholder(self):
        import pyclassinformer.mc_tree as mc_tree
        self.assertEqual(mc_tree.sanitize_name(""), "unknown")
        self.assertEqual(mc_tree.sanitize_name(None), "unknown")

    def test_a_long_name_is_shortened_but_stays_unique(self):
        import pyclassinformer.mc_tree as mc_tree
        first = "std::map<" + "A" * 300 + ">::iterator"
        second = "std::map<" + "A" * 300 + ">::const_iterator"
        one, two = mc_tree.sanitize_name(first), mc_tree.sanitize_name(second)
        self.assertNotEqual(one, two)
        self.assertTrue(len(one) <= 255, len(one))
        self.assertTrue(one.startswith("std::map<" + "A" * 100), one[:40])
        # the same name always gives the same folder
        self.assertEqual(one, mc_tree.sanitize_name(first))

    def test_a_name_of_exactly_the_limit_is_kept_whole(self):
        """``MAX_FOLDER_NAME`` is the longest name kept, not the longest cut.

        The comparison is ``len(name) > MAX_FOLDER_NAME``, and moving it to
        ``>=`` shortened a 240 character class name for nothing: a digest was
        appended to a name that had not been cut.  Nothing noticed, because
        every long name the tests build is 300 characters.
        """
        import pyclassinformer.mc_tree as mc_tree
        self.assertEqual(240, mc_tree.MAX_FOLDER_NAME)
        name = "A" * mc_tree.MAX_FOLDER_NAME
        self.assertEqual(name, mc_tree.sanitize_name(name))
        self.assertEqual("A" * 239, mc_tree.sanitize_name("A" * 239))
        # one character more, and the name is cut and carries a digest
        longer = mc_tree.sanitize_name("A" * 241)
        self.assertTrue(longer.startswith(name + "+"), longer[-12:])
        self.assertEqual(240 + 1 + 8, len(longer))

    def test_a_long_name_with_a_separator_does_not_meet_its_twin(self):
        """The digest is of the name, not of the name after it was changed."""
        import pyclassinformer.mc_tree as mc_tree
        one = mc_tree.sanitize_name("Long/" + "X" * 300)
        twin = mc_tree.sanitize_name("Long_" + "X" * 300)
        self.assertTrue(len(one) <= 255 and len(twin) <= 255,
                        (len(one), len(twin)))
        self.assertNotEqual(one, twin)

    def test_two_names_that_differ_only_in_a_separator_keep_two_folders(self):
        """The tree lists one class's methods under that class's folder."""
        import pyclassinformer.method_classifier as mc
        classes = [
            {"name": "A/B", "bases": [], "vftables": [
                {"offset": 0, "methods": ["A/B::a"]}]},
            {"name": "A_B", "bases": [], "vftables": [
                {"offset": 0, "methods": ["A_B::b"]}]},
        ]
        img, expected = harness.build(classes, x64=True)
        result = harness.quiet(harness.parse, img)
        tree = harness.quiet(mc.method_classifier, result)
        folders = {path.strip("/").split("/")[0]
                   for path, name in tree.dirspec.inodes if path.strip("/")}
        self.assertEqual(len(folders), 2, sorted(folders))
        where = {name: path.strip("/").split("/")[0]
                 for path, name in tree.dirspec.inodes
                 if name in ("A/B::a", "A_B::b")}
        self.assertEqual(sorted(where), ["A/B::a", "A_B::b"])
        self.assertNotEqual(where["A/B::a"], where["A_B::b"], where)

    def test_two_long_names_do_not_share_a_folder(self):
        import pyclassinformer.method_classifier as mc
        prefix = "Long" + "X" * 300
        classes = [
            {"name": prefix + "One", "bases": [], "vftables": [
                {"offset": 0, "methods": ["One::a"]}]},
            {"name": prefix + "Two", "bases": [], "vftables": [
                {"offset": 0, "methods": ["Two::a"]}]},
        ]
        img, expected = harness.build(classes, x64=True)
        result = harness.quiet(harness.parse, img)
        tree = harness.quiet(mc.method_classifier, result)
        # the folders of the two classes are the top level of the tree
        folders = {path.strip("/").split("/")[0]
                   for path, name in tree.dirspec.inodes if path.strip("/")}
        self.assertEqual(len(folders), 2, sorted(folders))
        for folder in folders:
            self.assertTrue(folder.startswith(prefix[:240]), folder[:30])
            # the shortened name is the first 240 characters, a "+" and a hash
            self.assertEqual(len(folder), 240 + 1 + 8, len(folder))
        # ... and each of them carries its own vftable item
        names = [tree.OnGetLine(i)[1] for i in range(tree.OnGetSize())]
        self.assertEqual(len([n for n in names if n.startswith("vtable__")]), 2)


class TestTheTreeReadsItsOwnAnswers(unittest.TestCase):
    """``chdir()`` and ``link()`` answer a ``dterr_t`` too (round 138).

    Both answers used to be thrown away: a folder the cursor could not enter
    left the entry in *whatever folder the cursor was on*, and a refused
    ``link()`` left the row in the list and no entry in the tree -- visible, and
    silent.  The two answers are ``dterr_t chdir(const char *path)``
    (dirtree.hpp:336) and ``dterr_t link(inode_t inode)`` (:514).
    """

    def setUp(self):
        harness.reset_modules()
        import pyclassinformer.mc_tree as mc_tree
        self.mc_tree = mc_tree
        img, _expected = harness.build(harness.SI_CLASSES, x64=True)
        result = harness.quiet(harness.parse, img)
        self.tree = harness.quiet(mc_tree.show_mc_tree_t, result, {})
        mc_tree._TREE_SAID.clear()

    def tearDown(self):
        self.mc_tree._TREE_SAID.clear()

    def test_a_tree_that_takes_everything_says_nothing(self):
        (inode, answer), out = harness.capture_stdout(
            self.tree.add_item, "/classes/Dog/", 0x140001000, "Dog::speak")
        self.assertGreaterEqual(inode, 0)
        self.assertEqual(out, "")
        self.assertFalse(answer)

    def test_a_folder_the_cursor_cannot_enter_says_so(self):
        import ida_dirtree
        self.tree.dirtree.chdir = lambda path: ida_dirtree.DTE_NOT_DIRECTORY
        (inode, answer), out = harness.capture_stdout(
            self.tree.add_item, "/classes/Dog/", 0x140001000, "Dog::speak")
        self.assertGreaterEqual(inode, 0)       # the row is still in the list
        self.assertEqual(answer, ida_dirtree.DTE_NOT_DIRECTORY)
        self.assertIn("the folder /classes/Dog/ could not be opened "
                      "(DTE_NOT_DIRECTORY), so Dog::speak is not in the tree", out)
        # the row was appended; nothing was linked into the wrong folder
        self.assertEqual(self.tree.items[-1][1], "Dog::speak")

    def test_a_refused_link_says_so(self):
        import ida_dirtree
        self.tree.dirtree.link = lambda inode: ida_dirtree.DTE_MAX_DIR
        (inode, answer), out = harness.capture_stdout(
            self.tree.add_item, "/classes/Dog/", 0x140001000, "Dog::speak")
        self.assertGreaterEqual(inode, 0)
        self.assertEqual(answer, ida_dirtree.DTE_MAX_DIR)
        self.assertIn("the entry Dog::speak could not be put in the folder "
                      "/classes/Dog/ (DTE_MAX_DIR)", out)
        # the next row with the same answer is silent: once per answer, not per row
        _again, more = harness.capture_stdout(
            self.tree.add_item, "/classes/Dog/", 0x140001004, "Dog::bark")
        self.assertEqual(more, "")

    def test_each_answer_is_said_once_and_a_new_one_is_said(self):
        import ida_dirtree
        self.tree.dirtree.chdir = lambda path: ida_dirtree.DTE_NOT_DIRECTORY
        _first, out = harness.capture_stdout(
            self.tree.add_item, "/classes/Dog/", 0x140001000, "Dog::speak")
        _again, more = harness.capture_stdout(
            self.tree.add_item, "/classes/Dog/", 0x140001004, "Dog::bark")
        self.assertEqual(out.count("could not be opened"), 1)
        self.assertEqual(more, "")
        self.tree.dirtree.chdir = lambda path: ida_dirtree.DTE_BAD_PATH
        _third, other = harness.capture_stdout(
            self.tree.add_item, "/classes/Dog/", 0x140001008, "Dog::run")
        self.assertIn("(DTE_BAD_PATH)", other)


class TestTheTreeSaysWhereAMethodWalkStopped(unittest.TestCase):
    """A short method list must say so where it is read (round 46).

    The list has a `Walk Stopped At` column, the dump has `walk stopped at`, the
    JSON and the CSV carry the slot; the tree is the one place where a user
    stands in front of the short list itself, so the item belongs in the folder
    whose list is short.
    """

    def setUp(self):
        harness.reset_modules()
        self.slot = None

    def build(self, patch=True):
        def unexplored(img):
            for ea in img.expected["vftables"]:
                slot = ea + img.ptr_size
                target = img.text.start_ea + 0x800
                img.img.write_uint(slot, target, img.ptr_size)
                img._define_offset(slot, target)
                if self.slot is None:
                    self.slot = (ea, slot, target)

        img, expected = harness.build(harness.SI_CLASSES, x64=True,
                                      extra_setup=unexplored if patch else None)
        return img, expected

    def tree_of(self, img, result):
        import pyclassinformer.method_classifier as mc
        import pyclassinformer.pci_config as pci_config
        return harness.quiet(mc.method_classifier, result,
                             config=pci_config.pci_config(rnvm=False, rncd=False))

    def test_the_item_names_the_slot_and_the_reason(self):
        import pyclassinformer.msvc_rtti as msvc_rtti
        img, expected = self.build()
        result = harness.quiet(harness.parse, img)
        tree = self.tree_of(img, result)
        vtable, slot, target = self.slot
        names = [tree.OnGetLine(i)[1] for i in range(tree.OnGetSize())]
        mine = [n for n in names if n.startswith("method walk stopped at")]
        self.assertTrue(mine, names[:10])
        self.assertIn(msvc_rtti.walk_stopped_text(vtable), mine)

    def test_the_item_jumps_to_the_slot(self):
        img, expected = self.build()
        result = harness.quiet(harness.parse, img)
        tree = self.tree_of(img, result)
        index = [i for i in range(tree.OnGetSize())
                 if tree.OnGetLine(i)[1].startswith("method walk stopped at")][0]
        vtable, slot, target = self.slot
        self.assertEqual(tree.OnGetLine(index)[0], hex(slot))
        self.assertEqual(tree.OnGetEA(index), slot)
        import idc
        tree.OnSelectLine(index)
        self.assertEqual(list(idc.JUMPED)[-1], slot)

    def test_the_item_sits_in_the_folder_whose_list_is_short(self):
        img, expected = self.build()
        result = harness.quiet(harness.parse, img)
        tree = self.tree_of(img, result)
        index = [i for i in range(tree.OnGetSize())
                 if tree.OnGetLine(i)[1].startswith("method walk stopped at")][0]
        dirpath, _ = tree.dirspec.get_name_idx(index)
        self.assertIn("virtual methods/", dirpath)
        self.assertIn("Animal", dirpath)

    def test_a_capped_list_has_an_item_of_its_own(self):
        """The cap and the unanalysed slot are different reasons (round 49)."""
        import pyclassinformer.pci_utils as pci_utils
        img, expected = harness.build(harness.SI_CLASSES, x64=True)
        original = pci_utils.get_vtbl_methods

        def capped(ea, u=None, max_entries=8192):
            return original(ea, u=u, max_entries=1)

        pci_utils.get_vtbl_methods = capped
        try:
            result = harness.quiet(harness.parse, img)
        finally:
            pci_utils.get_vtbl_methods = original
        tree = self.tree_of(img, result)
        names = [tree.OnGetLine(i)[1] for i in range(tree.OnGetSize())]
        cut = [n for n in names if n.startswith("method list cut at")]
        self.assertTrue(cut, names[:10])
        self.assertEqual(cut[0], "method list cut at 1 slot (the vftable has more)")
        self.assertFalse([n for n in names if n.startswith("method walk stopped at")])

    def test_an_unchecked_end_has_an_item_of_its_own(self):
        """A list can be too long, not only too short (round 51)."""
        import ida_bytes
        img, expected = harness.build(harness.SI_CLASSES, x64=True)
        saved = ida_bytes.is_struct

        def boom(flags):
            raise ValueError("no structure information")

        ida_bytes.is_struct = boom
        try:
            result = harness.quiet(harness.parse, img)
        finally:
            ida_bytes.is_struct = saved
        tree = self.tree_of(img, result)
        names = [tree.OnGetLine(i)[1] for i in range(tree.OnGetSize())]
        items = [n for n in names if n.startswith("the end of this vftable was "
                                                  "not checked at 0x")]
        self.assertTrue(items, names[:10])
        self.assertIn("may include slots that belong to the next structure",
                      items[0])
        self.assertEqual(len(items), len(expected["vftables"]))
        # the item jumps to the slot the check raised on, not to the vftable:
        # that slot is where the reader has to look
        import pyclassinformer.msvc_rtti as msvc_rtti
        for vtable in sorted(expected["vftables"]):
            record = msvc_rtti.end_check_unchecked(vtable)
            index = [i for i in range(tree.OnGetSize())
                     if tree.OnGetLine(i)[1] == msvc_rtti.end_check_text(vtable)][0]
            self.assertEqual(tree.OnGetLine(index)[0], hex(record["slot"]))
            self.assertEqual(tree.OnGetEA(index), record["slot"])

    def test_a_complete_list_has_no_such_item(self):
        img, expected = self.build(patch=False)
        result = harness.quiet(harness.parse, img)
        tree = self.tree_of(img, result)
        names = [tree.OnGetLine(i)[1] for i in range(tree.OnGetSize())]
        self.assertFalse([n for n in names if "walk stopped" in n])


class TestDirtreeMoves(unittest.TestCase):
    """Moving the functions into class folders (mvvm/mvcd, IDA 7.7 or later)."""

    def _run(self, **kwargs):
        img, expected = harness.build(harness.SI_CLASSES, x64=True)
        import pyclassinformer.pyclassinformer as pci
        import pyclassinformer.pci_config as pci_config
        _, output = harness.capture_stdout(
            pci.run_pci, config=pci_config.pci_config(rnvm=True, rncd=True, **kwargs))
        return img, harness.quiet(harness.parse, img), output

    def test_virtual_methods_are_moved_into_the_class_folder(self):
        img, result, output = self._run(mvvm=True, mvcd=False, exana=False)
        import ida_dirtree
        import pyclassinformer.dirtree_utils as dirtree_utils
        tree = ida_dirtree.get_std_dirtree(ida_dirtree.DIRTREE_FUNCS)
        paths = {path for path, de, cur in dirtree_utils.get_full_paths(tree, recurse=True)}
        self.assertIn("/classes/Animal/virtual methods/Animal::speak", paths)
        self.assertIn("/classes/Dog/virtual methods/Dog::fetch", paths)
        # 4 virtual methods are moved in both the Functions and the Names tree
        self.assertIn("moved 8 entries", output)

    def test_ctors_are_moved_into_their_own_folder(self):
        img, result, output = self._run(mvvm=False, mvcd=True, exana=False)
        import ida_dirtree
        import pyclassinformer.dirtree_utils as dirtree_utils
        tree = ida_dirtree.get_std_dirtree(ida_dirtree.DIRTREE_FUNCS)
        paths = {path for path, de, cur in dirtree_utils.get_full_paths(tree, recurse=True)}
        self.assertIn("/classes/Animal/possible ctors or dtors/Animal::ctor", paths)
        self.assertIn("moved 4 entries", output)

    def test_moves_are_idempotent(self):
        """A second run must not move the same function again, and says nothing."""
        img, expected = harness.build(harness.MI_CLASSES, x64=True)
        import pyclassinformer.pyclassinformer as pci
        harness.capture_stdout(pci.run_pci)
        _, output = harness.capture_stdout(pci.run_pci)
        self.assertNotIn("moved", output)
        self.assertNotIn("renamed", output)

    def test_the_message_names_only_what_moved(self):
        """Only the ctors moved, so the message only mentions the ctors."""
        img, result, output = self._run(mvvm=False, mvcd=True, exana=False)
        line = [x for x in output.splitlines() if x.startswith("[PyClassInformer] moved")]
        self.assertEqual(line, ["[PyClassInformer] moved 4 entries in Functions/Names."])

    def test_nothing_is_moved_without_the_option(self):
        img, result, output = self._run(mvvm=False, mvcd=False, exana=False)
        import ida_dirtree
        import pyclassinformer.dirtree_utils as dirtree_utils
        tree = ida_dirtree.get_std_dirtree(ida_dirtree.DIRTREE_FUNCS)
        paths = [path for path, de, cur in dirtree_utils.get_full_paths(tree, recurse=True)]
        self.assertFalse([p for p in paths if p.startswith("/classes/")], paths)


class TestTheClassACtorBelongsTo(unittest.TestCase):
    """Which class a "``possible_ctor_or_dtor``" is named after (round 233).

    A constructor of a derived class stores the vftable of *every* subobject it
    has, so one function refers to the vftables of several classes.  The class
    it belongs to is the most derived of them, and the class the tool used to
    take was the first vftable of the section -- the base one, in these images.
    A function whose two vftables belong to unrelated classes is not a
    constructor of either, and is left alone.
    """

    def setUp(self):
        harness.reset_modules()

    def _image(self, extra):
        """The MI image (``Base1``, ``Base2``, ``Derived``: ``Base1, Base2``).

        ``extra`` is a list of ``(name, [class, ...])``: a function with a
        dummy name that refers to the vftable of each class in turn.
        """
        img, expected = harness.build(harness.MI_CLASSES, x64=True)
        vftables = {}
        for ea, record in expected["vftables"].items():
            vftables.setdefault(record["class"], []).append(ea)
        eas = {}
        for name, classes in extra:
            ea = img.add_function("sub_" + name, kind="dummy")
            for i, klass in enumerate(classes):
                img._define_offset(ea + 4 + i * 8, sorted(vftables[klass])[0])
            eas[name] = ea
        result = harness.quiet(harness.parse, img)
        import pyclassinformer.method_classifier as mc
        return img, eas, result, mc.get_base_classes(result)

    def test_the_ctor_of_a_derived_class_is_named_after_the_derived_class(self):
        img, eas, result, paths = self._image([
            ("derived_ctor", ["Base1", "Derived"])])
        import ida_name
        import pyclassinformer.method_classifier as mc
        counters = {}
        harness.quiet(mc.rename_vftable_ref_funcs, paths, result, counters)
        self.assertEqual("Derived::possible_ctor_or_dtor",
                         ida_name.get_name(eas["derived_ctor"]))
        self.assertEqual(1, counters.get("ctors"))
        self.assertNotIn("ctors_ambiguous", counters)

    def test_two_vftables_of_one_class_are_one_class(self):
        """``Derived`` has two vftables; writing both is still one class."""
        img, eas, result, paths = self._image([("derived_ctor", ["Derived"])])
        import ida_name
        import pyclassinformer.method_classifier as mc
        derived = [ea for ea, col in result.items() if col.name == "Derived"]
        self.assertEqual(2, len(derived))
        # the second vftable of the class, through the path the image has
        img._define_offset(eas["derived_ctor"] + 8, sorted(derived)[1])
        result = harness.quiet(harness.parse, img)
        paths = mc.get_base_classes(result)
        harness.quiet(mc.rename_vftable_ref_funcs, paths, result)
        self.assertEqual("Derived::possible_ctor_or_dtor",
                         ida_name.get_name(eas["derived_ctor"]))

    def test_a_function_of_two_unrelated_classes_is_left_alone(self):
        """Neither class owns it, so the name is not a guess (round 233)."""
        img, eas, result, paths = self._image([("inline", ["Base1", "Base2"])])
        import ida_name
        import pyclassinformer.method_classifier as mc
        counters = {}
        harness.quiet(mc.rename_vftable_ref_funcs, paths, result, counters)
        self.assertEqual("sub_inline", ida_name.get_name(eas["inline"]))
        self.assertEqual(1, counters.get("ctors_ambiguous"))
        self.assertNotIn("ctors", counters)

    def test_the_count_of_the_ones_left_alone_is_said_in_a_line(self):
        img, eas, result, paths = self._image([
            ("inline", ["Base1", "Base2"]), ("other", ["Base2", "Base1"])])
        import pyclassinformer.method_classifier as mc
        import pyclassinformer.pci_config as pci_config
        _r, out = harness.capture_stdout(
            mc.method_classifier, result,
            config=pci_config.pci_config(rncd=True, rnvm=False))
        self.assertIn(
            "[PyClassInformer] Warning: 2 functions left unnamed: the name of a "
            "function that writes the vftables of two classes that are not in "
            "one chain would be a guess.", out)

    def test_a_name_given_by_hand_is_not_replaced(self):
        """The class of a name is not the tool's to change (round 83)."""
        img, eas, result, paths = self._image([("by_hand", ["Derived", "Base1"])])
        img.img.name_kinds[eas["by_hand"]] = "user"
        import ida_name
        import pyclassinformer.method_classifier as mc
        counters = {}
        harness.quiet(mc.rename_vftable_ref_funcs, paths, result, counters)
        self.assertEqual("sub_by_hand", ida_name.get_name(eas["by_hand"]))
        self.assertNotIn("ctors", counters)

    def test_the_folder_of_a_derived_ctor_is_the_derived_class(self):
        img, expected = harness.build(harness.MI_CLASSES, x64=True)
        vftables = {}
        for ea, record in expected["vftables"].items():
            vftables.setdefault(record["class"], []).append(ea)
        ea = img.add_function("sub_derived_ctor", kind="dummy")
        img._define_offset(ea + 4, sorted(vftables["Base1"])[0])
        img._define_offset(ea + 12, sorted(vftables["Derived"])[0])
        import pyclassinformer.pyclassinformer as pci
        import pyclassinformer.pci_config as pci_config
        harness.capture_stdout(
            pci.run_pci, config=pci_config.pci_config(rncd=True, mvcd=True))
        import ida_dirtree
        import pyclassinformer.dirtree_utils as dirtree_utils
        tree = ida_dirtree.get_std_dirtree(ida_dirtree.DIRTREE_FUNCS)
        paths = {path for path, de, cur in
                 dirtree_utils.get_full_paths(tree, recurse=True)}
        self.assertIn("/classes/Derived/possible ctors or dtors/"
                      "Derived::possible_ctor_or_dtor", paths)
        self.assertFalse([p for p in paths if p.startswith(
            "/classes/Base1/possible ctors or dtors/Derived::")], paths)

    def test_the_second_vftable_of_a_class_is_still_that_class(self):
        """``Derived``'s second vftable is the ``Base2`` subobject, not ``Base2``.

        The hierarchy *path* of that vftable is just ``[Base2]``, so its last
        entry -- what the renamers used to read -- is the base class; a function
        that writes the vftable of the ``Base2`` subobject of a ``Derived`` is
        still a ``Derived`` constructor (round 233).
        """
        img, expected = harness.build(harness.MI_CLASSES, x64=True)
        derived = sorted(ea for ea, record in expected["vftables"].items()
                         if record["class"] == "Derived")
        ea = img.add_function("sub_second", kind="dummy")
        img._define_offset(ea + 4, derived[1])
        result = harness.quiet(harness.parse, img)
        import ida_name
        import pyclassinformer.method_classifier as mc
        paths = mc.get_base_classes(result)
        # the path of that vftable really does end at the base class
        self.assertEqual("Base2", paths[derived[1]][-1].name)
        harness.quiet(mc.rename_vftable_ref_funcs, paths, result)
        self.assertEqual("Derived::possible_ctor_or_dtor",
                         ida_name.get_name(ea))

    def test_a_method_of_the_second_vftable_is_named_after_the_class(self):
        """``Derived::b1`` is a method of ``Derived``, not of ``Base2``."""
        img, expected = harness.build(harness.MI_CLASSES, x64=True)
        method = sorted(ea for ea, record in expected["vftables"].items()
                        if record["class"] == "Derived")[1]
        result = harness.quiet(harness.parse, img)
        col = result[method]
        slot = col.vfeas[0]
        img.img.set_name(slot, "sub_140001070", "dummy")
        import ida_name
        import pyclassinformer.method_classifier as mc
        paths = mc.get_base_classes(result)
        harness.quiet(mc.rename_vfuncs, paths, result)
        self.assertEqual("Derived::sub_140001070", ida_name.get_name(slot))

    def test_the_folder_of_a_second_vftable_is_the_class(self):
        img, expected = harness.build(harness.MI_CLASSES, x64=True)
        method = sorted(ea for ea, record in expected["vftables"].items()
                        if record["class"] == "Derived")[1]
        result = harness.quiet(harness.parse, img)
        slot = result[method].vfeas[0]
        img.img.set_name(slot, "sub_140001070", "dummy")
        import pyclassinformer.method_classifier as mc
        import ida_dirtree
        tree = ida_dirtree.get_std_dirtree(ida_dirtree.DIRTREE_FUNCS)
        paths = mc.get_base_classes(result)
        mc.change_dir_of_vfuncs(paths, result, tree)
        import pyclassinformer.dirtree_utils as dirtree_utils
        path = dirtree_utils.get_abs_path_by_inode(tree, slot)
        self.assertTrue(path.startswith("/classes/Derived/virtual methods/"), path)

    def _three_candidates(self, count=3):
        """One class, ``count`` functions with a dummy name that write its vftable."""
        img, expected = harness.build(harness.SI_CLASSES, x64=True)
        animal = sorted(ea for ea, record in expected["vftables"].items()
                        if record["class"] == "Animal")[0]
        eas = []
        for i in range(count):
            ea = img.add_function("sub_candidate" + str(i), kind="dummy")
            img._define_offset(ea + 4, animal)
            eas.append(ea)
        result = harness.quiet(harness.parse, img)
        import pyclassinformer.method_classifier as mc
        return img, eas, result, mc.get_base_classes(result)

    def test_a_class_takes_the_name_once_and_the_others_are_counted(self):
        """A constructor, a destructor and a deleting destructor: three, one name."""
        img, eas, result, paths = self._three_candidates()
        import ida_name
        import pyclassinformer.method_classifier as mc
        counters = {}
        harness.quiet(mc.rename_vftable_ref_funcs, paths, result, counters)
        names = [ida_name.get_name(ea) for ea in eas]
        self.assertEqual(["Animal::possible_ctor_or_dtor",
                          "sub_candidate1", "sub_candidate2"], names)
        self.assertEqual(1, counters.get("ctors"))
        self.assertEqual(2, counters.get("ctors_kept"))

    def test_the_ones_that_could_not_take_the_name_are_said_once(self):
        img, eas, result, paths = self._three_candidates()
        import pyclassinformer.method_classifier as mc
        import pyclassinformer.pci_config as pci_config
        _tree, out = harness.capture_stdout(
            mc.method_classifier, result,
            config=pci_config.pci_config(rncd=True, rnvm=False, mvcd=False))
        self.assertIn(
            '[PyClassInformer] Warning: 2 functions not renamed: '
            '"possible_ctor_or_dtor" is one name per class, and the comment and '
            'the folder still list every candidate.', out)

    def test_one_function_that_could_not_take_the_name_is_one_function(self):
        img, eas, result, paths = self._three_candidates(count=2)
        import pyclassinformer.method_classifier as mc
        import pyclassinformer.pci_config as pci_config
        _tree, out = harness.capture_stdout(
            mc.method_classifier, result,
            config=pci_config.pci_config(rncd=True, rnvm=False, mvcd=False))
        self.assertIn("[PyClassInformer] Warning: 1 function not renamed: ", out)

    def test_a_second_run_says_nothing_about_the_name_it_could_not_take(self):
        """The count is of this run's renames: nothing renamed, nothing said."""
        img, eas, result, paths = self._three_candidates()
        import pyclassinformer.method_classifier as mc
        import pyclassinformer.pci_config as pci_config
        config = pci_config.pci_config(rncd=True, rnvm=False, mvcd=False)
        harness.capture_stdout(mc.method_classifier, result, config=config)
        _tree, out = harness.capture_stdout(mc.method_classifier, result,
                                            config=config)
        self.assertNotIn("not renamed", out)

    def test_a_folder_that_could_not_be_made_takes_no_function(self):
        """No folder, no move -- and no warning about a folder nobody has."""
        img, expected = harness.build(harness.MI_CLASSES, x64=True)
        result = harness.quiet(harness.parse, img)
        import ida_dirtree
        import pyclassinformer.dirtree_utils as dirtree_utils
        import pyclassinformer.method_classifier as mc
        tree = ida_dirtree.get_std_dirtree(ida_dirtree.DIRTREE_FUNCS)
        saved = dirtree_utils.ensure_dir
        dirtree_utils.ensure_dir = lambda *args, **kwargs: ""
        try:
            moved = mc.change_dir_of_ctors_dtors(mc.get_base_classes(result),
                                                 result, tree)
        finally:
            dirtree_utils.ensure_dir = saved
        self.assertEqual(0, moved)

    def test_a_second_run_finds_the_library_flag_already_set(self):
        """The flag is set once; a function that has it is left as it is."""
        img, expected = harness.build(classes_mixed(), x64=True,
                                      name_functions=False)
        result = harness.quiet(harness.parse, img)
        import pyclassinformer.lib_classes_checker as libchk
        libchk.set_libflag(result)
        import pyclassinformer.method_classifier as mc
        import pyclassinformer.pci_config as pci_config
        config = pci_config.pci_config()
        harness.quiet(mc.method_classifier, result, config=config)
        import ida_funcs
        vector = [col for col in result.values() if col.name == "std::vector"][0]
        names = [ida_funcs.get_func_name(ea) for ea in vector.vfeas]
        _tree, out = harness.capture_stdout(mc.method_classifier, result,
                                            config=config)
        self.assertNotIn("refused", out)
        self.assertEqual(names, [ida_funcs.get_func_name(ea) for ea in vector.vfeas])

    def test_the_comment_lists_both_classes_rather_than_pick_one(self):
        """The annotation says what the function refers to, all of it."""
        img, eas, result, paths = self._image([("derived_ctor", ["Base1", "Derived"])])
        import pyclassinformer.pci_annotate as pci_annotate
        roles = {}
        for col in result.values():
            pci_annotate.collect_roles(col, roles)
        texts = roles[eas["derived_ctor"]]
        self.assertTrue([x for x in texts
                         if x.startswith("possible constructor/destructor of Base1")],
                        texts)
        self.assertTrue([x for x in texts
                         if x.startswith("possible constructor/destructor of Derived")],
                        texts)


if __name__ == "__main__":
    unittest.main()


class TestTwoInstancesOfOneTemplate(unittest.TestCase):
    """``Box<int>`` and ``Box<char>``: one short name, two classes (round 236).

    Every name the plugin writes was ``class_name.split("<")[0] + "::"``, so the
    template arguments were dropped from the prefix: two instances of one
    template became one prefix, and since a name is one address's, the second
    instance's constructor was refused by IDA -- counted by nothing and printed
    by nothing, because ``taken`` was keyed by the whole class name and the
    instance that lost never entered it.  The folder these methods are moved
    into has always been the whole name (``/classes/Box<int>/virtual methods/``),
    so the database carried the same class under two names.
    """

    def _instances(self, names, methods=True, bases=None):
        """An image of ``names``, one vftable each, and a ctor candidate each.

        ``bases`` is ``{class name: [base names]}`` for the names that have one.
        """
        bases = bases or {}
        classes = []
        for name in names:
            classes.append({"name": name, "bases": bases.get(name, []), "vftables": [
                {"offset": 0, "methods": [name + "::get"] if methods else []}]})
        img, expected = harness.build(classes, x64=True)
        by_class = {}
        for ea, record in expected["vftables"].items():
            by_class.setdefault(record["class"], []).append(ea)
        eas = {}
        for number, name in enumerate(names):
            ea = img.add_function("sub_ctor_" + str(number), kind="dummy")
            img._define_offset(ea + 4, sorted(by_class[name])[0])
            eas[name] = ea
        result = harness.quiet(harness.parse, img)
        import pyclassinformer.method_classifier as mc
        return img, eas, result, mc.get_base_classes(result)

    def test_each_instance_is_named_with_its_own_arguments(self):
        img, eas, result, paths = self._instances(["Box<int>", "Box<char>"])
        import ida_name
        import pyclassinformer.method_classifier as mc
        counters = {}
        harness.quiet(mc.rename_vftable_ref_funcs, paths, result, counters)
        self.assertEqual(["Box<int>::possible_ctor_or_dtor",
                          "Box<char>::possible_ctor_or_dtor"],
                         [ida_name.get_name(eas[name])
                          for name in ("Box<int>", "Box<char>")])
        self.assertEqual(2, counters.get("ctors"))
        self.assertNotIn("ctors_kept", counters)

    def test_the_second_instance_is_not_dropped_without_a_word(self):
        """The round-236 failure: one name, two classes, one of them nameless."""
        img, eas, result, paths = self._instances(["Box<int>", "Box<char>"])
        import ida_name
        import pyclassinformer.method_classifier as mc
        harness.quiet(mc.rename_vftable_ref_funcs, paths, result)
        names = [ida_name.get_name(eas[name]) for name in eas]
        self.assertFalse([n for n in names if n.startswith("sub_")], names)
        self.assertEqual(len(names), len(set(names)), names)

    def test_a_class_with_no_sibling_keeps_the_short_name(self):
        img, eas, result, paths = self._instances(["Box<int>"])
        import ida_name
        import pyclassinformer.method_classifier as mc
        harness.quiet(mc.rename_vftable_ref_funcs, paths, result)
        self.assertEqual("Box::possible_ctor_or_dtor",
                         ida_name.get_name(eas["Box<int>"]))

    def test_a_plain_class_beside_an_instance_is_contested_too(self):
        """``Box`` and ``Box<int>`` share the short name; neither may take it."""
        img, eas, result, paths = self._instances(["Box", "Box<int>"])
        import ida_name
        import pyclassinformer.method_classifier as mc
        harness.quiet(mc.rename_vftable_ref_funcs, paths, result)
        self.assertEqual(["Box<int>::possible_ctor_or_dtor",
                          "Box::possible_ctor_or_dtor"],
                         [ida_name.get_name(eas["Box<int>"]),
                          ida_name.get_name(eas["Box"])])

    def test_the_virtual_methods_of_an_instance_keep_their_arguments(self):
        img, expected = harness.build([
            {"name": "Box<int>", "bases": [], "vftables": [
                {"offset": 0, "methods": ["Box<int>::get"]}]},
            {"name": "Box<char>", "bases": [], "vftables": [
                {"offset": 0, "methods": ["Box<char>::get"]}]},
        ], x64=True, name_functions=False)
        result = harness.quiet(harness.parse, img)
        import ida_name
        import pyclassinformer.method_classifier as mc
        paths = mc.get_base_classes(result)
        counters = {}
        harness.quiet(mc.rename_vfuncs, paths, result, counters)
        self.assertEqual(2, counters.get("vfuncs"))
        for col in result.values():
            for vfea in col.vfeas:
                self.assertTrue(ida_name.get_name(vfea).startswith(col.name + "::"),
                                (col.name, ida_name.get_name(vfea)))

    def test_the_folder_and_the_name_of_an_instance_agree(self):
        img, expected = harness.build([
            {"name": "Box<int>", "bases": [], "vftables": [
                {"offset": 0, "methods": ["Box<int>::get"]}]},
            {"name": "Box<char>", "bases": [], "vftables": [
                {"offset": 0, "methods": ["Box<char>::get"]}]},
        ], x64=True, name_functions=False)
        result = harness.quiet(harness.parse, img)
        import ida_dirtree
        import pyclassinformer.method_classifier as mc
        tree = ida_dirtree.get_std_dirtree(ida_dirtree.DIRTREE_FUNCS)
        paths = mc.get_base_classes(result)
        harness.quiet(mc.rename_vfuncs, paths, result)
        harness.quiet(mc.change_dir_of_vfuncs, paths, result, tree)
        self.assertIn("/classes/Box<int>/virtual methods", tree.dirs)
        self.assertIn("/classes/Box<char>/virtual methods", tree.dirs)


    def test_an_instance_that_derives_from_an_instance_keeps_its_base(self):
        """``Box<char> : Box<int>`` is an inheritance, short name or not.

        The base is kept by its *whole* name since round 240: ``Box`` is the
        short name of every instance of the template, so a base stored that way
        said ``D : Box<int>`` derives from ``Box<char>`` too.
        """
        img, eas, result, paths = self._instances(["Box<int>", "Box<char>"],
                                                  bases={"Box<char>": ["Box<int>"]})
        import pyclassinformer.method_classifier as mc
        self.assertEqual({"Box<int>"}, mc.class_bases(paths, result)["Box<char>"])

    def test_the_ctor_of_such_an_instance_is_named_after_the_instance(self):
        """The round-237 failure: the chain was there, and the name was a guess."""
        img, eas, result, paths = self._instances(["Box<int>", "Box<char>"],
                                                  bases={"Box<char>": ["Box<int>"]})
        import ida_name
        import pyclassinformer.method_classifier as mc
        derived = sorted(ea for ea, col in result.items()
                         if col.name == "Box<char>")
        base = [ea for ea, col in result.items() if col.name == "Box<int>"][0]
        writer = img.add_function("sub_two_vftables", kind="dummy")
        img._define_offset(writer + 4, sorted(derived)[0])
        img._define_offset(writer + 12, base)
        img._define_offset(writer + 20, sorted(derived)[0])
        result = harness.quiet(harness.parse, img)
        paths = mc.get_base_classes(result)
        counters = {}
        harness.quiet(mc.rename_vftable_ref_funcs, paths, result, counters)
        self.assertEqual("Box<char>::possible_ctor_or_dtor",
                         ida_name.get_name(writer))
        self.assertNotIn("ctors_ambiguous", counters)

    def test_a_class_is_not_its_own_base(self):
        """The first entry of a path is the class; it is skipped by its name."""
        img, expected = harness.build(harness.SI_CLASSES, x64=True)
        result = harness.quiet(harness.parse, img)
        import pyclassinformer.method_classifier as mc
        bases = mc.class_bases(mc.get_base_classes(result), result)
        self.assertEqual({"Animal"}, bases["Dog"])
        self.assertEqual(set(), bases["Animal"])

    def test_the_entry_that_is_the_class_is_the_whole_name_one(self):
        """A base with the class's short name stays a base (round 237)."""
        import pyclassinformer.method_classifier as mc

        class Col(object):
            def __init__(self, name):
                self.name = name

        class Bcd(object):
            def __init__(self, name):
                self.name = name

        data = {1: Col("Box<char>"), 2: Col("Box<int>")}
        paths = {1: [Bcd("Box<int>"), Bcd("Box<char>")],
                 2: [Bcd("Box<int>")]}
        self.assertEqual({"Box<char>": {"Box<int>"}, "Box<int>": set()},
                         mc.class_bases(paths, data))

    def test_two_instances_that_are_not_a_chain_are_not_a_hierarchy(self):
        """``D : Box<int>`` and ``Box<char>``: one short name, two chains.

        ``class_bases()`` kept the *short* name of every base until round 240,
        and ``most_derived()`` compared the short name of each candidate with
        it: a function that writes the vftables of ``D`` (which derives from
        ``Box<int>``) and of ``Box<char>`` (which has nothing to do with it) was
        said to write the vftables of one class, and was named
        ``D::possible_ctor_or_dtor`` -- a name, and a wrong one.  The two
        classes are unrelated, so the function keeps its name and the run counts
        it as ambiguous.
        """
        img, expected = harness.build([
            {"name": "Box<int>", "bases": [], "vftables": [
                {"offset": 0, "methods": ["Box<int>::get"]}]},
            {"name": "Box<char>", "bases": [], "vftables": [
                {"offset": 0, "methods": ["Box<char>::get"]}]},
            {"name": "D", "bases": ["Box<int>"], "vftables": [
                {"offset": 0, "methods": ["D::speak"]}]},
        ], x64=True, name_functions=False)
        by_class = {}
        for ea, record in expected["vftables"].items():
            by_class.setdefault(record["class"], []).append(ea)
        witness = img.add_function("sub_inline", kind="dummy")
        img._define_offset(witness + 4, sorted(by_class["D"])[0])
        img._define_offset(witness + 12, sorted(by_class["Box<char>"])[0])
        ctor = img.add_function("sub_ctor", kind="dummy")
        img._define_offset(ctor + 4, sorted(by_class["D"])[0])
        img._define_offset(ctor + 12, sorted(by_class["Box<int>"])[0])
        result = harness.quiet(harness.parse, img)
        import ida_name
        import pyclassinformer.method_classifier as mc
        paths = mc.get_base_classes(result)
        self.assertEqual({"Box<int>"}, mc.class_bases(paths, result)["D"])
        counters = {}
        before = ida_name.get_name(witness)
        harness.quiet(mc.rename_vftable_ref_funcs, paths, result, counters)
        self.assertEqual(before, ida_name.get_name(witness),
                         "a witness of two unrelated classes was renamed")
        self.assertEqual(1, counters.get("ctors_ambiguous"))
        # the real constructor of the instance is still named after it
        self.assertEqual("D::possible_ctor_or_dtor", ida_name.get_name(ctor))

    def test_a_name_two_classes_share_is_the_whole_name_in_the_prefix(self):
        """The two helpers, without an image: what a prefix is written from."""
        import pyclassinformer.method_classifier as mc

        class Col(object):
            def __init__(self, name):
                self.name = name

        data = {1: Col("Box<int>"), 2: Col("Box<char>"), 3: Col("Dog")}
        contested = mc.contested_names(data)
        self.assertEqual({"Box"}, contested)
        self.assertEqual("Box<int>::", mc.class_prefix("Box<int>", contested))
        self.assertEqual("Dog::", mc.class_prefix("Dog", contested))

    def test_one_instance_of_a_template_is_not_contested(self):
        import pyclassinformer.method_classifier as mc

        class Col(object):
            def __init__(self, name):
                self.name = name

        contested = mc.contested_names({1: Col("Box<int>"), 2: Col("Dog")})
        self.assertEqual(set(), contested)
        self.assertEqual("Box::", mc.class_prefix("Box<int>", contested))


class TestANameTheDatabaseRefused(unittest.TestCase):
    """``set_name()`` answers 0 and the run said nothing (round 236).

    A name can be refused for reasons the caller cannot see: another address
    already holds it (a stale name from an earlier analysis, a name the plugin
    wrote last run under a different rule), a character ``ida.cfg`` does not
    accept, a name past ``MAXNAMELEN``.  ``rename_func()`` returned ``False`` and
    the function kept its name in silence, which is the same shape as the
    template instance of this round: a name that was there to lose, and no
    sentence that said so.
    """

    def test_a_refused_name_is_counted_and_said(self):
        img, expected = harness.build(harness.SI_CLASSES, x64=True)
        one = img.add_function("sub_one", kind="dummy")
        two = img.add_function("sub_two", kind="dummy")
        harness.quiet(harness.parse, img)
        import pyclassinformer.method_classifier as mc
        counters = {}
        # a prefix no class of the image has: "Dog::speak" is already the name
        # of the image's own method, and a stale name is the case the count is
        # for (a name this run gave away is `ctors_kept`)
        self.assertTrue(harness.quiet(mc.rename_func, one, "Cat::", "purr",
                                      False, counters))
        self.assertFalse(harness.quiet(mc.rename_func, two, "Cat::", "purr",
                                       False, counters))
        self.assertEqual(1, counters.get("name_refused"))

    def test_the_line_names_the_name_and_the_address(self):
        img, expected = harness.build(harness.SI_CLASSES, x64=True)
        one = img.add_function("sub_one", kind="dummy")
        two = img.add_function("sub_two", kind="dummy")
        harness.quiet(harness.parse, img)
        import pyclassinformer.method_classifier as mc
        harness.quiet(mc.rename_func, one, "Cat::", "purr", False, {})
        _answer, out = harness.capture_stdout(
            mc.rename_func, two, "Cat::", "purr", False, {})
        self.assertIn('IDA refused the name "Cat::purr" for the function at '
                      '{:#x}; it keeps the name it had.'.format(two), out)

    def test_a_name_the_analyst_set_is_not_a_refusal(self):
        """Nothing was attempted, so nothing was lost (the round-83 rule)."""
        img, expected = harness.build(harness.SI_CLASSES, x64=True)
        one = img.add_function("sub_one", kind="dummy")
        harness.quiet(harness.parse, img)
        import ida_name
        import pyclassinformer.method_classifier as mc
        self.assertTrue(ida_name.set_name(one, "my_own_name",
                                          ida_name.SN_NOCHECK))
        counters = {}
        self.assertFalse(harness.quiet(mc.rename_func, one, "Dog::", "speak",
                                       False, counters))
        self.assertNotIn("name_refused", counters)

    def test_the_candidates_of_one_class_are_kept_and_not_called_refusals(self):
        """The r234 answer is known before the write, so it is not a surprise."""
        img, expected = harness.build(harness.SI_CLASSES, x64=True)
        animal = sorted(ea for ea, record in expected["vftables"].items()
                        if record["class"] == "Animal")[0]
        for i in range(4):
            ea = img.add_function("sub_candidate" + str(i), kind="dummy")
            img._define_offset(ea + 4, animal)
        result = harness.quiet(harness.parse, img)
        import pyclassinformer.method_classifier as mc
        paths = mc.get_base_classes(result)
        counters = {}
        harness.quiet(mc.rename_vftable_ref_funcs, paths, result, counters)
        self.assertEqual(1, counters.get("ctors"))
        self.assertEqual(3, counters.get("ctors_kept"))
        self.assertNotIn("name_refused", counters)

    def test_a_stale_name_of_the_class_is_counted_once_per_function(self):
        """Seven candidates, one stale name: the count is what the run reports."""
        img, expected = harness.build(harness.SI_CLASSES, x64=True)
        animal = sorted(ea for ea, record in expected["vftables"].items()
                        if record["class"] == "Animal")[0]
        stale = img.add_function("sub_stale", kind="dummy")
        for i in range(7):
            ea = img.add_function("sub_late" + str(i), kind="dummy")
            img._define_offset(ea + 4, animal)
        result = harness.quiet(harness.parse, img)
        import ida_name
        import pyclassinformer.method_classifier as mc
        self.assertTrue(ida_name.set_name(stale, "Animal::possible_ctor_or_dtor",
                                          ida_name.SN_NOCHECK))
        paths = mc.get_base_classes(result)
        counters = {}
        harness.quiet(mc.rename_vftable_ref_funcs, paths, result, counters)
        self.assertEqual(7, counters.get("name_refused"))
        self.assertNotIn("ctors", counters)

    def test_the_run_says_how_many_more_names_it_could_not_take(self):
        img, expected = harness.build(harness.SI_CLASSES, x64=True)
        animal = sorted(ea for ea, record in expected["vftables"].items()
                        if record["class"] == "Animal")[0]
        stale = img.add_function("sub_stale", kind="dummy")
        for i in range(7):
            ea = img.add_function("sub_late" + str(i), kind="dummy")
            img._define_offset(ea + 4, animal)
        result = harness.quiet(harness.parse, img)
        import ida_name
        import pyclassinformer.method_classifier as mc
        import pyclassinformer.pci_config as pci_config
        ida_name.set_name(stale, "Animal::possible_ctor_or_dtor",
                          ida_name.SN_NOCHECK)
        _tree, out = harness.capture_stdout(
            mc.method_classifier, result,
            config=pci_config.pci_config(rncd=True, rnvm=False, mvcd=False))
        self.assertEqual(5, out.count("IDA refused the name"), out)
        self.assertIn("[PyClassInformer] Warning: and 2 more names IDA refused.",
                      out)


class TestOneStepFailing(unittest.TestCase):
    """One failing step is reported by name, and the others still run.

    Every step of ``run_pci`` is wrapped, because a database can surprise any
    of them (an unexpected structure, a Qt widget that refuses to dock).  The
    run must say which step failed and finish the rest -- a silent skip or a
    crash in the middle would leave the user with half the work done and no
    idea where it stopped.
    """

    def setUp(self):
        harness.reset_modules()
        self.img, self.expected = harness.build(harness.SI_CLASSES, x64=True)
        self.tmpdir = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def _cfg(self, **kw):
        import pyclassinformer.pci_config as pci_config
        kw.setdefault("annotate", False)
        return pci_config.pci_config(**kw)

    def _run(self, export=None, **kw):
        import pyclassinformer.pyclassinformer as pci
        with contextlib.redirect_stderr(io.StringIO()):
            return harness.capture_stdout(pci.run_pci, config=self._cfg(**kw),
                                          export=export)

    # -- the parse ---------------------------------------------------------
    def test_a_failing_parse_is_reported(self):
        import pyclassinformer.msvc_rtti as msvc_rtti
        with _Raising(msvc_rtti.rtti_parser, "run", ValueError("boom")):
            tree, out = self._run()
        self.assertIsNone(tree)
        self.assertIn("[PyClassInformer] Warning: RTTI parsing failed.", out)
        self.assertIn("ValueError: boom", out)
        # the run says what happens instead, and still ends where it always ends
        self.assertIn("[PyClassInformer] Nothing found", out)
        self.assertEqual(out.splitlines()[-1], "[PyClassInformer] Done")

    def test_the_failure_names_the_frame_it_happened_in(self):
        """The traceback frames carry no prefix (Python writes them); the line
        above them does, so a shared output window or an IDALOG file can be
        searched for it (round 47)."""
        import pyclassinformer.msvc_rtti as msvc_rtti
        with _Raising(msvc_rtti.rtti_parser, "run", ValueError("boom")):
            tree, out = self._run()
        lines = out.splitlines()
        index = [i for i, line in enumerate(lines)
                 if line == "[PyClassInformer]          ValueError: boom"][0]
        site = lines[index + 1]
        self.assertRegex(site,
                         r"^\[PyClassInformer\]          at test_ui\.py:\d+ in _raise\(\)$")

    def test_a_failure_without_an_exception_prints_no_site(self):
        import pyclassinformer.pyclassinformer as pci
        _, out = harness.capture_stdout(pci._warn, "only a message")
        self.assertEqual(out, "[PyClassInformer] Warning: only a message\n")

    def test_parse_rtti_uses_the_default_config(self):
        import pyclassinformer.pyclassinformer as pci
        result = harness.quiet(pci.parse_rtti)
        self.assertTrue(result)

    def test_parse_rtti_takes_the_config_it_is_given(self):
        """A script that brings its own options gets them used, not replaced.

        ``parse_rtti(config=None)`` builds a ``pci_config()`` only when it is
        handed nothing (``pyclassinformer.py:60-61``); the branch where it is
        handed one had never run -- the only test above it calls the function
        with no argument at all -- so a version that ignored the caller's
        options and read the saved ones would have passed every test.  Round
        265 found it measuring §10's half-taken branches.
        """
        import pyclassinformer.msvc_rtti as msvc_rtti
        import pyclassinformer.pyclassinformer as pci
        config = self._cfg()
        seen = []
        saved = msvc_rtti.rtti_parser.run
        msvc_rtti.rtti_parser.run = (
            lambda alldata=False, config=None: seen.append((alldata, config))
            or {"ran": True})
        try:
            result = pci.parse_rtti(config)
        finally:
            msvc_rtti.rtti_parser.run = saved
        self.assertEqual({"ran": True}, result)
        self.assertEqual([(config.alldata, config)], seen)

    # -- the steps that report on the result -------------------------------
    def test_a_failing_library_check_is_reported(self):
        """The list and the tree are still built, in the default colour."""
        import pyclassinformer.lib_classes_checker as libchk
        import pyclassinformer.pci_chooser as pci_chooser
        pci_chooser.CURRENT.pop("chooser", None)
        with _Raising(libchk, "set_libflag", ValueError("boom")):
            tree, out = self._run()
        self.assertIn("[PyClassInformer] Warning: detecting known library classes "
                      "failed.", out)
        self.assertIsNotNone(tree)
        self.assertIsNotNone(pci_chooser.CURRENT.get("chooser"))
        # nothing was classified, so the colour of every row is the default one
        chooser = pci_chooser.CURRENT["chooser"]
        self.assertEqual(chooser.OnGetLineAttr(0), (chooser.defcolor, 0))

    def test_a_failing_rtti_print_is_reported(self):
        import pyclassinformer.msvc_rtti as msvc_rtti
        with _Raising(msvc_rtti.rtti_parser, "show", ValueError("boom")):
            tree, out = self._run(summary=True)
        self.assertIn("[PyClassInformer] Warning: printing the parsed RTTI "
                      "information failed.", out)
        self.assertIn("PyClassInformer summary", out)
        self.assertIsNotNone(tree)

    def test_a_failing_summary_is_reported(self):
        import pyclassinformer.msvc_rtti as msvc_rtti
        with _Raising(msvc_rtti.rtti_parser, "show_summary", ValueError("boom")):
            tree, out = self._run(summary=True)
        self.assertIn("[PyClassInformer] Warning: printing the summary failed.", out)
        self.assertIsNotNone(tree)

    def test_a_failing_list_is_reported(self):
        """The extra analysis does not depend on the list being there."""
        import pyclassinformer.pci_chooser as pci_chooser
        with _Raising(pci_chooser, "show_pci_chooser_t", ValueError("boom")):
            tree, out = self._run()
        self.assertIn("[PyClassInformer] Warning: creating the result list failed.",
                      out)
        self.assertIsNotNone(tree)

    def test_a_failing_analysis_is_reported(self):
        """Without a tree there is nothing to dock, and nothing is docked."""
        import ida_kernwin
        import pyclassinformer.method_classifier as method_classifier
        calls = _Recorder()
        saved = ida_kernwin.set_dock_pos
        ida_kernwin.set_dock_pos = calls
        try:
            with _Raising(method_classifier, "method_classifier", ValueError("boom")):
                tree, out = self._run()
        finally:
            ida_kernwin.set_dock_pos = saved
        self.assertIsNone(tree)
        self.assertIn("[PyClassInformer] Warning: the extra analysis failed.", out)
        self.assertEqual(calls.calls, [])
        self.assertEqual(out.splitlines()[-1], "[PyClassInformer] Done")

    # -- docking -----------------------------------------------------------
    def test_a_failing_float_still_docks(self):
        import ida_kernwin
        calls = _Recorder()
        saved = ida_kernwin.set_dock_pos

        def dock(title, target, mode):
            calls(title, target, mode)
            if target is None:
                raise RuntimeError("boom")
            return True

        ida_kernwin.set_dock_pos = dock
        try:
            tree, out = self._run()
        finally:
            ida_kernwin.set_dock_pos = saved
        self.assertIn("[PyClassInformer] Warning: floating the Method Classifier "
                      "failed.", out)
        self.assertEqual([c[0][1] for c in calls.calls], [None, "Functions"])
        self.assertIsNotNone(tree)

    def test_a_refused_float_is_reported(self):
        """``set_dock_pos()`` answers ``\\return success`` (kernwin.hpp:5493)."""
        import ida_kernwin
        saved = ida_kernwin.set_dock_pos
        def refuse_float(title, target, mode):
            return target is not None
        ida_kernwin.set_dock_pos = refuse_float
        try:
            tree, out = self._run()
        finally:
            ida_kernwin.set_dock_pos = saved
        self.assertIn("[PyClassInformer] Warning: the Method Classifier could "
                      "not be made a floating widget (set_dock_pos() answered "
                      "False).", out)
        self.assertNotIn("could not be docked next to the Functions window", out)
        self.assertIsNotNone(tree)

    def test_a_refused_dock_is_reported(self):
        import ida_kernwin
        saved = ida_kernwin.set_dock_pos
        def refuse_dock(title, target, mode):
            return target is None
        ida_kernwin.set_dock_pos = refuse_dock
        try:
            tree, out = self._run()
        finally:
            ida_kernwin.set_dock_pos = saved
        self.assertIn("[PyClassInformer] Warning: the Method Classifier could "
                      "not be docked next to the Functions window "
                      "(set_dock_pos() answered False).", out)
        self.assertNotIn("could not be made a floating widget", out)

    def test_a_failing_dock_is_reported(self):
        import ida_kernwin
        saved = ida_kernwin.set_dock_pos
        ida_kernwin.set_dock_pos = _Raising(ida_kernwin, "unused")._raise
        try:
            tree, out = self._run()
        finally:
            ida_kernwin.set_dock_pos = saved
        self.assertIn("[PyClassInformer] Warning: floating the Method Classifier "
                      "failed.", out)
        self.assertIn("[PyClassInformer] Warning: docking the Method Classifier "
                      "failed.", out)
        self.assertIsNotNone(tree)

    # -- the last two steps ------------------------------------------------
    def test_a_failing_annotation_is_reported(self):
        """The export still happens: it does not depend on the comments."""
        import pyclassinformer.pci_annotate as pci_annotate
        path = os.path.join(self.tmpdir, "out.json")
        with _Raising(pci_annotate, "annotate", ValueError("boom")):
            tree, out = self._run(export=path, annotate=True)
        self.assertIn("[PyClassInformer] Warning: adding the RTTI comments failed.",
                      out)
        self.assertTrue(os.path.isfile(path))

    def test_the_export_option_exports_a_json_report(self):
        """``export_report`` on, no path: one JSON export through the dialog."""
        import pyclassinformer.pci_report as pci_report
        calls = _Recorder()
        saved = pci_report.export
        pci_report.export = calls
        try:
            tree, out = self._run(export_report=True)
        finally:
            pci_report.export = saved
        self.assertEqual([c[1].get("fmt") for c in calls.calls], ["json"])
        self.assertIsNotNone(tree)

    def test_a_failing_export_is_reported(self):
        import pyclassinformer.pci_report as pci_report
        path = os.path.join(self.tmpdir, "failed.json")
        with _Raising(pci_report, "export", ValueError("boom")):
            tree, out = self._run(export=path)
        self.assertIn("[PyClassInformer] Warning: exporting the report failed.", out)
        self.assertFalse(os.path.exists(path))
        self.assertIsNotNone(tree)
        self.assertEqual(out.splitlines()[-1], "[PyClassInformer] Done")

    # -- the entry point ---------------------------------------------------
    def test_main_runs_the_plugin(self):
        import pyclassinformer.pyclassinformer as pci
        calls = _Recorder()
        saved = pci.run_pci
        pci.run_pci = calls
        try:
            pci.main()
        finally:
            pci.run_pci = saved
        self.assertEqual(len(calls.calls), 1)


class TestOnlyWhatTheMenuDoesNotDraw(unittest.TestCase):
    """Round 128: the menus are read, and only what IDA is not drawing is moved.

    Round 115 wrote the whole menu again on every load -- detach, attach, all
    seven -- because nothing in the action API says whether an item is drawn.
    The menus *are* readable (`qtutils.menus_holding()`), so the entries that
    are drawn where they belong are left alone now, and the one state that had
    no name at all -- an action IDA still has whose menu item is gone -- is
    repaired instead of living on as "looks present to both questions".
    """

    def setUp(self):
        harness.reset_modules()
        self.plugin = importlib.import_module("pyclassinformer_plugin")
        self.entry = self.plugin.PLUGIN_ENTRY()
        self.entry.init()
        self.labels = [label for _where, label, _name in self.plugin._menu_entries()]
        self.names = [name for _where, _label, name in self.plugin._menu_entries()]
        self.written = []
        self._saved_again = None

    def tearDown(self):
        self.stop_counting()
        self.entry.term()
        harness.reset_modules()

    # -- the menus this session draws --------------------------------------
    def menu_shows(self, labels, title="PyClassInformer"):
        """Make ``qtutils.menus_holding()`` answer this list of labels."""
        shelves = [(title, list(labels))]
        saved = self.plugin.qtutils.menus_holding
        self.plugin.qtutils.menus_holding = lambda prefix: shelves
        self.addCleanup(setattr, self.plugin.qtutils, "menus_holding", saved)
        return shelves

    def menu_is_unreadable(self):
        saved = self.plugin.qtutils.menus_holding
        self.plugin.qtutils.menus_holding = lambda prefix: None
        self.addCleanup(setattr, self.plugin.qtutils, "menus_holding", saved)

    def menu_is_gone(self):
        saved = self.plugin.qtutils.menus_holding
        self.plugin.qtutils.menus_holding = lambda prefix: []
        self.addCleanup(setattr, self.plugin.qtutils, "menus_holding", saved)

    def start_counting(self):
        """Record which entries the *attach pass* takes out and puts back.

        The pass is shadowed on the object, not on ``ida_compat``: a load
        reloads that module (``ida_idaapi.require()`` is a reload, py_idaapi.py:60),
        which would put the module's own function back before the pass runs.
        """
        self.written = []
        saved = self.entry.attach_the_entries_again
        self._saved_again = saved

        def counting(only=None):
            self.written.extend(self.names if only is None else sorted(only))
            return saved(only)

        self.entry.attach_the_entries_again = counting

    def stop_counting(self):
        if self._saved_again is not None:
            del self.entry.attach_the_entries_again
            self._saved_again = None

    # -- what the question answers ----------------------------------------
    def test_every_label_drawn_is_nothing_missing(self):
        self.menu_shows(self.labels)
        self.assertEqual((set(), "read"), self.entry.entries_not_drawn())

    def test_a_label_that_differs_by_a_word_is_not_drawn(self):
        """"Text for text", the same rule the report uses: no prefix matching."""
        # a menu holding the labels *without* their prefix draws nothing of this
        # plugin: compared by its tail every one of them would look drawn
        almost = [label.split(": ", 1)[1] for label in self.labels]
        self.assertNotEqual(almost, self.labels)
        self.menu_shows(almost)
        self.assertEqual(set(self.names), self.entry.entries_not_drawn()[0])

    def test_an_empty_menu_of_ours_is_every_entry_not_drawn(self):
        self.menu_shows([])
        self.assertEqual(set(self.names), self.entry.entries_not_drawn()[0])
        self.assertEqual("read", self.entry.entries_not_drawn()[1])

    def test_no_menu_at_all_is_not_a_list_of_missing_entries(self):
        """The menu itself is gone: ``make_the_menu()`` is the repair."""
        self.menu_is_gone()
        names, state = self.entry.entries_not_drawn()
        self.assertEqual(set(self.names), names)
        self.assertEqual("no menu", state)

    def test_a_session_without_qt_knows_nothing(self):
        self.menu_is_unreadable()
        self.assertEqual((set(), "no qt"), self.entry.entries_not_drawn())

    def test_the_report_and_the_repair_read_the_same_menus(self):
        """One answer, two readers: the report's count and this one agree."""
        self.menu_shows(self.labels[:3])
        not_drawn, _state = self.entry.entries_not_drawn()
        _value, out = harness.capture_stdout(self.plugin.report_menu_entries)
        self.assertIn("3 of the 7 labels are in a menu text for text", out)
        self.assertEqual(7 - 3, len(not_drawn))

    # -- what the load does with the answer -------------------------------
    def test_a_load_that_finds_every_label_drawn_touches_no_entry(self):
        self.menu_shows(self.labels)
        self.start_counting()
        _value, out = harness.capture_stdout(self.entry.init)
        self.assertEqual([], self.written)
        self.assertIn("all 7 labels are in the menu IDA draws: no entry was "
                      "taken out or put back.", out)

    def test_only_the_labels_ida_does_not_draw_are_written_again(self):
        self.menu_shows(self.labels[:3])
        self.start_counting()
        _value, out = harness.capture_stdout(self.entry.init)
        self.assertEqual(sorted(self.names[3:]), sorted(self.written))
        self.assertIn("4 of the 7 labels were not in the menu IDA draws", out)
        for name in self.names[3:]:
            self.assertIn(name, out)

    def test_the_entry_that_looks_present_and_is_not_is_repaired(self):
        """The gap round 58 left open: the name and the record both say there.

        ``missing_entries()`` cannot see it -- IDA has the name and the record
        says attached -- so before this round nothing would ever put the item
        back.  Now the menus are asked, the entry is named, and it is written
        again.
        """
        import pyclassinformer.ida_compat as ida_compat
        gone = "pyclassinformer:export_json"
        self.assertTrue(ida_compat.entry_is_there(gone, ida_compat.MENU_PATH))
        self.assertNotIn(gone, self.entry.missing_entries())
        self.menu_shows([label for label, name in zip(self.labels, self.names)
                         if name != gone])
        self.assertIn(gone, self.entry.entries_not_drawn()[0])
        self.start_counting()
        _value, out = harness.capture_stdout(self.entry.init)
        self.assertEqual([gone], self.written)
        self.assertIn("1 of the 7 labels were not in the menu IDA draws "
                      "(%s)" % gone, out)

    def test_an_empty_menu_is_filled_again(self):
        self.menu_shows([])
        self.start_counting()
        _value, out = harness.capture_stdout(self.entry.init)
        self.assertEqual(sorted(self.names), sorted(self.written))
        self.assertIn("7 of the 7 labels were not in the menu IDA draws", out)

    def test_a_menu_that_is_gone_is_made_again(self):
        import ida_kernwin
        self.menu_is_gone()
        ida_kernwin.MENUS.clear()
        self.start_counting()
        _value, out = harness.capture_stdout(self.entry.init)
        self.assertIn("no menu of this IDA held an entry of this plugin, so the "
                      "menu was made again", out)
        self.assertEqual(("PyClassInformer", "View"),
                         ida_kernwin.MENUS.get("pyclassinformer"))
        self.assertEqual(sorted(self.names), sorted(self.written))

    def test_a_session_without_qt_still_writes_all_seven(self):
        self.menu_is_unreadable()
        self.start_counting()
        _value, out = harness.capture_stdout(self.entry.init)
        self.assertEqual(7, len(self.written))
        self.assertIn("the 7 entries were detached from the menu and attached "
                      "again: IDA answered True for every one.", out)

    # -- and what the console command says -------------------------------
    def test_the_console_repair_names_what_ida_is_not_drawing(self):
        gone = "pyclassinformer:port_apply"
        self.menu_shows([label for label, name in zip(self.labels, self.names)
                         if name != gone])
        self.start_counting()
        _value, out = harness.capture_stdout(self.plugin.repair_menu)
        self.assertEqual([gone], self.written)
        self.assertIn("1 of the 7 labels were not in the menu IDA draws "
                      "(%s)" % gone, out)
        # an entry that is not drawn is something to repair, not nothing
        self.assertNotIn("nothing to repair", out)

    def test_a_refused_attach_in_a_menu_that_was_gone_is_counted(self):
        """The answer a real IDA gives is named, whichever state asked (row 9.75)."""
        answers = [("pyclassinformer:execute", True, False, ""),
                   ("pyclassinformer:port_save", True, True, "")]
        _value, out = harness.capture_stdout(
            self.entry.say_the_entries_were_attached_again, answers, "no menu")
        self.assertIn("the attach answered False for 1 of the 2 entries: "
                      "pyclassinformer:execute (detach True, attach False).", out)

    def test_a_refused_attach_of_a_label_that_was_not_drawn_is_named(self):
        answers = [("pyclassinformer:export_json", False, False, "")]
        _value, out = harness.capture_stdout(
            self.entry.say_the_entries_were_attached_again, answers, "read")
        self.assertIn("the attach answered False for 1 of the 1 entries", out)
        self.assertIn("pyclassinformer:export_json (detach False, attach False)", out)

    def test_the_console_repair_is_silent_when_every_label_is_drawn(self):
        self.menu_shows(self.labels)
        self.start_counting()
        _value, out = harness.capture_stdout(self.plugin.repair_menu)
        self.assertEqual([], self.written)
        self.assertIn("nothing to repair", out)
        self.assertIn("all 7 labels are in the menu IDA draws: no entry was "
                      "taken out or put back.", out)


class TestALoadThatStops(unittest.TestCase):
    """Round 129: a load that raises must not leave the record mid-load.

    ``_OWNER`` is ``False`` while a load is in progress, and every other reader
    treats that value as "hands off": the teardown of an older load returns
    without taking anything down, and a repair waits for the load to finish.  A
    load that raises anywhere after it claimed the entries would leave that
    ``False`` behind for the rest of the session.
    """

    def setUp(self):
        harness.reset_modules()
        self.plugin = importlib.import_module("pyclassinformer_plugin")
        self.entry = self.plugin.PLUGIN_ENTRY()

    def tearDown(self):
        # a load that stopped registered nothing *by itself*: the module-level
        # entries come from the import, and the imports of this session have
        # already happened -- put them back the way the import left them, so a
        # later test does not read this class's reset as "nobody registered"
        harness.reset_modules()
        import pyclassinformer.pci_chooser as pci_chooser
        import pyclassinformer.pci_port as pci_port
        pci_chooser.register_export_actions(register=True)
        pci_port.register_port_actions(register=True)

    def init_that_raises(self, error=ValueError, message="no room for the menu"):
        """Run ``init()`` with ``put_the_entries_back()`` raising; return output."""
        def refuses():
            raise error(message)

        self.entry.put_the_entries_back = refuses
        try:
            _value, out = harness.capture_stdout(self.entry.init)
        finally:
            del self.entry.put_the_entries_back
        return out

    def test_a_load_that_stops_leaves_no_load_as_the_owner(self):
        with self.assertRaises(ValueError):
            self.init_that_raises()
        self.assertIsNone(self.plugin._entry_owner())

    def test_the_line_names_the_exception(self):
        """The line is what says what state the menu was left in (the traceback
        is IDA's own, and it comes after this)."""
        import ida_kernwin
        with self.assertRaises(RuntimeError):
            harness.quiet(self.init_that_raises, RuntimeError,
                          "no room for the menu")
        said = "".join(ida_kernwin.MESSAGES)
        self.assertIn("the load did not finish (RuntimeError: no room for the "
                      "menu): no load owns the entries now", said)
        self.assertIn("a teardown and repair_menu() still work", said)

    def test_the_teardown_still_works_after_a_load_that_stopped(self):
        """``None`` is "no load", so an unload takes the entries away."""
        import ida_kernwin
        with self.assertRaises(ValueError):
            self.init_that_raises()
        self.assertTrue(ida_kernwin.ACTIONS)        # the load got that far
        self.plugin.pci_plugmod_t().term()          # what an unload does
        self.assertEqual({}, ida_kernwin.ACTIONS)

    def test_the_console_repair_still_reaches_this_load(self):
        """The object stays on ``ida_kernwin``: it repairs without a plugmod."""
        import ida_kernwin
        with self.assertRaises(ValueError):
            self.init_that_raises()
        self.assertIs(getattr(ida_kernwin, self.plugin._PLUGIN_OBJECT), self.entry)
        _value, out = harness.capture_stdout(self.plugin.repair_menu)
        self.assertNotIn("no load of this plugin has registered anything", out)
        self.assertIn("nothing to repair", out)

    def test_no_watch_is_left_behind(self):
        """The timer of a load that stopped must not look at the menu later.

        The watch is the last thing ``init()`` starts, so the failure that
        matters here is one *after* it: the start is made to raise once the
        timer is up.
        """
        import ida_kernwin
        saved = self.plugin._entry_watch_t.start

        def start_and_stop(*args, **kwargs):
            saved(*args, **kwargs)
            raise ValueError("after the watch")

        self.plugin._entry_watch_t.start = start_and_stop
        try:
            with self.assertRaises(ValueError):
                harness.quiet(self.entry.init)
        finally:
            self.plugin._entry_watch_t.start = saved
        self.assertEqual([], list(ida_kernwin.TIMERS))
        self.assertIsNone(getattr(ida_kernwin, self.plugin._WATCH, None))
        self.assertIsNone(self.plugin._entry_owner())

    def test_a_second_load_works_after_one_that_stopped(self):
        with self.assertRaises(ValueError):
            self.init_that_raises()
        second = self.plugin.PLUGIN_ENTRY()
        _value, out = harness.capture_stdout(second.init)
        self.assertNotIn("Warning", out)
        self.assertIs(self.plugin._entry_owner(), second.plugin_mod)
