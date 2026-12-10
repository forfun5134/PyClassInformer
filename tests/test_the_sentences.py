"""The sentences the plugin says that no test quoted (round 119).

A message is a claim like any other: "Nothing to export: run PyClassInformer
first" is the only thing that tells a person why the entry did nothing, and a
sentence nobody asserts is a sentence that can rot -- a renamed variable, a
dropped clause, a ``{}`` left in the text -- with every test still green.

Round 119 walked the syntax tree of ``pyclassinformer_plugin.py`` and every
module under ``pyclassinformer/`` for the ``print()`` and ``msg()`` calls, and
asked which of them a test names.  Most were named; the ones below were not,
although the *path* was covered (the line ran, the words were never read).
Each is now reached on purpose and quoted in full, so the wording is part of the
test suite from here on.
"""

import os
import shutil
import tempfile
import unittest

import harness


def output_of(func, *args, **kwargs):
    return harness.capture_stdout(func, *args, **kwargs)[1]


class TestTheReportSentences(unittest.TestCase):
    """:mod:`pyclassinformer.pci_report`: the three things an export says."""

    def setUp(self):
        import pyclassinformer.pci_report as pci_report
        self.report = pci_report
        self.saved_result = dict(pci_report.LAST_RESULT)
        self.tmpdir = tempfile.mkdtemp(prefix="pci_sentences_")

    def tearDown(self):
        self.report.LAST_RESULT.clear()
        self.report.LAST_RESULT.update(self.saved_result)
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_nothing_to_export_before_a_run(self):
        self.report.LAST_RESULT.pop("result", None)
        path = os.path.join(self.tmpdir, "nothing.json")
        value, out = harness.capture_stdout(self.report.export_last, path)
        self.assertIsNone(value)
        self.assertIn("[PyClassInformer] Nothing to export: run PyClassInformer "
                      "first.", out)

    def test_the_report_is_named_where_it_was_written(self):
        img, _expected = harness.build(harness.SI_CLASSES, x64=True)
        result = harness.quiet(harness.parse, img)
        path = os.path.join(self.tmpdir, "report.json")
        written, out = harness.capture_stdout(self.report.export, result, path)
        self.assertEqual(path, written)
        self.assertIn("[PyClassInformer] Report exported to " + path, out)

    def test_a_report_that_could_not_be_written_says_so(self):
        img, _expected = harness.build(harness.SI_CLASSES, x64=True)
        result = harness.quiet(harness.parse, img)
        path = os.path.join(self.tmpdir, "report.json")
        saved = self.report.write

        def refuse(_path, _result, _fmt):
            raise OSError("the disk is full")

        self.report.write = refuse
        try:
            written, out = harness.capture_stdout(self.report.export, result, path)
        finally:
            self.report.write = saved
        self.assertIsNone(written)
        self.assertIn("[PyClassInformer] Failed to export the report to {}: "
                      "the disk is full".format(path), out)


class TestThePortSentences(unittest.TestCase):
    """:mod:`pyclassinformer.pci_port`: the file cannot be written, or is empty."""

    def setUp(self):
        import pyclassinformer.pci_port as pci_port
        self.port = pci_port
        self.tmpdir = tempfile.mkdtemp(prefix="pci_sentences_")

    def tearDown(self):
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_a_port_file_that_could_not_be_written_says_so(self):
        img, _expected = harness.build(harness.SI_CLASSES, x64=True)
        result = harness.quiet(harness.parse, img)
        path = os.path.join(self.tmpdir, "port.json")
        saved = self.port.write_document

        def refuse(_result, _path, _document=None):
            raise OSError("no room")

        self.port.write_document = refuse
        try:
            written, out = harness.capture_stdout(self.port.save_port, result, path)
        finally:
            self.port.write_document = saved
        self.assertIsNone(written)
        self.assertIn("[PyClassInformer] Failed to write the port file to {}: "
                      "no room".format(path), out)

    def test_a_port_file_without_a_vftable_is_nothing_to_apply(self):
        img, _expected = harness.build(harness.SI_CLASSES, x64=True)
        result = harness.quiet(harness.parse, img)
        document = self.port.collect(result)
        # a port file of a database that has no vftable at all
        document["vftables"] = []
        applied, out = harness.capture_stdout(
            self.port.apply_document, document, result=result)
        self.assertIsNone(applied)
        self.assertIn("[PyClassInformer] Nothing to apply: the port file has no "
                      "vftable.", out)


class TestTheRefusalSentences(unittest.TestCase):
    """The three sentences of ``refusal_sentence()`` (rounds 82, 121, 122).

    The round-119 walk reads the text of ``print()``/``msg()`` calls, and these
    three are built by a helper and spliced into one: the walk cannot see them,
    so they are quoted here, one by one, and the three are asserted to be three
    different sentences -- the reason a name stays has to be readable from the
    line alone.
    """

    def setUp(self):
        import pyclassinformer.pci_port as pci_port
        self.port = pci_port

    def test_a_name_that_is_too_long(self):
        name = "?" + "a" * (self.port.MAX_NAME_LENGTH + 5) + "@Dog@@UEAAXXZ"
        self.assertEqual(
            "the name of the function at 0x140001000 is {} bytes and IDA "
            "keeps at most {}, so it keeps its own.".format(
                len(name.encode("utf-8")), self.port.MAX_NAME_LENGTH),
            self.port.refusal_sentence("too_long", name, 0x140001000))

    def test_a_name_whose_characters_this_database_refuses(self):
        self.assertEqual(
            "the name Dog::speak would be stored with '_' in it here (ida.cfg "
            "decides which characters a name may have), so the function at "
            "0x140001000 keeps its own.",
            self.port.refusal_sentence("not_a_name", "Dog::speak", 0x140001000))

    def test_a_slot_that_holds_another_method(self):
        self.assertEqual(
            "the slot at 0x140001000 holds a method with the signature "
            "@UEAAXH@Z here and @UEAAXXZ in the port file, so the name "
            "?speak@Dog@@UEAAXXZ belongs to another function and the slot "
            "keeps its own.",
            self.port.refusal_sentence(
                "other_signature", "?speak@Dog@@UEAAXXZ", 0x140001000,
                ("@UEAAXH@Z", "@UEAAXXZ")))

    def test_the_three_are_three_sentences(self):
        """A copy-pasted branch would give the same words for two reasons."""
        here = [
            self.port.refusal_sentence("too_long", "?" + "a" * 600, 0x1000),
            self.port.refusal_sentence("not_a_name", "Dog::speak", 0x1000),
            self.port.refusal_sentence("other_signature", "?f@Dog@@UEAAXXZ",
                                       0x1000, ("@UEAAXH@Z", "@UEAAXXZ")),
        ]
        self.assertEqual(3, len(set(here)))
        # and each one starts by naming the thing it is about
        self.assertTrue(here[0].startswith("the name of the function at "))
        self.assertTrue(here[1].startswith("the name Dog::speak would be "))
        self.assertTrue(here[2].startswith("the slot at "))


class TestTheParseSentences(unittest.TestCase):
    """:mod:`pyclassinformer.pyclassinformer`: a database with nothing to find."""

    def test_nothing_found_is_one_line_and_the_option_is_named(self):
        img, _expected = harness.build([], x64=True)
        import pyclassinformer.pci_config as pci_config
        import pyclassinformer.pyclassinformer as pci
        config = pci_config.pci_config()
        config.pdbsyms = False
        _tree, out = harness.capture_stdout(pci.run_pci, config=config)
        self.assertIn("[PyClassInformer] Nothing found. RTTI might be disabled "
                      "or it is not a Windows C++ program.", out)
        self.assertIn("[PyClassInformer] Note: vftables that only a symbol names "
                      "are not reported because that option is off (\"Also add "
                      "vftables that only a symbol names\").", out)

    def test_a_missing_lib_classes_file_is_said(self):
        import pyclassinformer.lib_classes_checker as libchk
        checker, out = harness.capture_stdout(
            libchk.lib_classes_checker_t, rules="/nonexistent/lib_classes.json")
        self.assertIn("Warning: could not load /nonexistent/lib_classes.json",
                      out)
        self.assertIn("Known library classes will not be detected.", out)
        self.assertEqual({}, {k: v for k, v in checker.lib_class_ptns.items() if v})


class TestTheJumpSentence(unittest.TestCase):
    """Both lists say the same thing when the cursor cannot move (round 90)."""

    def test_the_cursor_that_could_not_move_is_said_once(self):
        img, _expected = harness.build(harness.SI_CLASSES, x64=True)
        _result = harness.quiet(harness.parse, img)
        import pyclassinformer.ida_compat as ida_compat
        import pyclassinformer.mc_tree as mc_tree
        saved = ida_compat.jump_to
        ida_compat.jump_to = lambda _ea: False
        ida_compat.JUMP_SAID.clear()
        try:
            moved, out = harness.capture_stdout(mc_tree._jump, 0x140003020)
        finally:
            ida_compat.jump_to = saved
            ida_compat.JUMP_SAID.clear()
        self.assertFalse(moved)
        self.assertIn("[PyClassInformer] Warning: could not jump to 0x140003020 "
                      "(jumpto() answered False). The cursor did not move.", out)
        self.assertEqual(1, out.count("could not jump"))


class TestTheConfigSentences(unittest.TestCase):
    """A session without ``ida_dirtree`` says why the folders are off."""

    def test_a_missing_ida_dirtree_is_a_note(self):
        import builtins
        import pyclassinformer.pci_config as pci_config
        saved = builtins.__import__

        def refuse(name, *args, **kwargs):
            if name == "ida_dirtree":
                raise ModuleNotFoundError("No module named 'ida_dirtree'")
            return saved(name, *args, **kwargs)

        builtins.__import__ = refuse
        try:
            config, out = harness.capture_stdout(pci_config.pci_config)
        finally:
            builtins.__import__ = saved
        self.assertIn("[PyClassInformer] Note: ida_dirtree is not available "
                      "(No module named 'ida_dirtree'); folder based analysis "
                      "is disabled.", out)
        self.assertFalse(config.dirtree)
        self.assertFalse(config.mvvm)
        self.assertFalse(config.mvcd)
        self.assertFalse(config.exana)


class TestTheFolderSentences(unittest.TestCase):
    """:mod:`pyclassinformer.method_classifier`: three paths no test quoted."""

    def setUp(self):
        img, _expected = harness.build(harness.SI_CLASSES, x64=True)
        self.result = harness.quiet(harness.parse, img)
        import pyclassinformer.method_classifier as mc
        self.mc = mc
        self.paths = mc.get_base_classes(self.result)
        import ida_dirtree
        self.tree = ida_dirtree.get_std_dirtree(1)

    def vfeas(self):
        return [ea for col in self.result.values() for ea in col.vfeas]

    def patch_names(self, named):
        """Answer ``func_name``/``func_start`` as a database without functions."""
        import pyclassinformer.ida_compat as ida_compat
        saved = (ida_compat.func_name, ida_compat.func_start)

        def func_name(ea):
            return "" if ea in named else saved[0](ea)

        def func_start(ea):
            return 0xFFFFFFFFFFFFFFFF if ea in named else saved[1](ea)

        ida_compat.func_name, ida_compat.func_start = func_name, func_start
        return saved

    def test_a_slot_that_is_not_a_function_is_named(self):
        named = set(self.vfeas())
        saved = self.patch_names(named)
        try:
            _moved, out = harness.capture_stdout(
                self.mc.change_dir_of_vfuncs, self.paths, self.result, self.tree)
        finally:
            import pyclassinformer.ida_compat as ida_compat
            ida_compat.func_name, ida_compat.func_start = saved
        self.assertIn("is not a function and failed to add it as a function. "
                      "Skipping...", out)

    def test_a_slot_without_a_name_is_named(self):
        named = set(self.vfeas())
        import pyclassinformer.ida_compat as ida_compat
        saved = (ida_compat.func_name, ida_compat.func_start)
        ida_compat.func_name = lambda ea: "" if ea in named else saved[0](ea)
        # func_start() answers a real start, so the code goes on to ask for the
        # name again -- and gets nothing (the second line, not the first)
        try:
            _moved, out = harness.capture_stdout(
                self.mc.change_dir_of_vfuncs, self.paths, self.result, self.tree)
        finally:
            ida_compat.func_name, ida_compat.func_start = saved
        self.assertIn("the func name of the virtual method at ", out)
        self.assertIn("could not be obtained. Skipping...", out)

    def test_a_session_without_a_dirtree_says_which_two_things_are_skipped(self):
        import pyclassinformer.pci_config as pci_config
        saved = self.mc.tree_categorize
        self.mc.tree_categorize = False
        try:
            _value, out = harness.capture_stdout(
                self.mc.method_classifier, self.result,
                config=pci_config.pci_config())
        finally:
            self.mc.tree_categorize = saved
        self.assertIn("[PyClassInformer] Warning: Your IDA does not have "
                      "ida_dirtree or find_entry in dirtree_t. Skip creating "
                      "dirs for classes and moving functions into them.", out)


class TestTheColourSentences(unittest.TestCase):
    """A chooser whose rows cannot be read is said once, with both answers."""

    def test_the_refused_chooser_read_is_said_once(self):
        import pyclassinformer.get_func_colors as colors
        colors._CHOOSER_REFUSED.clear()
        try:
            _one, out = harness.capture_stdout(
                colors._chooser_refused, "Functions", "GCRF_ALL")
            _two, again = harness.capture_stdout(
                colors._chooser_refused, "Functions", "GCRF_ALL")
        finally:
            colors._CHOOSER_REFUSED.clear()
        self.assertIn("[PyClassInformer] Warning: the rows of the Functions "
                      "chooser could not be read (get_chooser_rows() answered "
                      "False for GCRF_ALL), so this run uses IDA's default "
                      "colors.", out)
        self.assertEqual("", again)      # once per run, not once per row

    def test_the_next_database_says_its_own(self):
        """The answer is the kernel's, but the run it degrades is this one's.

        A database whose colours were the default silently is the same defect
        the other flags of round 137 had: the first database of the session had
        already printed the line (round 140).
        """
        import ida_loader
        import pyclassinformer.get_func_colors as colors
        colors._CHOOSER_REFUSED.clear()
        saved = ida_loader.IDB_PATH
        try:
            _one, first = harness.capture_stdout(
                colors._chooser_refused, "Functions", "GCRF_ALL")
            ida_loader.IDB_PATH = "/tmp/two.i64"
            _two, second = harness.capture_stdout(
                colors._chooser_refused, "Functions", "GCRF_ALL")
        finally:
            ida_loader.IDB_PATH = saved
            colors._CHOOSER_REFUSED.clear()
        self.assertIn("could not be read", first)
        self.assertIn("could not be read", second)


class TestTheCommentSentences(unittest.TestCase):
    """A comment IDA did not write is counted and said once per kind."""

    def test_the_comment_that_could_not_be_written_is_named(self):
        import pyclassinformer.pci_annotate as pci_annotate
        counters = {}
        _one, out = harness.capture_stdout(
            pci_annotate._failed, counters, "comments_failed", "data comment",
            "set_cmt() answered False")
        _two, again = harness.capture_stdout(
            pci_annotate._failed, counters, "comments_failed", "data comment",
            "set_cmt() answered False")
        self.assertIn("[PyClassInformer] Warning: the data comment could not be "
                      "written (set_cmt() answered False). It is not in the "
                      "count below.", out)
        self.assertEqual("", again)          # one line per kind, not per comment
        self.assertEqual(2, counters["comments_failed"])


class TestTheCsvSentence(unittest.TestCase):
    """The cell a spreadsheet would evaluate is counted in the report."""

    def test_a_formula_cell_is_counted(self):
        import pyclassinformer.pci_report as pci_report
        img, _expected = harness.build(
            [{"name": "=cmd|' /C calc'!A0", "bases": [], "vftables": [
                {"offset": 0, "methods": ["Evil::m"]}]}], x64=True)
        result = harness.quiet(harness.parse, img)
        _text, out = harness.capture_stdout(pci_report.build_csv, result)
        self.assertIn("Warning: the CSV report contains ", out)
        self.assertIn("with a leading character a spreadsheet treats as a "
                      "formula; each now has an apostrophe in front of it. The "
                      "JSON report is unchanged.", out)


class TestTheConfirmationSentence(unittest.TestCase):
    """A question that could not be asked writes nothing, and says why."""

    def test_a_question_that_raised_writes_nothing(self):
        import ida_kernwin
        import pyclassinformer.pci_port as pci_port
        saved = ida_kernwin.ask_yn

        def refuse(*args, **kwargs):
            raise RuntimeError("no dialog")

        ida_kernwin.ask_yn = refuse
        try:
            answer, out = harness.capture_stdout(pci_port._confirm, "Write?")
        finally:
            ida_kernwin.ask_yn = saved
        self.assertFalse(answer)
        self.assertIn("[PyClassInformer] Warning: the confirmation could not be "
                      "asked (RuntimeError: no dialog); nothing was written.",
                      out)


class TestTheLoadSentences(unittest.TestCase):
    """The two ``except`` lines of ``init()``: a load that lost a whole half."""

    def setUp(self):
        harness.reset_modules()
        import pyclassinformer_plugin as plugin
        self.plugin = plugin
        self.entry = plugin.pci_plugin_t()

    def test_a_menu_that_could_not_be_filled_says_so(self):
        saved = self.plugin.pci_plugin_t.attach_to_menu_and_toolbar

        def refuse(_self):
            raise RuntimeError("boom")

        self.plugin.pci_plugin_t.attach_to_menu_and_toolbar = refuse
        try:
            _value, out = harness.capture_stdout(self.entry.init)
        finally:
            self.plugin.pci_plugin_t.attach_to_menu_and_toolbar = saved
        self.assertIn("PyClassInformer: could not add the menu/toolbar entries: "
                      "boom", out)

    def test_actions_that_could_not_be_loaded_say_so(self):
        saved = self.plugin._load_export_actions

        def refuse():
            raise RuntimeError("nope")

        self.plugin._load_export_actions = refuse
        try:
            _value, out = harness.capture_stdout(self.entry.init)
        finally:
            self.plugin._load_export_actions = saved
        self.assertIn("PyClassInformer: could not add the export/port actions: "
                      "nope", out)

    def test_a_repair_with_no_load_says_what_to_check(self):
        import ida_kernwin
        saved = getattr(ida_kernwin, self.plugin._PLUGIN_OBJECT, None)
        if hasattr(ida_kernwin, self.plugin._PLUGIN_OBJECT):
            delattr(ida_kernwin, self.plugin._PLUGIN_OBJECT)
        try:
            _value, out = harness.capture_stdout(self.plugin.repair_menu)
        finally:
            if saved is not None:
                setattr(ida_kernwin, self.plugin._PLUGIN_OBJECT, saved)
        self.assertIn("[PyClassInformer] no load of this plugin has registered "
                      "anything in this session, so there is nothing to repair "
                      "-- is PyClassInformer in Edit > Plugins at all?", out)

    def test_the_report_says_which_question_the_api_cannot_answer(self):
        """The seven are detached and attached again, and the reason is printed.

        A session without Qt is the one that has to write all seven blind
        (round 128): nothing there can say which entry IDA is missing.
        """
        harness.quiet(self.entry.init)
        _value, out = harness.capture_stdout(self.plugin.repair_menu)
        self.assertIn("whether an item is drawn cannot be asked of the action "
                      "API (only whether its name is taken), and there is no Qt "
                      "here to read the menu, so each of the seven is detached "
                      "from the menu and attached again now:", out)

    def test_an_entry_that_stays_out_is_named_and_the_next_step_is_given(self):
        harness.quiet(self.entry.init)
        saved = self.entry.missing_entries
        self.entry.missing_entries = lambda: ["pyclassin former:execute"]
        try:
            _value, out = harness.capture_stdout(self.plugin.repair_menu)
        finally:
            self.entry.missing_entries = saved
        self.assertIn("[PyClassInformer] still missing: ", out)
        self.assertIn("paste report_menu_entries() with this: the reason of each "
                      "one is either IDA's answer or what this session recorded",
                      out)

    def tearDown(self):
        try:
            self.entry.term()
        except Exception:
            pass
        harness.reset_modules()
        # the mock keeps the actions of a session across a reset (in IDA they
        # belong to the session, not to a database), and ``term()`` above took
        # this module's seven down: the modules are already imported, so their
        # registration has to be asked for again, or the tests that run after
        # this one find an empty registry
        import pyclassinformer.pci_chooser as pci_chooser
        import pyclassinformer.pci_port as pci_port
        harness.quiet(pci_chooser.register_export_actions, register=True)
        harness.quiet(pci_port.register_port_actions, register=True)


if __name__ == "__main__":
    unittest.main()
