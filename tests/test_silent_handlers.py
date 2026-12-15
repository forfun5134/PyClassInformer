"""Every silent ``except`` in the plugin is on a list, with a category.

Round 54 looked at the handlers that say nothing: 71 of them, in 52 functions.
Most are deliberate -- an optional API is probed, a fallback value is used, a
colour or a toolbar is best-effort, or teardown has nothing to report.  The
handlers that hid something the user could see were given a message instead
(``pci_chooser`` names an export action that IDA refused; round 49-53 added the
rest).  This test keeps it that way:

* a handler whose body only passes, returns, breaks or assigns a constant is
  *silent* -- see ``_silent``;
* every silent handler must be in ``SILENT``, with a category that says why it
  is allowed to say nothing;
* the walk reads the file IDA loads, ``pyclassinformer_plugin.py``, besides the
  package (round 165: the list used to end where the plugin begins, which is
  where the six handlers of a load that say nothing were);
* the list may not go stale (a handler that starts reporting must be removed);
* the totals in ``README.md`` must be the totals the walk finds.

The walk is a syntax-tree walk, so it sees a handler whatever the code does at
run time; the mock harness is not involved and the test needs no IDA.
"""

import ast
import glob
import os
import re
import unittest

#: an optional API is asked for and its absence selects another path
PROBE = "probe"
#: the value is defaulted; the caller reports it, or the caller has nothing to add
FALLBACK = "fallback"
#: a colour, a toolbar -- the plugin works without it
COSMETIC = "cosmetic"
#: teardown: unhooking, unregistering, freeing; nothing the user can see
CLEANUP = "cleanup"

CATEGORIES = (PROBE, FALLBACK, COSMETIC, CLEANUP)

#: (module, function): (number of silent handlers, category)
SILENT = {
    ("get_func_colors.py", "default_colors"): (1, COSMETIC),
    ("get_func_colors.py", "get_func_color"): (1, FALLBACK),
    ("get_func_colors.py", "get_gen_lib_func_colors"): (2, COSMETIC),
    ("ida_compat.py", "<module>"): (1, PROBE),
    ("ida_compat.py", "_create_struct_legacy"): (2, FALLBACK),
    ("ida_compat.py", "_existing_struct_matches"): (2, FALLBACK),
    ("ida_compat.py", "_save_tinfo"): (2, FALLBACK),
    ("ida_compat.py", "_set_member_type"): (2, FALLBACK),
    ("ida_compat.py", "_tinfo_by_name"): (2, PROBE),
    ("ida_compat.py", "_type_exists"): (1, FALLBACK),
    ("ida_compat.py", "base_class_names"): (2, FALLBACK),
    ("ida_compat.py", "get_ida_version"): (1, FALLBACK),
    ("ida_compat.py", "get_sdk_version"): (2, PROBE),
    ("ida_compat.py", "get_struct_tid"): (3, FALLBACK),
    ("ida_compat.py", "register_menu_action"): (1, FALLBACK),
    ("ida_compat.py", "attach_to_menu_again"): (2, FALLBACK),
    # the database the session has open cannot be asked (round 137): one key
    # for the whole session is the behaviour the flags had before
    ("ida_compat.py", "database_key"): (1, PROBE),
    ("ida_compat.py", "create_the_menu"): (1, FALLBACK),
    ("ida_compat.py", "delete_the_menu"): (1, CLEANUP),
    ("ida_compat.py", "has_module"): (1, PROBE),
    ("method_classifier.py", "<module>"): (2, PROBE),
    ("msvc_rtti.py", "RTTIBaseClassDescriptor.__init__"): (1, FALLBACK),
    ("msvc_rtti.py", "RTTICompleteObjectLocator.__init__"): (1, FALLBACK),
    ("msvc_rtti.py", "RTTICompleteObjectLocator.name_vftable"): (1, FALLBACK),
    ("msvc_rtti.py", "RTTIStruc.ensure_registered"): (1, FALLBACK),
    ("msvc_rtti.py", "base_names_from_types"): (2, FALLBACK),
    ("msvc_rtti.py", "class_name_from_vftable_symbol"): (1, FALLBACK),
    ("msvc_rtti.py", "demangle_rtti_name"): (1, FALLBACK),
    ("msvc_rtti.py", "func_name"): (2, FALLBACK),
    ("msvc_rtti.py", "in_ranges"): (1, FALLBACK),
    ("msvc_rtti.py", "rtti_parser.get_refeas"): (1, FALLBACK),
    ("msvc_rtti.py", "rtti_parser.prepare"): (1, FALLBACK),
    ("msvc_rtti.py", "rva"): (1, FALLBACK),
    # the hop table is a reading of the array: one that cannot be read leaves
    # the comment to the entries themselves (round 279)
    ("pci_annotate.py", "_subobject_owner"): (1, FALLBACK),
    ("pci_annotate.py", "comment_vftable"): (1, COSMETIC),
    ("pci_annotate.py", "in_a_function"): (1, FALLBACK),
    ("pci_annotate.py", "subobject_name"): (1, COSMETIC),
    ("pci_chooser.py", "export_action_t.activate"): (1, FALLBACK),
    ("pci_chooser.py", "popup_entries"): (1, FALLBACK),
    # the view entry (round 127): the take-down is a name that was not there
    # (cleanup) and a refusal is returned to the caller, which prints it
    ("pci_chooser.py", "register_filter_action"): (2, FALLBACK),
    ("pci_chooser.py", "register_export_actions"): (1, CLEANUP),
    # the first run of this version: there is no file of saved answers yet, and
    # the defaults are the right answer, so the caller has nothing to add
    # (round 124)
    ("pci_config.py", "saved"): (1, FALLBACK),
    # no export behind it yet: the dialog starts where IDA puts it, which is
    # what it did before the folder was remembered at all (round 125)
    ("pci_config.py", "export_dir"): (1, FALLBACK),
    ("pci_report.py", "architecture"): (1, FALLBACK),
    ("pci_report.py", "input_file_name"): (1, FALLBACK),
    ("pci_report.py", "imagebase"): (1, FALLBACK),
    # a comment getter that raises: the database has no comment there
    # a file that cannot be opened or decoded: the caller prints the sentence
    ("pci_port.py", "_read_text"): (2, FALLBACK),
    # a name whose set_name()/get_name() raised: the caller counts it and says
    # which call failed, so the tuple is the sentence (round 98)
    ("pci_port.py", "_write_name"): (2, FALLBACK),
    # the same for the question "is there a function here?"
    ("pci_port.py", "_function_start"): (1, FALLBACK),
    ("pci_port.py", "_ida_owns_name"): (1, FALLBACK),
    # auto_wait() answering False or raising: the parser says it once (round 101)
    ("ida_compat.py", "wait_for_analysis"): (1, FALLBACK),
    ("pci_port.py", "register_port_actions"): (1, CLEANUP),
    ("pci_report.py", "_is_plain_number"): (1, FALLBACK),
    ("pci_report.py", "hierarchy_order"): (1, FALLBACK),
    ("pci_utils.py", "copy_udm"): (2, FALLBACK),
    ("pci_utils.py", "utils.__init__"): (1, FALLBACK),
    ("pci_utils.py", "utils.get"): (1, FALLBACK),
    ("pci_utils.py", "utils.get_col_offs_by_cols"): (1, FALLBACK),
    ("pci_utils.py", "utils.get_cols_by_col"): (2, FALLBACK),
    ("pci_utils.py", "utils.get_moff_by_name"): (1, FALLBACK),
    ("pci_utils.py", "utils.get_strlit"): (2, FALLBACK),
    ("qtutils.py", "_import_qt"): (1, PROBE),
    ("qtutils.py", "_menus"): (3, PROBE),
    ("qtutils.py", "menus_holding"): (2, PROBE),
    ("qtutils.py", "enable_toolbar_t.__del__"): (1, CLEANUP),
    ("qtutils.py", "enable_toolbar_t.enable_toolbar"): (1, COSMETIC),
    ("qtutils.py", "ida_sdk_version"): (2, PROBE),
    ("qtutils.py", "set_toobar_visible"): (1, COSMETIC),
    # --- the file IDA loads (round 165) --------------------------------
    # a date that cannot be read is printed as the reason, in the banner: the
    # sentence the caller writes says what happened
    ("pyclassinformer_plugin.py", "_file_date"): (1, FALLBACK),
    # the version of the file is a fact of the banner, not a reason to stop
    ("pyclassinformer_plugin.py", "_version"): (1, FALLBACK),
    # a previous load's name, taken down before this one: best effort, and the
    # registration that follows reports its own answer
    ("pyclassinformer_plugin.py",
     "pci_plugin_t.attach_to_menu_and_toolbar"): (1, CLEANUP),
    # a destructor that ran at shutdown, when `ida_kernwin` is going away too
    ("pyclassinformer_plugin.py", "pci_plugmod_t.__del__"): (1, CLEANUP),
    # the two UI steps of the teardown: the UI may already be gone (round 165)
    ("pyclassinformer_plugin.py",
     "pci_plugmod_t.detatch_from_menu_and_toolbar"): (2, CLEANUP),
}

PLUGIN_DIR = os.path.join(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))), "pyclassinformer")
ROOT = os.path.dirname(PLUGIN_DIR)
#: the file IDA loads, which is not in the package (round 165)
PLUGIN_FILE = os.path.join(ROOT, "pyclassinformer_plugin.py")
TOOLS_DIR = os.path.join(ROOT, "tools")
HARNESS_FILE = os.path.join(ROOT, "tests", "harness.py")
README = os.path.join(ROOT, "README.md")


#: The tools' own handlers (round 189).  The walk above reads the package and
#: the file IDA loads; the four gates that say what the package does were not
#: read at all, and six of their handlers say nothing.  ``(file, function)``:
#: (number of silent handlers, category).
SILENT_TOOLS = {
    # the two state files are removed before a test writes them; "there was
    # nothing there" is the normal case, and the test that needs one asserts it
    ("harness.py", "redirect_state_files"): (1, CLEANUP),
    # a package file that `tokenize` refuses is skipped: `ast` reads the same
    # file for the other walks and fails first on a file broken the ordinary way
    ("inventory_check.py", "walk_comments"): (1, FALLBACK),
    # an SDK file that does not parse is a file this tree cannot compare
    ("sdk_check.py", "Sdk.lines"): (1, FALLBACK),
    # an integer expression the evaluator cannot read answers None, and the
    # constant it came from is counted as a value that is not a number
    ("sdk_check.py", "_eval"): (1, FALLBACK),
    # a file of the *model* that does not parse: the suite imports every one of
    # them, so a syntax error there fails the suite before this check is reached
    ("sdk_check.py", "_mock_name_sites"): (1, PROBE),
    # a pywrap that does not parse: the names it would have added are counted in
    # the "not resolvable" line instead of failing the walk
    ("sdk_check.py", "python_names"): (1, FALLBACK),
    # a mutant that makes a test loop is not a test that noticed it: the walk
    # records that the copy hung and answers so, and the case is a disagreement
    # rather than a kill (round 261)
    ("bounds_check.py", "_run"): (1, FALLBACK),
    # a file of the model that is not UTF-8, or that has a NUL in it, is not a
    # thing of lines: `whitespace_check` is about where lines stop, and a
    # picture has no lines to stop (round 259)
    ("whitespace_check.py", "text_files"): (1, FALLBACK),
    # a file `isfile()` has just said is there and `open()` refuses -- a
    # permission, a race -- is a citation this run cannot read, not a crash
    ("sdk_check.py", "repo_file"): (1, PROBE),
    # a checkout with no workflow beside it (a copy of the tools alone): the pin
    # is not there to name, which is what the next step says out loud
    ("sdk_check.py", "pinned_commit"): (1, PROBE),
    # a checkout with no git history (an unpacked archive) or no git at all:
    # `rev-parse` answers nothing, and the line the run prints says so
    ("sdk_check.py", "checkout_commit"): (1, PROBE),
}


def tool_paths():
    """The tools, and the harness they share: what the second walk reads."""
    return sorted(glob.glob(os.path.join(TOOLS_DIR, "*.py"))) + [HARNESS_FILE]


TESTS_DIR = os.path.join(ROOT, "tests")
MOCK_DIR = os.path.join(TESTS_DIR, "mock_ida")


def test_paths():
    """The test modules and the model: what the third walk reads (round 190)."""
    return (sorted(path for path in glob.glob(os.path.join(TESTS_DIR, "*.py"))
                   if os.path.basename(path) != "harness.py")
            + sorted(glob.glob(os.path.join(MOCK_DIR, "*.py"))))


def every_python_file():
    """Every ``.py`` file of this repository, walk or no walk."""
    return sorted(glob.glob(os.path.join(ROOT, "**", "*.py"), recursive=True))


def read_paths():
    """Every file the three walks above read."""
    package = [os.path.join(PLUGIN_DIR, name)
               for name in sorted(os.listdir(PLUGIN_DIR)) if name.endswith(".py")]
    return sorted(set(package + [PLUGIN_FILE] + tool_paths() + test_paths()))


#: The test modules' and the model's own handlers (round 190).  The two walks
#: above read the plugin and the tools; the suite itself and the model it runs
#: against were the last Python in the repository that nothing read, and four of
#: their handlers say nothing.  ``(file, function)``: (number, category).
SILENT_TESTS = {
    # a member type handed in as something that has no ``size_bits`` (an int, a
    # string): the member keeps the size it has, which is what the tests that do
    # it are about -- the mock is not the place to fail on a type it cannot read
    ("ida_typeinf.py", "tinfo_t.add_udm"): (1, FALLBACK),
    ("ida_typeinf.py", "tinfo_t.set_udm_type"): (1, FALLBACK),
    # a file of the package that does not parse is skipped by this reader; the
    # suite *imports* every module, so a syntax error fails there first
    ("test_apidocs.py", "TestMessages._printed_literals"): (1, FALLBACK),
    # tearDown: the run already asserted, and a ``term()`` that raises while
    # IDA shuts down must not turn a passing test into an error -- the teardown's
    # own steps have their tests, which is where a raise belongs
    ("test_the_sentences.py", "TestTheLoadSentences.tearDown"): (1, CLEANUP),
    # a bytes literal that is not UTF-8 is not the fixture this asks about: the
    # rule is about the ones that do not decode, so decoding one is how the walk
    # tells the two apart (round 264)
    ("test_workflows.py",
     "TestTheWorkflowsAreFilesSomethingReads."
     "test_no_fixture_spells_a_word_where_a_byte_was_meant"): (1, FALLBACK),
}


def _silent(body):
    """Is this handler body just ``pass``/``return``/``break``/``continue``?"""
    for stmt in body:
        if isinstance(stmt, ast.Pass):
            continue
        if isinstance(stmt, (ast.Return, ast.Break, ast.Continue)):
            return True
        if isinstance(stmt, ast.Assign) and isinstance(stmt.value, ast.Constant):
            continue
        return False
    return True


def _owner_names(tree):
    """Map every node to the dotted name of the function/class that holds it."""
    names = {}

    def walk(node, prefix):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                name = prefix + child.name
                names[child] = name
                walk(child, name + ".")
            else:
                names[child] = prefix.rstrip(".")
                walk(child, prefix)

    walk(tree, "")
    return names


def scan(paths=None):
    """{module: {(module, function): count}} for the silent handlers found."""
    if paths is None:
        paths = [os.path.join(PLUGIN_DIR, name)
                 for name in sorted(os.listdir(PLUGIN_DIR)) if name.endswith(".py")]
        paths.append(PLUGIN_FILE)
    found = {}
    for path in paths:
        name = os.path.basename(path)
        with open(path, encoding="utf-8") as handle:
            tree = ast.parse(handle.read(), path)
        names = _owner_names(tree)
        for node in ast.walk(tree):
            if not isinstance(node, ast.ExceptHandler):
                continue
            if not _silent(node.body):
                continue
            key = (name, names.get(node, "<module>") or "<module>")
            found[key] = found.get(key, 0) + 1
    return found


class TestTheSilentHandlers(unittest.TestCase):

    def setUp(self):
        self.found = scan()

    def test_every_silent_handler_is_on_the_list(self):
        missing = sorted(set(self.found) - set(SILENT))
        self.assertEqual([], missing,
                         "silent handlers that are neither reported nor listed: "
                         + repr(missing))

    def test_the_list_does_not_go_stale(self):
        stale = sorted(set(SILENT) - set(self.found))
        self.assertEqual([], stale,
                         "listed handlers that are gone or now report: "
                         + repr(stale))

    def test_the_counts_are_the_counts(self):
        wrong = [(key, SILENT[key], self.found.get(key))
                 for key in sorted(SILENT) if SILENT[key][0] != self.found.get(key)]
        self.assertEqual([], wrong, "listed count != scanned count")

    def test_every_entry_has_a_known_category(self):
        stray = sorted(key for key, (_, category) in SILENT.items()
                       if category not in CATEGORIES)
        self.assertEqual([], stray, "unknown category")

    def test_the_totals_in_the_readme_are_the_totals(self):
        handlers = sum(count for count, _ in SILENT.values())
        functions = len(SILENT)
        with open(README, encoding="utf-8") as handle:
            text = handle.read()
        # the README wraps its prose, so the sentence is matched across a newline
        claim = re.search(r"([0-9]+)\s+handlers in\s+([0-9]+)\s+functions are "
                          r"on the\s+list", text)
        self.assertIsNotNone(claim, "the README should state the totals")
        self.assertTrue(int(claim.group(1)) == handlers,
                        "README says {} handlers, the list has {}".format(
                            claim.group(1), handlers))
        self.assertTrue(int(claim.group(2)) == functions,
                        "README says {} functions, the list has {}".format(
                            claim.group(2), functions))

    def test_the_test_readme_states_the_same_totals(self):
        """``tests/README.md`` described this list as 72 handlers in 53 functions
        until round 157 -- the numbers ``README.md`` states are checked above,
        and this one was not."""
        handlers = sum(count for count, _ in SILENT.values())
        functions = len(SILENT)
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "README.md")
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
        claim = re.search(r"([0-9]+) of them in ([0-9]+) functions", text)
        self.assertIsNotNone(claim, "tests/README.md should state the totals")
        self.assertEqual((handlers, functions),
                         (int(claim.group(1)), int(claim.group(2))),
                         "tests/README.md says {} handlers in {} functions".format(
                             claim.group(1), claim.group(2)))

    def test_the_walk_reads_the_file_ida_loads(self):
        """The package is not the whole plugin (round 165)."""
        self.assertIn("pyclassinformer_plugin.py",
                      {module for module, _owner in SILENT},
                      "the walk should scan the file IDA loads")
        seen = scan()
        found = {key for key in seen if key[0] == "pyclassinformer_plugin.py"}
        self.assertTrue(found, "the walk of the plugin file found no silent handler")
        self.assertEqual(found, {key for key in SILENT
                                 if key[0] == "pyclassinformer_plugin.py"},
                         "the plugin's silent handlers and the list differ")

    def test_the_categories_are_all_documented(self):
        with open(README, encoding="utf-8") as handle:
            text = handle.read()
        missing = [category for category in CATEGORIES
                   if "| `{}` |".format(category) not in text]
        self.assertEqual([], missing, "category not in the README table")


class TestTheToolsOwnSilentHandlers(unittest.TestCase):
    """The gates' own handlers, which nothing read (round 189).

    The file above holds the plugin to a list of every handler that says
    nothing, and the tools that say *everything* about the plugin were not read
    at all -- six of their handlers were silent, seven now that `repo_file()` has
    one of its own and eight that a picture is not a line (`text_files`), and one
    of them (`_mock_name_sites`)
    skips a file of the model itself.  The rules are the same three: every one
    is on the list, the list does not go stale, and the category is known.
    """

    def setUp(self):
        self.found = scan(tool_paths())

    def test_the_walk_finds_the_eleven(self):
        """Nine tools' handlers, and round 266's two -- which say "no git"."""
        self.assertEqual(11, sum(self.found.values()), sorted(self.found))

    def test_every_silent_handler_is_on_the_list(self):
        missing = sorted(set(self.found) - set(SILENT_TOOLS))
        self.assertEqual([], missing,
                         "silent handlers of a tool that are not listed: " + repr(missing))

    def test_the_list_does_not_go_stale(self):
        stale = sorted(set(SILENT_TOOLS) - set(self.found))
        self.assertEqual([], stale,
                         "listed handlers that are gone or now report: " + repr(stale))

    def test_the_counts_are_the_counts(self):
        wrong = [(key, SILENT_TOOLS[key], self.found.get(key))
                 for key in sorted(SILENT_TOOLS)
                 if SILENT_TOOLS[key][0] != self.found.get(key)]
        self.assertEqual([], wrong, "listed count != scanned count")

    def test_every_entry_has_a_known_category(self):
        stray = sorted(key for key, (_, category) in SILENT_TOOLS.items()
                       if category not in CATEGORIES)
        self.assertEqual([], stray, "unknown category")


class TestTheSuitesOwnSilentHandlers(unittest.TestCase):
    """The last Python in the repository that no walk read (round 190).

    The rule of round 54, then round 165 (the file IDA loads) and round 189 (the
    tools), always walked one more folder than the round before.  What was left
    was the suite itself and the model it runs against -- ``tests/*.py`` and
    ``tests/mock_ida/*.py`` -- and four of their handlers say nothing: two in the
    model (a member type with no ``size_bits``), one in a reader that skips a
    file that does not parse, and one in a ``tearDown``.  The rules are the same,
    and this class adds the one that keeps the story from repeating: every
    ``.py`` file of the repository is read by one of the three walks, so a fifth
    folder cannot be forgotten again.
    """

    def setUp(self):
        self.found = scan(test_paths())

    def test_the_walk_finds_the_five(self):
        self.assertEqual(5, sum(self.found.values()), sorted(self.found))

    def test_every_silent_handler_is_on_the_list(self):
        missing = sorted(set(self.found) - set(SILENT_TESTS))
        self.assertEqual([], missing,
                         "silent handlers of a test or of the model that are not "
                         "listed: " + repr(missing))

    def test_the_list_does_not_go_stale(self):
        stale = sorted(set(SILENT_TESTS) - set(self.found))
        self.assertEqual([], stale,
                         "listed handlers that are gone or now report: " + repr(stale))

    def test_the_counts_are_the_counts(self):
        wrong = [(key, SILENT_TESTS[key], self.found.get(key))
                 for key in sorted(SILENT_TESTS)
                 if SILENT_TESTS[key][0] != self.found.get(key)]
        self.assertEqual([], wrong, "listed count != scanned count")

    def test_every_entry_has_a_known_category(self):
        stray = sorted(key for key, (_, category) in SILENT_TESTS.items()
                       if category not in CATEGORIES)
        self.assertEqual([], stray, "unknown category")

    def test_no_python_file_of_the_repository_is_outside_the_three_walks(self):
        """The rule that would have found this round's four, had it been there."""
        walked = set(read_paths())
        unread = [path for path in every_python_file() if path not in walked]
        self.assertEqual([], unread,
                         "files no walk reads: " + repr(unread))

    def test_the_three_walks_do_not_read_the_same_file_twice(self):
        paths = read_paths()
        self.assertEqual(len(paths), len(set(paths)))


if __name__ == "__main__":
    unittest.main()
