"""The SDK-comparison script's own readers (`tools/sdk_check.py`).

`docs/ida-9.5-api-check.md` now quotes numbers that `tools/sdk_check.py`
produces, so the script has become load-bearing: if its C-constant reader
silently stops resolving `BTF_INT = BT_INT | BTMT_UNKSIGN`, the "0
disagreements" line in the documentation turns into a claim nobody checks.

The tests below pin the two readers that are easy to get wrong -- the integer
expression evaluator and the header scanner -- on a two-file stand-in for the
SDK, so they run without a checkout of it.  The real thing is compared by
running the script (`python3 tools/sdk_check.py --sdk <sdk>/src`).
"""

import ast
import collections
import contextlib
import glob
import io
import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "tools"))
# the model of IDAPython, for the checks that compare it with the SDK's own
sys.path.insert(0, os.path.join(HERE, "mock_ida"))

import sdk_check                                        # noqa: E402


class TestIntegerExpressions(unittest.TestCase):
    def test_literals(self):
        self.assertEqual(sdk_check._eval("0x02000000", {}), 0x02000000)
        self.assertEqual(sdk_check._eval("0x1U", {}), 1)          # a C suffix
        self.assertEqual(sdk_check._eval(" 512 ", {}), 512)
        self.assertEqual(sdk_check._eval("(1 << 3)", {}), 8)

    def test_names_are_resolved_from_what_is_already_known(self):
        known = {"BT_INT": 0x07, "BTMT_UNKSIGN": 0x00}
        self.assertEqual(sdk_check._eval("BT_INT | BTMT_UNKSIGN", known), 0x07)
        self.assertEqual(sdk_check._eval("BTMT_UNKSIGN", known), 0x00)

    def test_the_python_layers_prefix_is_dropped(self):
        # pywraps/py_kernwin_choose.py writes `_ida_kernwin.OBSOLETE_CH_...`
        self.assertEqual(
            sdk_check._eval("_ida_kernwin.OBSOLETE_CH_HAS_DIRTREE",
                            {"OBSOLETE_CH_HAS_DIRTREE": 0x02000000}),
            0x02000000)

    def test_a_typed_cast_of_a_number_is_that_number(self):
        """Round 218: `ea_t(-1)` (pro.h:523) is a number, in 64 bits."""
        mask = 0xFFFFFFFFFFFFFFFF
        self.assertEqual(sdk_check._eval("ea_t(-1)", {}), mask)        # BADADDR
        self.assertEqual(sdk_check._eval("uval_t(-1)", {}), mask)      # BADIDX
        self.assertEqual(sdk_check._eval("(ea_t)(-1)", {}), mask)      # the other spelling
        self.assertEqual(sdk_check._eval("sel_t(0x10)", {}), 0x10)
        self.assertEqual(sdk_check._eval("ea_t(uval_t(-1))", {}), mask)  # nested

    def test_what_is_not_a_number_stays_unresolved(self):
        self.assertIsNone(sdk_check._eval("ea_t(SOMETHING_UNKNOWN)", {}))
        self.assertIsNone(sdk_check._eval("SOMETHING_UNKNOWN", {}))
        self.assertIsNone(sdk_check._eval("", {}))


class TestHeaderReader(unittest.TestCase):
    """`#define`, `enum` (explicit *and* implicit members) and `const` blocks."""

    def setUp(self):
        self.root = tempfile.mkdtemp()
        include = os.path.join(self.root, "include")
        os.makedirs(include)
        with open(os.path.join(include, "pro.h"), "w", encoding="utf-8") as f:
            f.write("#define IDA_SDK_VERSION      950\n"
                    "#define BADADDR ea_t(-1)  ///< this value is used for 'bad address'\n")
        with open(os.path.join(include, "kernwin.hpp"), "w", encoding="utf-8") as f:
            f.write("enum ch_kind_t\n"
                    "{\n"
                    "  CH_MODAL = 0x1,     ///< modal chooser\n"
                    "  CH_KEEP,            ///< keep open\n"
                    "  CH_MULTI,\n"
                    "};\n"
                    "const type_t    BT_INT         = 0x07;    ///< natural int\n"
                    "const type_t    BTMT_UNKSIGN   = 0x00;    ///< unknown signedness\n"
                    "const type_t BTF_INT = BT_INT | BTMT_UNKSIGN;  ///< int\n"
                    "#define OBSOLETE_CH_HAS_DIRTREE     0x02000000 // Deprecated\n")
        self.sdk = sdk_check.Sdk(self.root)

    def tearDown(self):
        shutil.rmtree(self.root)

    def test_the_plain_h_files_are_read_too(self):
        # `pro.h` is the only place that defines IDA_SDK_VERSION
        self.assertEqual(sdk_check._header_constants(self.sdk)["IDA_SDK_VERSION"], 950)

    def test_an_integer_constant_block_is_read(self):
        values = sdk_check._header_constants(self.sdk)
        self.assertEqual(values["BT_INT"], 0x07)
        self.assertEqual(values["BTMT_UNKSIGN"], 0x00)

    def test_a_name_is_resolved_after_what_it_refers_to(self):
        self.assertEqual(sdk_check._header_constants(self.sdk)["BTF_INT"], 0x07)

    def test_implicit_enum_members_count_up(self):
        values = sdk_check._header_constants(self.sdk)
        self.assertEqual(values["CH_MODAL"], 0x1)
        self.assertEqual(values["CH_KEEP"], 0x2)
        self.assertEqual(values["CH_MULTI"], 0x3)

    def test_a_cast_is_read_as_its_number(self):
        """`#define BADADDR ea_t(-1)` used to be unreadable, and is now a value."""
        self.assertEqual(0xFFFFFFFFFFFFFFFF,
                         sdk_check._header_constants(self.sdk)["BADADDR"])


class TestANameThatIsNotANumber(unittest.TestCase):
    """Round 164: a name that should be a number and is a tuple is *found*.

    ``constants`` compared integers and skipped everything else in silence, so
    ``Choose.NOTHING_CHANGED = (0,)`` -- which sat in the model until round 163
    -- was compared with nothing at all.  The two scans partition the uppercase
    names of the model now, and a name the SDK gives a number to that the model
    gives something else to is a disagreement with a line of its own.
    """

    def setUp(self):
        self.root = tempfile.mkdtemp()
        include = os.path.join(self.root, "include")
        os.makedirs(include)
        with open(os.path.join(include, "kernwin.hpp"), "w", encoding="utf-8") as f:
            f.write("enum cbres_t\n"
                    "{\n"
                    "  NOTHING_CHANGED,\n"
                    "  ALL_CHANGED,\n"
                    "};\n")
        self.sdk = sdk_check.Sdk(self.root)
        self.mock_root = tempfile.mkdtemp()
        self.mock = os.path.join(self.mock_root, "ida_kernwin.py")
        self.saved = sdk_check.mock_sources
        sdk_check.mock_sources = lambda: [self.mock]

    def tearDown(self):
        sdk_check.mock_sources = self.saved
        shutil.rmtree(self.root)
        shutil.rmtree(self.mock_root)

    def run_check(self, text):
        with open(self.mock, "w", encoding="utf-8") as f:
            f.write(text)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            status = sdk_check.check_constants(self.sdk, strict=False)
        return status, out.getvalue()

    def test_the_two_scalars_agree(self):
        status, out = self.run_check("NOTHING_CHANGED = 0\nALL_CHANGED = 1\n")
        self.assertEqual(0, status)
        self.assertIn("2 names in the model, 2 integers compared", out)
        self.assertIn("2 agree, 0 disagree", out)
        self.assertIn("0 are not numbers, 0 of them where the SDK has one", out)

    def test_a_tuple_where_the_sdk_has_a_number_is_a_disagreement(self):
        status, out = self.run_check("NOTHING_CHANGED = (0,)\n")
        self.assertEqual(1, status)
        self.assertIn("1 are not numbers, 1 of them where the SDK has one", out)
        self.assertIn("NOTHING_CHANGED", out)
        self.assertIn("model is a tuple, header 0x0", out)

    def test_a_name_the_sdk_does_not_number_is_only_counted(self):
        status, out = self.run_check("MESSAGES = []\nCHOSERS = {}\n")
        self.assertEqual(0, status)
        self.assertIn("2 are not numbers, 0 of them where the SDK has one", out)

    def test_a_name_no_header_has_and_the_table_does_not_is_a_defect(self):
        """A misspelled IDA constant looks exactly like the model's own names.

        ``KIND_COD`` instead of ``KIND_CODE`` is unresolvable the same way, so
        the check that "every uppercase name is accounted for" used to print it
        and exit 0 -- a typo could sit in the model with the gate green (round
        185).  The names that cannot be resolved are a table with a reason each,
        and one that is not on it fails the check.
        """
        status, out = self.run_check("NOTHING_CHANGED = 0\nKIND_COD = 3\n")
        self.assertEqual(1, status)
        self.assertIn("1 not found in a header, 1 of them unexplained", out)
        self.assertIn("KIND_COD", out)
        self.assertIn("NOT ACCOUNTED FOR", out)

    def test_a_name_the_table_explains_is_not_a_defect(self):
        status, out = self.run_check("NOTHING_CHANGED = 0\nKIND_CODE = 3\n")
        self.assertEqual(0, status)
        self.assertIn("0 of them unexplained", out)
        self.assertIn(sdk_check.UNRESOLVED["KIND_CODE"], out)

    def test_the_table_names_constants_the_model_has(self):
        """An entry for a name that no longer exists is an answer to nothing."""
        # this class reads a throwaway mock; this test asks about the real one
        mock_sources, sdk_check.mock_sources = sdk_check.mock_sources, self.saved
        try:
            names = set(sdk_check._mock_constants())
        finally:
            sdk_check.mock_sources = mock_sources
        self.assertEqual([], sorted(set(sdk_check.UNRESOLVED) - names))
        for name, reason in sdk_check.UNRESOLVED.items():
            self.assertGreater(len(reason), 20, name)

    def test_what_each_kind_of_value_is_called(self):
        kinds = {}
        for text in ("X = (0,)", "X = [0]", "X = {}", "X = {0}", "X = {'a': 1}",
                     "X = 'a'", "X = None", "X = frozenset()", "X = OTHER",
                     "X = 1 | 2"):
            tree = ast.parse(text)
            kinds[text.split("=")[1].strip()] = sdk_check._value_kind(
                tree.body[0].value)
        self.assertEqual("a tuple", kinds["(0,)"])
        self.assertEqual("a list", kinds["[0]"])
        self.assertEqual("a dict", kinds["{}"])
        self.assertEqual("a set", kinds["{0}"])
        self.assertEqual("a dict", kinds["{'a': 1}"])
        self.assertEqual("a string", kinds["'a'"])
        self.assertEqual("None", kinds["None"])
        self.assertEqual("a call", kinds["frozenset()"])
        self.assertEqual("a name", kinds["OTHER"])
        self.assertEqual("an expression", kinds["1 | 2"])


class TestTheNamesTheModelExposes(unittest.TestCase):
    """Round 186: the surface walk and the list that explained nothing.

    ``surface`` printed every name the model has and the SDK does not on one
    line and returned 0 -- and its walk read the module body plus one level of a
    class body, so a class inside a class never reached the comparison at all.
    A misspelling of an IDA name (``RadGroupControl`` -> ``RadGroupContorl``)
    and a public-looking name the model invented (``ida_bytes.get_32_bit``) both
    came out as "90 not in the SDK" and exit 0.
    """

    class Sdk(object):
        """The parts of the SDK this check reads: the export list and headers."""

        def __init__(self, exports, header="// nothing the model defines"):
            self.exports = set(exports)
            self.header = header
            self.idapython = tempfile.mkdtemp(prefix="pci_sdklib_")

        def brief(self):
            return set(self.exports)

        def headers(self):
            return ["kernwin.hpp"]

        def lines(self, path):
            return [self.header]

    def setUp(self):
        self.sdk = self.Sdk(["ida_kernwin", "ida_bytes", "ida_name"])
        self.mock_dir = tempfile.mkdtemp(prefix="pci_mock_")
        self.saved = sdk_check.mock_sources
        sdk_check.mock_sources = lambda: sorted(glob.glob(
            os.path.join(self.mock_dir, "*.py")))

    def tearDown(self):
        sdk_check.mock_sources = self.saved
        shutil.rmtree(self.mock_dir)
        shutil.rmtree(self.sdk.idapython)

    def run_check(self, text, module="ida_kernwin.py", strict=False, verbose=False):
        with open(os.path.join(self.mock_dir, module), "w", encoding="utf-8") as f:
            f.write(textwrap.dedent(text))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            status = sdk_check.check_surface(self.sdk, verbose, strict)
        return status, out.getvalue()

    def test_a_class_inside_a_class_is_part_of_the_model(self):
        """``Form.RadGroupControl`` is a name the model exposes; it was invisible."""
        status, out = self.run_check("""
            class Form(object):
                class RadGroupControl(object):
                    pass
            """)
        self.assertEqual(1, status)
        self.assertIn("3 names the model exposes", out)
        self.assertIn("RadGroupControl", out)
        self.assertIn("NOT ACCOUNTED FOR", out)

    def test_a_public_name_the_sdk_does_not_have_is_a_defect(self):
        status, out = self.run_check("""
            def get_32_bit(ea):
                return 0
            """, module="ida_bytes.py")
        self.assertEqual(1, status)
        self.assertIn("1 of them not in the SDK, 1 of them unexplained", out)
        self.assertIn("get_32_bit", out)
        self.assertIn("ida_bytes.py", out)
        self.assertIn("NOT ACCOUNTED FOR", out)

    def test_a_header_comment_does_not_make_a_name_real(self):
        """A comment is where a near miss is written down, not a definition."""
        self.sdk.header = "// there is no get_32_bit here; the name is get_32bit\nint other;"
        status, out = self.run_check("""
            def get_32_bit(ea):
                return 0
            """, module="ida_bytes.py")
        self.assertEqual(1, status)
        self.assertIn("NOT ACCOUNTED FOR", out)

    def test_a_misspelt_constant_is_not_a_record(self):
        """The bare ``NAME =`` evidence every constant has is not evidence."""
        status, out = self.run_check("""
            MESSAGES = []

            MESSAGES.append(1)
            """)
        self.assertEqual(0, status)
        self.assertIn("1 written", out)
        status, out = self.run_check("KIND_COD = 3\n", module="ida_bytes.py")
        self.assertEqual(1, status)
        self.assertIn("NOT ACCOUNTED FOR", out)

    def test_a_private_helper_a_MOCK_name_and_the_database_are_explained(self):
        status, out = self.run_check("""
            def _fix_name(name):
                return name

            MOCK_RESULT = 1

            class Image(object):
                def read_uint(self, ea, size):
                    return 0
            """, module="image.py", verbose=True)
        self.assertEqual(0, status)
        self.assertIn("1 private", out)
        self.assertIn("1 double", out)
        self.assertIn("1 module", out)
        self.assertIn("2 database", out)
        self.assertIn("0 of them unexplained", out)

    def test_a_name_the_table_explains_is_not_a_defect(self):
        status, out = self.run_check("NAME_CHARS = 'abcdef'\n", module="ida_name.py",
                                     verbose=True)
        self.assertEqual(0, status)
        self.assertIn("1 table", out)
        self.assertIn(sdk_check.SURFACE_EXPLAINED["NAME_CHARS"], out)

    def test_a_name_the_table_explains_and_the_sdk_has_now_is_stale(self):
        self.sdk.exports.add("NAME_CHARS")
        status, out = self.run_check("NAME_CHARS = 'abcdef'\n", module="ida_name.py",
                                     strict=True)
        self.assertEqual(1, status)
        self.assertIn("the table explains it, but the SDK has it now", out)

    def test_the_table_and_the_rules_cover_the_real_model(self):
        """Every rule is a claim about the real model, so ask the real model."""
        mock_sources, sdk_check.mock_sources = sdk_check.mock_sources, self.saved
        try:
            names = sdk_check._mock_names()
            sites = sdk_check._mock_name_sites()
            written = sdk_check._written_names()
        finally:
            sdk_check.mock_sources = mock_sources
        self.assertEqual(names, set(sites))
        for name in sdk_check.SURFACE_EXPLAINED:
            self.assertIn(name, names)
            self.assertGreater(len(sdk_check.SURFACE_EXPLAINED[name]), 20, name)
        rule, why = sdk_check.surface_rule("get_32_bit", ("ida_bytes", ""), written)
        self.assertIsNone(rule, why)
        self.assertEqual("private", sdk_check.surface_rule("_x", ("ida_bytes", ""),
                                                           {})[0])
        self.assertEqual("double", sdk_check.surface_rule("MOCK_T", ("ida_bytes", ""),
                                                          {})[0])
        self.assertEqual("database",
                         sdk_check.surface_rule("read_uint", ("image", "Image."),
                                                {})[0])
        self.assertEqual("written",
                         sdk_check.surface_rule("MENUS", ("ida_kernwin", ""),
                                                {"MENUS": ["tests/harness.py"]})[0])
        self.assertEqual("module", sdk_check.surface_rule("structstore",
                                                          ("structstore", ""), {})[0])
        self.assertEqual("database", sdk_check.surface_rule("Image", ("image", ""),
                                                            {})[0])


class TestTheWriteBehindTheWrittenRule(unittest.TestCase):
    """``_written_names()``: what counts as evidence a name is a record.

    The rule explained 29 of the model's names by pointing at a write.  A write
    inside a mock module is the module writing its own record; the *same text* in
    a test is a local variable that happens to share the name, so round 219 made
    the test's evidence have to say what it writes.
    """

    def setUp(self):
        self.root = tempfile.mkdtemp()
        os.makedirs(os.path.join(self.root, "tests", "mock_ida"))
        self.mock = os.path.join(self.root, "tests", "mock_ida", "ida_kernwin.py")
        self.test = os.path.join(self.root, "tests", "test_a_thing.py")
        self.saved = (sdk_check.REPO, sdk_check.mock_sources)
        sdk_check.REPO = self.root
        sdk_check.mock_sources = lambda: [self.mock]
        self.addCleanup(self.restore)

    def restore(self):
        sdk_check.REPO, sdk_check.mock_sources = self.saved
        shutil.rmtree(self.root)

    def write(self, path, text):
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)

    def test_a_mock_writes_its_record_bare(self):
        self.write(self.mock, "JUMPED = []\n\ndef jump(ea):\n    JUMPED.append(ea)\n")
        self.write(self.test, "")
        self.assertEqual({"JUMPED": ["tests/mock_ida/ida_kernwin.py"]},
                         sdk_check._written_names())

    def test_a_local_list_in_a_test_is_not_the_models_record(self):
        self.write(self.mock, "")
        self.write(self.test, "def test_it(self):\n"
                              "    MESSAGES = []\n"
                              "    MESSAGES.append(1)\n")
        self.assertEqual({}, sdk_check._written_names())

    def test_a_test_that_names_what_it_writes_is_evidence(self):
        self.write(self.mock, "")
        self.write(self.test, "def test_it(self):\n"
                              "    ida_kernwin.MENUS.append(1)\n"
                              "    chooser.CURRENT[key] = row\n"
                              "    setattr(idc, \"REFUSED_MEMBERS\", [])\n")
        written = sdk_check._written_names()
        for name in ("MENUS", "CURRENT", "REFUSED_MEMBERS"):
            self.assertEqual(["tests/test_a_thing.py"], written[name])

    def test_a_qualified_write_needs_one_of_the_three_shapes(self):
        self.assertTrue(sdk_check._qualified_write(
            "X", "ida_kernwin.X.append(1)"))
        self.assertFalse(sdk_check._qualified_write("X", "form.X == 1"))
        self.assertTrue(sdk_check._qualified_write("X", "node.X += 1"))
        self.assertFalse(sdk_check._qualified_write("X", "X.append(1)"))
        self.assertFalse(sdk_check._qualified_write("X", "self.Y = X"))

    def test_the_real_model_still_answers_every_written_name(self):
        """29 names are a record by this rule; none of them rests on a local."""
        sdk_check.REPO, sdk_check.mock_sources = self.saved
        written = sdk_check._written_names()
        for name in ("JUMPED", "TOOLBARS", "WAIT_CALLS", "REFUSED_COMMENTS"):
            self.assertTrue(any(f.startswith("tests/mock_ida/") for f in written[name]),
                            (name, written[name]))
        for name in ("MENUS", "CHOOSER_ROWS"):
            self.assertTrue("tests/harness.py" in written[name], (name, written[name]))


class TestEveryUppercaseNameIsAccountedFor(unittest.TestCase):
    def test_the_two_scans_partition_the_models_uppercase_names(self):
        """Nothing the model defines as an uppercase name is skipped."""
        integers = sdk_check._mock_constants()
        others = sdk_check._mock_other_constants(integers)
        self.assertEqual(set(), set(integers) & set(others))
        names = set()
        for path in sdk_check.mock_sources():
            tree = ast.parse(sdk_check.read_text(path))
            for node in ast.walk(tree):
                if not isinstance(node, ast.Assign):
                    continue
                for target in node.targets:
                    if isinstance(target, ast.Name) and target.id.isupper():
                        names.add(target.id)
        self.assertEqual(names, set(integers) | set(others))
        self.assertTrue(others, "the model has names that are not numbers")


class TestCitationRule(unittest.TestCase):
    def test_a_blank_or_brace_line_is_a_wrong_citation(self):
        for text in ("", "   ", "{", "}", "};", "  };"):
            self.assertTrue(sdk_check.BLANKISH.match(text), text)
        for text in ("int x;", "  ///< comment", "struct udm_t",
                     "  },  ///< a member, not a brace"):
            self.assertFalse(sdk_check.BLANKISH.match(text), text)


class TestWhatIsNotAnSdkFile(unittest.TestCase):
    """The files a document may cite that are *this* repository's (round 192).

    ``LOCAL_FILES`` was twenty-two hand-written names, so a document that cited
    a test -- ``test_utils.py:447-453`` in §5 of `docs/inventory.md` -- was
    reported as "no such file in the SDK", because every name with a line number
    that the headers do not have was assumed to be one.  The folders are the
    list now.
    """

    def setUp(self):
        import shutil
        self.root = tempfile.mkdtemp(prefix="pci_local_")
        self.shutil = shutil

    def tearDown(self):
        self.shutil.rmtree(self.root, ignore_errors=True)

    def write(self, name):
        path = os.path.join(self.root, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("x = 1\n")

    def test_every_folder_of_the_repository_is_read(self):
        for name in ("pyclassinformer/msvc_rtti.py", "tools/rows_check.py",
                     "tests/test_ui.py", "pyclassinformer_plugin.py"):
            self.write(name)
        names = sdk_check.local_files(self.root)
        self.assertIn("msvc_rtti.py", names)
        self.assertIn("rows_check.py", names)
        self.assertIn("test_ui.py", names)
        self.assertIn("pyclassinformer_plugin.py", names)

    def test_the_model_is_not_one_of_them(self):
        """Its modules are *called* `idc.py`: they are the SDK's half."""
        self.write("tests/mock_ida/ida_kernwin.py")
        self.write("tests/mock_ida/idc.py")
        names = sdk_check.local_files(self.root)
        self.assertNotIn("ida_kernwin.py", names)
        self.assertNotIn("idc.py", names)

    def test_the_repository_answers_its_own_files(self):
        names = sdk_check.local_files()
        for expected in ("msvc_rtti.py", "inventory_check.py", "test_docs.py",
                         "harness.py", "fakepe.py"):
            self.assertIn(expected, names)
        self.assertNotIn("ida_kernwin.py", names)


class TestACitationIntoThisRepository(unittest.TestCase):
    """A document that cites the model cites a *file*, spelled in full (round 212).

    ``local_files()`` is a list of basenames and leaves the model's folder out
    on purpose, so a document that cites ``ida_pro.py`` *with* its folder had
    nowhere to resolve: the SDK does not have it, and the basename list was never
    asked.  A name with a folder in it is looked for under the repository root
    now, and its line as well.  The path is built from pieces here so that this
    file does not set a name for the bare ``:57`` of a later test to continue.
    """

    MODEL = "tests/" + "mock_ida/" + "ida_" + "pro.py"

    def test_a_file_of_the_repository_answers_its_lines(self):
        lines = sdk_check.repo_file(self.MODEL)
        self.assertIsNotNone(lines)
        self.assertTrue(any("IDA_SDK_VERSION" in line for line in lines))
        self.assertGreater(len(sdk_check.repo_file("tests/test_ui.py") or []), 100)

    def test_a_file_that_is_not_there_is_none(self):
        self.assertIsNone(sdk_check.repo_file("tests/" + "mock_ida/no_such_module.py"))
        self.assertIsNone(sdk_check.repo_file("README.md"))     # no folder
        self.assertIsNone(sdk_check.repo_file(""))

    def test_the_root_is_not_left(self):
        """``..`` in a citation is a way out of the repository, not a path."""
        self.assertIsNone(sdk_check.repo_file("../etc/passwd"))
        self.assertIsNone(sdk_check.repo_file("tests/../../etc/passwd"))


class TestWhatIsNotACitation(unittest.TestCase):
    """A clock and a slice are not citations (round 81).

    The rule reads a bare ``:NNN`` as the next line of the file cited before it,
    which is how the documentation cites one header twice.  A timestamp
    (``2026-11-08T10:30:00``) and a Python slice (``row[:8]``) are neither, and
    both were counted: six of the repository's citations were clock times, and
    every slice in a test module became a line of the header it had just cited.
    """

    #: built from pieces on purpose: a literal name with ``.hpp`` and a line in
    #: this file would be a citation into the SDK, and the sentence around it
    #: would be checked as a quotation of that line
    NAME = "name" + ".hpp"

    def citations(self, line):
        return [(name, number) for name, number, _at, _end in
                sdk_check.citations_in(line)]

    def test_a_named_citation_is_read(self):
        line = "`{0}:917` and `{0}:81`".format(self.NAME)
        self.assertEqual(self.citations(line), [(self.NAME, 917), (self.NAME, 81)])

    def test_a_bare_line_continues_the_file_before_it(self):
        self.assertEqual(self.citations("{}:57, :81".format(self.NAME)),
                         [(self.NAME, 57), (None, 81)])

    def test_a_clock_is_not_a_citation(self):
        self.assertEqual(self.citations('"generated": "2026-11-08T10:30:00",'), [])
        self.assertEqual(
            self.citations("[PyClassInformer] on 2026-11-08T09:12:44Z"), [])

    def test_a_python_slice_is_not_a_citation(self):
        for line in ("row[:8]", "row[1:240]", "names[:10]",
                     "self.assertEqual(names[:10], other[2:3])"):
            self.assertEqual(self.citations(line), [], line)

    def test_the_position_is_where_the_citation_starts(self):
        line = "see `{}:917` for it".format(self.NAME)
        found = list(sdk_check.citations_in(line))
        self.assertEqual(len(found), 1)
        name, number, position, end = found[0]
        self.assertEqual((name, number), (self.NAME, 917))
        self.assertEqual(position, line.index(self.NAME))
        self.assertEqual(end - position, len(self.NAME) + 1 + len("917"))


class TestTheCitationLoop(unittest.TestCase):
    """`check_citations` reads the line around a citation, not just the citation.

    A range is read from just *after* the citation (``:1-4`` is a suffix of the
    citation, not of its first character), and a quotation is anchored where the
    citation starts.  Both are one argument of one call, which is why the loop
    gets a test of its own: swapping either keeps every unit test above green.
    """

    #: built from pieces on purpose -- this file is itself scanned, and a literal
    #: name with ``.hpp`` and a line would be a citation of a file not in the SDK
    NAME = "hdr" + ".hpp"

    #: four lines, so that ``:1-40`` is past the end and ``:1-4`` is not
    HEADER = ["#define SN_ONE 0x01", "", "int x;", "int y;"]

    class Sdk(object):
        def __init__(self, lines):
            self._lines = lines

        def by_name(self, name):
            return name if name == TestTheCitationLoop.NAME else None

        def lines(self, source):
            return self._lines

    def run_check(self, line):
        """`(exit code, output)` for a documentation file of one line."""
        saved = (sdk_check._cited_files, sdk_check.citation_vocabulary,
                 sdk_check._mock_names)
        sdk_check._cited_files = lambda: [("fake.md", [line])]
        sdk_check.citation_vocabulary = lambda sdk: {}
        sdk_check._mock_names = lambda: set()
        out = io.StringIO()
        try:
            with contextlib.redirect_stdout(out):
                code = sdk_check.check_citations(self.Sdk(self.HEADER))
        finally:
            (sdk_check._cited_files, sdk_check.citation_vocabulary,
             sdk_check._mock_names) = saved
        return code, out.getvalue()

    def test_a_range_past_the_end_of_the_file_is_a_hard_error(self):
        code, out = self.run_check("| `%s:1-40` | a claim |" % self.NAME)
        self.assertEqual(1, code)
        self.assertIn("the range ends at 40, the file has 4 lines", out)

    def test_a_range_that_fits_is_not(self):
        code, out = self.run_check("| `%s:1-4` | a claim |" % self.NAME)
        self.assertEqual(0, code)
        self.assertIn("0 hard errors", out)

    def test_the_range_is_read_from_the_end_of_the_citation(self):
        """``:2-3`` starts at line 2 -- reading from the citation's start would
        take ``hdr.hpp`` for a beginning of a range and see none."""
        code, out = self.run_check("| `%s:2-99` | a claim |" % self.NAME)
        self.assertEqual(1, code)
        self.assertIn("the range ends at 99, the file has 4 lines", out)


class TestWhatACitationLandsOn(unittest.TestCase):
    """`citation_kind`: can a reader check the claim at that line at all (§4.32)?

    The old rule compared the words of the citing sentence with the words of
    the cited line, which fires on every table cell ("| `vmsg` | kernwin.hpp:
    7751-7759 |") and says nothing about the citation.  The rule asks instead
    what the cited line *is*: a definition of something the header's module
    exports (checkable), the comment for a parameter (checkable against the
    sentence), or neither (a brace, the middle of a parameter list -- the
    eight citations this found were all fixed).
    """

    def test_a_line_that_names_an_export_is_a_definition(self):
        self.assertEqual("definition", sdk_check.citation_kind(
            ["#define SN_CHECK        0x00    ///< Fail if the name"], {"sn_check"}))
        self.assertEqual("definition", sdk_check.citation_kind(
            ["idaman ea_t ida_export next_that(", "        ea_t ea,"],
            {"next_that"}))

    def test_a_parameter_comment_is_judged_by_its_parameter(self):
        self.assertEqual("parameter", sdk_check.citation_kind(
            ["/// \\param maxea  not included in the search range."], set()))
        self.assertEqual("parameter", sdk_check.citation_kind(
            ["/// \\return the index of the found member or -1"], set()))

    def test_the_enums_own_name_is_not_an_export(self):
        """`enum tinfo_code_t` names no export -- the members `TERR_*` do."""
        self.assertEqual("nothing", sdk_check.citation_kind(
            ["enum tinfo_code_t"], {"terr_ok", "terr_bad_name"}))

    def test_the_middle_of_a_parameter_list_is_nothing(self):
        self.assertEqual("nothing", sdk_check.citation_kind(
            ["        type_t decl_type)"], {"create_array"}))

    def test_the_vocabulary_is_the_modules_own_exports(self):
        class Fake(object):
            def brief(self):
                return {"ida_bytes.get_full_flags", "ida_name.SN_CHECK",
                        "ida_kernwin.chooser_t.Show"}

        exports = sdk_check.citation_vocabulary(Fake())
        self.assertEqual({"get_full_flags"}, exports["ida_bytes"])
        self.assertEqual({"sn_check"}, exports["ida_name"])
        self.assertEqual({"show"}, exports["ida_kernwin"])
        self.assertNotIn("ida_funcs", exports)


class TestWhatACallSiteCanBeComparedWith(unittest.TestCase):
    """`call_kind`: which of the 253 call sites a signature could ever answer (§4.35).

    `calls` said "237 without a documented signature", which reads like 237
    unanswered questions.  Two thirds of them are calls no signature could
    answer -- this repository's own `ida_compat`, and the construction of SDK
    classes, which no `apidoc` gives a signature.
    """

    SIGNATURES = {"py_idaapi.require": (["modulename", "package"], 1, False),
                  "idc.add_struc": (["index", "name", "is_union"], 3, False)}
    MODULES = {"ida_idaapi", "idc", "ida_bytes", "ida_typeinf", "ida_segment"}
    TYPES = {"ida_typeinf.tinfo_t", "ida_segment.segment_info_t"}

    def kind(self, key):
        return sdk_check.call_kind(key, self.SIGNATURES, self.MODULES, self.TYPES)

    def test_a_documented_call_is_compared(self):
        self.assertEqual("compared", self.kind("idc.add_struc"))

    def test_the_py_fragment_of_the_module_answers_for_it(self):
        self.assertEqual("compared", self.kind("ida_idaapi.require"))

    def test_a_call_into_our_own_module_is_not_idapython(self):
        self.assertEqual("local", self.kind("ida_compat.func_start"))

    def test_a_class_construction_is_not_a_function(self):
        self.assertEqual("type", self.kind("ida_typeinf.tinfo_t"))
        self.assertEqual("type", self.kind("ida_segment.segment_info_t"))

    def test_the_rest_is_the_honest_remainder(self):
        self.assertEqual("uncovered", self.kind("ida_bytes.get_32bit"))

    def test_a_type_is_a_name_the_export_list_gives_members(self):
        class Fake(object):
            def brief(self):
                return {"ida_typeinf.tinfo_t.get_size", "ida_typeinf.TERR_OK",
                        "ida_bytes.get_32bit"}
        self.assertEqual({"ida_typeinf.tinfo_t"}, sdk_check.sdk_types(Fake()))


class TestThePrototypeInTheHeader(unittest.TestCase):
    """`header_declarations`: the C++ prototype of a call no `apidoc` documents.

    `calls` said "130 have no documented signature", which was true and useless:
    the Python layer does not document `create_menu()` or `set_cmt()`, but the
    header declares both, and a call with one argument too many is a mistake
    whichever layer documents it (round 130).
    """

    def test_a_parameter_list_is_split_at_its_commas(self):
        self.assertEqual(["a", " b=0"], sdk_check.split_parameters("a, b=0"))
        self.assertEqual(["", "void"], sdk_check.split_parameters(",void"))

    def test_a_comma_inside_a_template_or_a_string_is_not_a_split(self):
        self.assertEqual(
            ["std::map<int, int> m", " int n"],
            sdk_check.split_parameters("std::map<int, int> m, int n"))
        self.assertEqual(['"+," ', " 1"], sdk_check.split_parameters('"+," , 1'))

    def test_the_shape_of_a_parameter_list(self):
        shape = sdk_check.declaration_shape
        self.assertEqual((0, 0, False), shape("(void)"))
        self.assertEqual((2, 2, False), shape("(ea_t ea, bool rptble)"))
        self.assertEqual((2, 1, False), shape("(const char *cmt, bool rptble = false)"))
        self.assertEqual((1, 1, True), shape("(const char *format, ...)"))
        self.assertEqual((4, 3, False),
                         shape("(ea_t ea, asize_t length, tid_t tid, bool force=false)"))
        self.assertIsNone(shape("ea_t ea"))                 # not a parameter list

    def test_the_buffer_the_binding_returns_is_taken_off_the_front(self):
        shape = sdk_check.declaration_shape
        # ida_funcs.get_func_name(ea) is get_func_name(qstring *out, ea_t ea)
        self.assertEqual((1, 1, False), shape("(qstring *out, ea_t ea)"))
        # ida_loader.get_file_type_name() is (char *buf, size_t bufsize)
        self.assertEqual((0, 0, False), shape("(char *buf, size_t bufsize)"))
        self.assertEqual((2, 2, False), shape("(ea_t ea, bool rptble)"))

    def test_a_plain_string_parameter_is_not_a_return_value(self):
        shape = sdk_check.declaration_shape
        self.assertEqual((2, 2, False), shape("(char *name, int flags)"))
        self.assertEqual((3, 3, False), shape("(const char *name, int flags, bool x)"))
        # the pair only counts when the size follows the buffer
        self.assertEqual((2, 2, False), shape("(char *buf, ea_t ea)"))

    def test_the_declarations_of_a_header(self):
        header = "\n".join([
            "// create_menu(name) in a comment is not a declaration",
            "idaman bool ida_export create_menu(const char *name,",
            "                                   const char *hotkey=nullptr,",
            "                                   int flags=0);",
            "/// \\copydoc create_menu()",
            "/// the prototype, copied into a comment: inline bool idaapi jumpto(ea_t ea, int n)",
            "inline bool idaapi jumpto(ea_t ea) { return jumpto(ea); }",
            "bool not_marked(const char *name);",
            "idaman bool ida_export jumpto(ea_t ea, int opnum, int flags=0);",
            "",
        ])
        class Fake(object):
            def by_name(self, name):
                return "kernwin.hpp" if name == "kernwin.hpp" else None
            def lines(self, path):
                return header.split("\n")
        declarations = sdk_check.header_declarations(Fake(), "ida_kernwin.create_menu")
        # only `name` has no default: three parameters, one required
        self.assertEqual([(3, 1, False, 2)], declarations)
        # an overload is a list, not a choice made here
        # the comment that copies a prototype is a comment, not a third shape
        self.assertEqual([(1, 1, False, 7), (3, 2, False, 9)],
                         sdk_check.header_declarations(Fake(), "ida_kernwin.jumpto"))
        # a name that carries no marker is not a declaration this reader reads
        self.assertEqual([], sdk_check.header_declarations(Fake(), "ida_kernwin.not_marked"))

    def test_a_call_fits_when_some_declaration_accepts_it(self):
        declarations = [(3, 2, False, 1), (4, 4, False, 2)]
        self.assertEqual((True, None), sdk_check.header_fits(declarations, 3))
        self.assertEqual((True, None), sdk_check.header_fits(declarations, 4))
        self.assertEqual((True, None), sdk_check.header_fits([(5, 3, True, 1)], 9))
        self.assertEqual((False, "too many positional: 5 > 4"),
                         sdk_check.header_fits(declarations, 5))
        self.assertEqual((False, "missing argument: 1 < 2"),
                         sdk_check.header_fits(declarations, 1))

    HEADER = ("idaman bool ida_export create_menu(const char *name,\n"
              "                                   const char *hotkey=nullptr,\n"
              "                                   int flags=0);\n"
              "idaman bool ida_export delete_menu(int menu);\n")

    class Fake(object):
        def by_name(self, name):
            return "kernwin.hpp" if name == "kernwin.hpp" else None
        def lines(self, path):
            return TestThePrototypeInTheHeader.HEADER.split("\n")

    def call(self, key, nargs):
        node = ast.parse("f(%s)" % ", ".join(["1"] * nargs)).body[0].value
        return ("module.py", 1, key, node)

    def compare(self, sites, signatures=None, modules=("ida_kernwin",)):
        return sdk_check.compare_call_sites(self.Fake(), sites, signatures or {},
                                            set(modules), set())

    def test_a_call_is_compared_with_the_prototype_when_python_has_no_signature(self):
        counts, problems, declarations, kinds = self.compare(
            [self.call("ida_kernwin.create_menu", 3),
             self.call("ida_kernwin.create_menu", 4),
             self.call("ida_kernwin.delete_menu", 1)])
        self.assertEqual({"compared": 0, "header": 3, "local": 0, "type": 0,
                          "uncovered": 0}, counts)
        self.assertEqual([("module.py", 1, "ida_kernwin.create_menu",
                           "header: too many positional: 4 > 3")], problems)
        self.assertEqual("header", kinds["ida_kernwin.create_menu"])
        # three parameters, one of them required: `name`
        self.assertEqual([(3, 1, False, 1)], declarations["ida_kernwin.create_menu"])

    def test_a_call_with_one_argument_too_few_is_a_problem_too(self):
        _counts, problems, _declarations, _kinds = self.compare(
            [self.call("ida_kernwin.delete_menu", 0)])
        self.assertEqual([("module.py", 1, "ida_kernwin.delete_menu",
                           "header: missing argument: 0 < 1")], problems)

    def test_the_python_signature_wins_when_there_is_one(self):
        counts, problems, declarations, kinds = self.compare(
            [self.call("ida_kernwin.create_menu", 3)],
            {"ida_kernwin.create_menu": (["a", "b", "c"], 3, False)})
        self.assertEqual(1, counts["compared"])
        self.assertEqual([], problems)
        self.assertEqual({}, declarations)
        self.assertEqual("compared", kinds["ida_kernwin.create_menu"])

    def test_a_name_no_prototype_declares_stays_uncovered(self):
        counts, problems, declarations, kinds = self.compare(
            [self.call("ida_kernwin.no_such_function", 1)])
        self.assertEqual(1, counts["uncovered"])
        self.assertEqual([], problems)
        self.assertEqual({}, declarations)
        self.assertEqual("uncovered", kinds["ida_kernwin.no_such_function"])

    def test_a_module_without_a_header_is_not_read(self):
        class Fake(object):
            def by_name(self, name):
                return None
            def lines(self, path):
                return None
        self.assertIsNone(sdk_check.header_path(Fake(), "idc"))
        self.assertEqual([], sdk_check.header_declarations(Fake(), "idc.create_struct"))


class TestThePythonFilesThatCannotBeRead(unittest.TestCase):
    """`harvest_signatures`: a template is not a syntax error (§4.35).

    `python/idaapi.py` starts with `${IMPORTS}` and did not parse, so its
    signatures were dropped without a word.
    """

    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root)
        base = os.path.join(self.root, "plugins", "idapython")
        for name in ("apidoc", "python", "pywraps"):
            os.makedirs(os.path.join(base, name))
        with open(os.path.join(base, "python", "idaapi.py"), "w", encoding="utf-8") as handle:
            handle.write("import sys\n${IMPORTS}\n\n"
                         "class idaapi_Cvar(object):\n"
                         "    def __getattr__(self, name, flag=0):\n        pass\n")
        with open(os.path.join(base, "python", "broken.py"), "w", encoding="utf-8") as handle:
            handle.write("def f(\n")
        self.sdk = sdk_check.Sdk(self.root)

    def test_a_template_placeholder_is_not_a_syntax_error(self):
        signatures = sdk_check.harvest_signatures(self.sdk)
        self.assertIn("idaapi.idaapi_Cvar.__getattr__", signatures)
        self.assertEqual((["name", "flag"], 1, False),
                         signatures["idaapi.idaapi_Cvar.__getattr__"])

    def test_a_file_that_still_will_not_parse_is_reported(self):
        unparsed = []
        sdk_check.harvest_signatures(self.sdk, unparsed)
        self.assertEqual([("python/broken.py", 1)], unparsed)


class TestTheSameFunctionUnderAnotherName(unittest.TestCase):
    """`near_miss`: `ida_bytes.is_code` is documented as `idc.is_code` (§4.37).

    `signatures` called the 63 unresolved keys "documented only for another
    module or class", and 33 of them were `__init__` matching `qfile_t.__init__`.
    A short name is not evidence; the owner and the first parameter are.
    """

    SIGNATURES = {
        "idc.is_code": (["f"], 1, False),
        "idc.prev_head": (["ea", "minea"], 1, False),
        "idc.set_func_cmt": (["ea", "cmt", "repeatable"], 3, False),
        "idc.jumpto": (["ea"], 1, False),
        "ida_typeinf.is_struct": ([], 0, False),
        "ida_typeinf.get_named_type": (["til", "name", "ntf_flags"], 3, False),
        "idc.create_struct": (["ea", "size", "strname"], 3, False),
    }

    def miss(self, key, names):
        return sdk_check.near_miss(key, names, self.SIGNATURES)

    def test_a_legacy_module_documents_the_same_function(self):
        self.assertEqual("idc.is_code", self.miss("ida_bytes.is_code", ["f"]))

    def test_a_second_parameter_does_not_stop_the_match(self):
        self.assertEqual("idc.prev_head", self.miss("ida_bytes.prev_head",
                                                    ["ea", "minea"]))

    def test_a_different_first_parameter_is_not_the_same_function(self):
        """`set_func_cmt(f, cmt, rptble)` takes a pointer, `idc`'s an address."""
        self.assertIsNone(self.miss("ida_funcs.set_func_cmt", ["f", "cmt", "rptble"]))

    def test_a_method_is_not_a_module_level_function(self):
        """`tinfo_t.get_named_type(til, ...)` and `get_named_type(til, ...)` are two."""
        self.assertIsNone(self.miss("ida_typeinf.tinfo_t.get_named_type",
                                    ["til", "name", "btf_flags"]))

    def test_a_name_with_no_parameters_is_no_evidence(self):
        self.assertIsNone(self.miss("ida_bytes.jumpto", []))

    def test_the_third_parameter_may_have_another_name(self):
        """`tid` against `strname`: the wrapper resolves a name to a tid."""
        self.assertEqual("idc.create_struct",
                         self.miss("ida_bytes.create_struct",
                                   ["ea", "size", "tid", "force"]))

    def test_two_candidates_are_not_a_match(self):
        signatures = dict(self.SIGNATURES, **{"py_bytes.is_code": (["f"], 1, False)})
        self.assertIsNone(sdk_check.near_miss("ida_bytes.is_code", ["f"], signatures))


class TestTheSignatureUnderTheLegacyName(unittest.TestCase):
    """`check_signatures`: a near miss is *compared*, not just reported (§4.37).

    Only the comparison can say that `ida_name.demangle_name` needs one
    argument fewer than the function `idc.demangle_name` wraps.
    """

    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root)
        base = os.path.join(self.root, "plugins", "idapython")
        for name in ("apidoc", "python", "pywraps"):
            os.makedirs(os.path.join(base, name))
        open(os.path.join(base, "api_contents.brief"), "w", encoding="utf-8").close()
        with open(os.path.join(base, "python", "idc.py"), "w", encoding="utf-8") as handle:
            handle.write("def get_name(ea, gtn_flags):\n    pass\n")

    def test_the_permissive_get_name_is_a_failure(self):
        """The model's `gtn_flags=0` against a mask that has to be passed."""
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            status = sdk_check.check_signatures(sdk_check.Sdk(self.root))
        self.assertEqual(1, status)
        self.assertIn("model takes 1, SDK requires 2 (permissive)", buffer.getvalue())
        self.assertIn("(documented as idc.get_name)", buffer.getvalue())


class TestWhatTheModelAccepts(unittest.TestCase):
    """`signature_fits`: which direction a difference goes (§4.37).

    `ida_name.demangle_name(name, disable_mask=0)` accepted `demangle_name("?x")`
    while IDA needs the mask -- a mock more permissive than IDA is the dangerous
    direction, because the test passes and the plugin raises.
    """

    def verdict(self, names, required, sdk_names, sdk_required):
        return sdk_check.signature_fits(names, required, sdk_names, sdk_required)

    def test_the_same_signature_fits(self):
        self.assertEqual("fits", self.verdict(["ea", "name"], 2, ["ea", "name"], 2))

    def test_requiring_fewer_is_permissive(self):
        self.assertEqual("permissive",
                         self.verdict(["name", "disable_mask"], 1, ["name", "disable_mask"], 2))

    def test_requiring_more_is_stricter(self):
        self.assertEqual("stricter",
                         self.verdict(["ea", "name", "flags"], 3, ["ea", "name"], 2))

    def test_taking_fewer_parameters_is_narrow(self):
        self.assertEqual("narrow", self.verdict(["ea"], 1, ["ea", "gtn_flags"], 1))


class TestTheDeclarationIsASignatureToo(unittest.TestCase):
    """Round 216: the C++ the binding is generated from is a signature too.

    ``signatures`` used to read only the Python files of the SDK, so 207 of the
    model's callables were counted as names the SDK does not answer for -- and
    two of them were answered by the SDK all along, with a *different number of
    required arguments*: ``apply_tinfo(ea, tif, flags)`` and
    ``parse_decls(til, input, printer, hti_flags)``, whose prototypes give no
    default to the argument the model had defaulted.  A model more permissive
    than IDA is the direction that hurts: the test passes and the plugin raises.

    The stand-in below is the smallest SDK that can say so -- one header, one
    ``pywraps`` wrapper and the ``swig`` line that renames it.
    """

    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root)
        base = os.path.join(self.root, "plugins", "idapython")
        for name in ("apidoc", "python", "pywraps", "swig"):
            os.makedirs(os.path.join(base, name))
        os.makedirs(os.path.join(self.root, "include"))
        with open(os.path.join(base, "api_contents.brief"), "w", encoding="utf-8") as handle:
            handle.write("ida_demo.three\nida_demo.thing\nida_demo.plain\n")
        with open(os.path.join(self.root, "include", "demo.hpp"), "w", encoding="utf-8") as handle:
            handle.write("idaman bool ida_export three(\n"
                         "        ea_t ea,\n"
                         "        const tinfo_t &tif,\n"
                         "        uint32 flags);\n"
                         "idaman bool ida_export four(\n"
                         "        til_t *til,\n"
                         "        const char *input,\n"
                         "        printer_t *printer,\n"
                         "        int hti_flags);\n")
        with open(os.path.join(base, "pywraps", "py_demo.hpp"), "w", encoding="utf-8") as handle:
            handle.write("PyObject *py_demo_thing(const char *name, int flags=0)\n"
                         "{\n  Py_RETURN_NONE;\n}\n")
        with open(os.path.join(base, "swig", "demo.i"), "w", encoding="utf-8") as handle:
            handle.write("%ignore thing;\n%rename (thing) py_demo_thing;\n")
        self.sdk = sdk_check.Sdk(self.root)
        self.mock_root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.mock_root)
        self.mock = os.path.join(self.mock_root, "ida_demo.py")
        self.saved = sdk_check.mock_sources
        sdk_check.mock_sources = lambda: [self.mock]
        self.addCleanup(setattr, sdk_check, "mock_sources", self.saved)

    def run_check(self, text):
        with open(self.mock, "w", encoding="utf-8") as handle:
            handle.write(text)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            status = sdk_check.check_signatures(self.sdk, verbose=False)
        return status, out.getvalue()

    def test_a_model_that_takes_fewer_arguments_than_the_header_requires(self):
        """The `apply_tinfo()` shape: a default the prototype does not have."""
        status, out = self.run_check("def three(ea, tif, flags=0):\n    return ea\n")
        self.assertEqual(1, status)
        self.assertIn("ida_demo.three", out)
        self.assertIn("the model requires 2, the SDK requires 3", out)
        self.assertIn("1 of the declared", out)

    def test_a_model_that_matches_the_declaration_is_compared_and_silent(self):
        status, out = self.run_check("def three(ea, tif, flags):\n    return ea\n")
        self.assertEqual(0, status)
        self.assertIn("1 compared with the C++ declaration", out)
        self.assertIn("0 of the declared", out)

    def test_a_model_that_takes_more_than_the_prototype_accepts(self):
        status, out = self.run_check(
            "def four(til, input, printer, hti_flags, extra):\n    return til\n")
        self.assertEqual(1, status)
        self.assertIn("the model accepts 5, the SDK accepts 4", out)

    def test_a_name_a_pywraps_wrapper_renames_is_the_wrapper_s(self):
        """`validate_name()`: `%ignore`d in C++, replaced by a `pywraps` one."""
        status, out = self.run_check("def thing(name, flags=0):\n    return name\n")
        self.assertEqual(0, status)
        self.assertIn("1 of them a `pywraps/` wrapper", out)
        self.assertEqual(1, len(sdk_check.wrapper_signatures(self.sdk)))
        self.assertEqual((2, 1, False),
                         sdk_check.wrapper_signatures(self.sdk)["ida_demo.thing"])

    def test_a_wrapper_the_model_does_not_fit_is_a_finding(self):
        status, out = self.run_check("def thing(name, flags=0, extra=0):\n    return name\n")
        self.assertEqual(1, status)
        self.assertIn("the model accepts 3, the SDK accepts 2", out)

    def test_a_public_name_no_route_knows_is_unclassified(self):
        """Not in the export list, no header, no wrapper, no rule of the model's.

        Round 223: this used to print "no documented signature" and exit 0, which
        is how a lump grows.  A name the SDK does not export and no rule of the
        model owns is a name the model invented, and the check says so.
        """
        status, out = self.run_check("def invented(a):\n    return a\n")
        self.assertEqual(1, status)
        self.assertIn("1 not resolvable", out)
        self.assertIn("1 of them unclassified", out)

    def test_a_name_the_export_list_has_is_listed(self):
        """The other half of round 223: the name is the SDK's, the silence is not."""
        status, out = self.run_check("def plain(a):\n    return a\n")
        self.assertEqual(0, status)
        self.assertIn("1 the SDK exports by name", out)
        self.assertIn("0 of them unclassified", out)

    def test_a_private_name_is_the_models_own(self):
        status, out = self.run_check("def _plain(a):\n    return a\n")
        self.assertEqual(0, status)
        self.assertIn("1 the model's own", out)
        self.assertIn("1 by one of three rules", out)

    def test_a_method_is_read_from_the_class_its_key_names(self):
        """Round 217: `ida_typeinf.tinfo_t.get_size` is `class tinfo_t`'s."""
        with open(os.path.join(self.root, "include", "demo.hpp"), "a", encoding="utf-8") as handle:
            handle.write("class idaman demo_t\n{\npublic:\n"
                         "  size_t get_size() const;\n};\n")
        status, out = self.run_check(
            "class demo_t(object):\n    def get_size(self):\n        return 4\n")
        self.assertEqual(0, status)
        self.assertIn("1 compared with the C++ declaration", out)
        self.assertIn("1 a method of the class its key names", out)

    def test_a_method_the_model_does_not_fit_is_a_finding(self):
        with open(os.path.join(self.root, "include", "demo.hpp"), "a", encoding="utf-8") as handle:
            handle.write("class idaman demo_t\n{\npublic:\n"
                         "  size_t get_size() const;\n};\n")
        status, out = self.run_check(
            "class demo_t(object):\n    def get_size(self, extra):\n"
            "        return extra\n")
        self.assertEqual(1, status)
        self.assertIn("the model accepts 1, the SDK accepts 0", out)

    def test_the_direction_the_check_is_for(self):
        """`model_fits_declaration()`: every call the model takes, IDA takes."""
        fits = sdk_check.model_fits_declaration
        declaration = [(3, 3, False, 10)]              # three(a, b, c)
        self.assertEqual((True, None), fits(3, 3, declaration))
        self.assertEqual((True, None), fits(2, 3, [(3, 2, False, 10)]))
        self.assertIn("requires 2, the SDK requires 3", fits(2, 3, declaration)[1])
        self.assertIn("accepts 4, the SDK accepts 3", fits(3, 4, declaration)[1])
        self.assertEqual((True, None), fits(1, 5, [(3, 1, True, 10)]))   # *args



class TestWhereAClassBodyEnds(unittest.TestCase):
    """Round 217: two ways `header_class_at()` read the wrong bytes.

    A forward declaration followed by a comment (``class tinfo_t;   // type
    info object``, typeinf.hpp:109) was taken for the class, and the body of a
    class with a nested one was cut at the *first* ``^};`` -- so ``tinfo_t``
    had 53 members, no ``get_size()``, and ``class_declarations()`` (round 207)
    read the same stump.  The stand-in below is one header with both shapes.
    """

    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root)
        os.makedirs(os.path.join(self.root, "include"))
        with open(os.path.join(self.root, "include", "demo.hpp"), "w", encoding="utf-8") as handle:
            handle.write("class demo_t;            // the demo class\n"
                         "\n"
                         "class idaman demo_t\n"
                         "{\n"
                         "public:\n"
                         "  struct inner_t\n"
                         "  {\n"
                         "    int value;\n"
                         "  };\n"
                         "  bool open(const char *path) const\n"
                         "  {\n"
                         "    return path != NULL;\n"
                         "  }\n"
                         "  size_t get_size() const;\n"
                         "};\n")
        self.sdk = sdk_check.Sdk(self.root)

    def test_a_forward_declaration_with_a_comment_is_not_the_class(self):
        place = sdk_check.header_class_at(self.sdk, "demo_t")
        self.assertIsNotNone(place)
        self.assertEqual(3, place[1])          # the real declaration's line
        self.assertIn("get_size", place[2])

    def test_a_nested_class_does_not_end_the_body(self):
        declarations = sdk_check.class_declarations(self.sdk, "demo_t")
        self.assertIn("get_size", declarations)
        self.assertEqual((0, 0, False), declarations["get_size"][0][:3])
        self.assertIn("open", declarations)
        self.assertEqual((1, 1, False), declarations["open"][0][:3])

    def test_the_members_of_the_class_are_read_whole(self):
        members = sdk_check.header_members(self.sdk, "demo_t")
        self.assertLessEqual({"open", "get_size", "value"}, members)


class TestWhereANameComesFrom(unittest.TestCase):
    """`name_route`: the export list, a header, or the module's Python source (§4.36).

    `calls` tested the export list only, and only for `ida_*` modules -- so
    every `idc.` call passed without being looked at, because `idc` has no
    entry in `api_contents.brief` at all.
    """

    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root)
        base = os.path.join(self.root, "plugins", "idapython")
        for name in ("apidoc", "python", "pywraps"):
            os.makedirs(os.path.join(base, name))
        os.makedirs(os.path.join(self.root, "include"))
        with open(os.path.join(base, "api_contents.brief"), "w", encoding="utf-8") as handle:
            handle.write("ida_bytes.get_32bit\nida_bytes.get_qword\n")
        with open(os.path.join(self.root, "include", "bytes.hpp"), "w", encoding="utf-8") as handle:
            handle.write("ida_export flags_t ida_export get_flags(ea_t ea);\n")
        with open(os.path.join(base, "python", "idc.py"), "w", encoding="utf-8") as handle:
            handle.write("def add_struc(index, name, is_union=0):\n    pass\n\n\n"
                         "jumpto = ida_kernwin.jumpto\n")
        self.sdk = sdk_check.Sdk(self.root)

    def test_the_export_list_answers_first(self):
        self.assertEqual("export", sdk_check.name_route(self.sdk, "ida_bytes.get_32bit"))

    def test_the_header_answers_for_a_name_the_brief_omits(self):
        self.assertEqual("header", sdk_check.name_route(self.sdk, "ida_bytes.get_flags"))

    def test_the_python_source_answers_for_the_idc_module(self):
        self.assertEqual("python", sdk_check.name_route(self.sdk, "idc.add_struc"))

    def test_an_alias_is_a_name_the_module_binds(self):
        self.assertIn("jumpto", sdk_check.python_names(self.sdk, "idc"))

    def test_a_name_the_sdk_nowhere_has_is_nowhere(self):
        self.assertIsNone(sdk_check.name_route(self.sdk, "ida_idaapi.get_kernel_version"))


class TestTheModelDoesNotInventAPI(unittest.TestCase):
    """The one name the model had that IDAPython does not (§4.36).

    `ida_idaapi.get_kernel_version` was in the mock, and in 9.5 the function is
    `ida_kernwin.get_kernel_version()` -- the plugin calls that one, and the
    mock had both.
    """

    def setUp(self):
        self.root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    def module(self, name):
        path = os.path.join(self.root, "tests", "mock_ida", name + ".py")
        with open(path, encoding="utf-8") as handle:
            return ast.parse(handle.read())

    def functions(self, tree):
        return {node.name for node in tree.body if isinstance(node, ast.FunctionDef)}

    def test_demangle_name_needs_the_mask_ida_needs(self):
        """`idc.demangle_name` passes both positionally (python/idc.py:1684)."""
        path = os.path.join(self.root, "tests", "mock_ida", "ida_name.py")
        with open(path, encoding="utf-8") as handle:
            tree = ast.parse(handle.read())
        for node in tree.body:
            if isinstance(node, ast.FunctionDef) and node.name == "demangle_name":
                args = node.args
                break
        else:
            self.fail("no demangle_name in the mock")
        self.assertEqual(["name", "disable_mask"],
                         [a.arg for a in args.args[:len(args.args) - len(args.defaults)]])

    def test_get_name_accepts_the_flags_ida_accepts(self):
        path = os.path.join(self.root, "tests", "mock_ida", "ida_name.py")
        with open(path, encoding="utf-8") as handle:
            tree = ast.parse(handle.read())
        for node in tree.body:
            if isinstance(node, ast.FunctionDef) and node.name == "get_name":
                break
        else:
            self.fail("no get_name in the mock")
        self.assertEqual(["ea", "gtn_flags"], [a.arg for a in node.args.args])

    def test_the_kernel_version_is_where_ida_has_it(self):
        self.assertIn("get_kernel_version",
                      self.functions(self.module("ida_kernwin")))
        self.assertNotIn("get_kernel_version",
                         self.functions(self.module("ida_idaapi")))


class TestTheWordsInQuotationMarks(unittest.TestCase):
    """`quoted_phrases`/`normalise`/`table_cells`: is the quotation the SDK's (§4.34)?

    About half the citations in the documentation come with the header's
    sentence that settles the question.  A quotation is the one kind of citation
    a machine can check, and the check found five places where the words were
    this file's own -- a reader could not tell them apart.
    """

    def test_a_quotation_is_broken_at_an_ellipsis(self):
        line = "x \"Replace invalid characters silently ... will be replaced by '_'\" y"
        self.assertEqual([(2, ["replace invalid characters silently",
                               "will be replaced by '_'"])],
                         sdk_check.quoted_phrases(line))

    def test_emphasis_backticks_and_comment_markers_are_not_part_of_it(self):
        self.assertEqual("return the index of the found member or -1",
                         sdk_check.normalise("/// \\return **the index** of the `found` member or -1"))
        self.assertEqual("by '_'", sdk_check.normalise("///< by \'_\'"))

    def test_a_docstring_quote_is_not_a_quotation(self):
        """Three quotes in a row open a docstring; they are not two quotations."""
        self.assertEqual([], sdk_check.quoted_phrases(
            'x = """``name.hpp:56-86`` -- the SN_* bits, and the maximum length."""'))

    def test_code_in_quotes_is_not_a_quotation(self):
        for line in ('x "get_func_start()" y', 'x "idc.add_struc(-1, name, False)" y',
                     'x "FUNC_TAIL 0x8000" y'):
            self.assertEqual([], sdk_check.quoted_phrases(line), line)

    def test_a_two_word_quotation_is_not_checked(self):
        self.assertEqual([], sdk_check.quoted_phrases('x "the end" y'))

    def test_a_table_row_is_split_into_its_cells(self):
        cells = sdk_check.table_cells("| a | b \\| c | d |")
        self.assertEqual(["a", "b \\| c", "d"],
                         ["| a | b \\| c | d |"[start:stop].strip() for start, stop in cells])
        self.assertEqual([(0, 3)], sdk_check.table_cells("abc"))

    def test_a_quotation_is_checked_against_its_own_cell(self):
        cells = sdk_check.table_cells("| q | cite | other |")
        inside = sdk_check.same_cell(cells, 2, 2)
        outside = sdk_check.same_cell(cells, 2, 15)
        self.assertTrue(inside)
        self.assertFalse(outside)


class TestTheAnswersNobodyReads(unittest.TestCase):
    """``answers``: a call that throws away what the header documents it returns.

    Round 203 asked the question the documentation states but nothing counted:
    every answer of a call whose header documents a return value must be read,
    or the decision to drop it must be written down with its reason.  The check
    holds the list in both directions -- a discard with no entry fails, and an
    entry whose call has started reading its answer fails too -- so a future
    call cannot quietly join the second category.
    """

    HEADER = ("/// Do a thing.\n"
              "/// \\param ea  the address\n"
              "/// \\return success\n"
              "inline bool do_thing(ea_t ea) { return true; }\n"
              "\n"
              "/// Say something.\n"
              "/// \\return number of bytes written\n"
              "inline int say(ea_t ea) { return 0; }\n"
              "\n"
              "/// Do nothing much.\n"
              "/// \\return void\n"
              "inline void quiet(ea_t ea) { }\n")

    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.include = os.path.join(self.root, "include")
        os.makedirs(self.include)
        with open(os.path.join(self.include, "kernwin.hpp"), "w", encoding="utf-8") as handle:
            handle.write(self.HEADER)
        self.sdk = sdk_check.Sdk(self.root)
        self.source_root = tempfile.mkdtemp()
        self.source = os.path.join(self.source_root, "plugin.py")
        self.saved_sources = sdk_check.plugin_sources
        sdk_check.plugin_sources = lambda: [self.source]
        self.saved_unread = dict(sdk_check.UNREAD)
        sdk_check.UNREAD.clear()          # the table belongs to the real tree
        self.saved_local = dict(sdk_check.UNREAD_LOCAL)
        sdk_check.UNREAD_LOCAL.clear()
        self.saved_package = sdk_check.PACKAGE_DIR
        sdk_check.PACKAGE_DIR = self.source_root
        self.saved_method = dict(sdk_check.UNREAD_METHOD)
        sdk_check.UNREAD_METHOD.clear()
        self.saved_modules = sdk_check.shipped_modules
        sdk_check.shipped_modules = lambda sdk: {"ida_kernwin"}

    def tearDown(self):
        sdk_check.plugin_sources = self.saved_sources
        sdk_check.UNREAD.clear()
        sdk_check.UNREAD.update(self.saved_unread)
        sdk_check.UNREAD_LOCAL.clear()
        sdk_check.UNREAD_LOCAL.update(self.saved_local)
        sdk_check.PACKAGE_DIR = self.saved_package
        sdk_check.UNREAD_METHOD.clear()
        sdk_check.UNREAD_METHOD.update(self.saved_method)
        sdk_check.shipped_modules = self.saved_modules
        shutil.rmtree(self.root)
        shutil.rmtree(self.source_root)

    def run_check(self, text):
        with open(self.source, "w", encoding="utf-8") as handle:
            handle.write(textwrap.dedent(text))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            status = sdk_check.check_answers(self.sdk)
        return status, out.getvalue()

    def test_a_read_answer_is_not_the_check_s_business(self):
        status, out = self.run_check(
            "import ida_kernwin\n"
            "ok = ida_kernwin.do_thing(1)\n")
        self.assertEqual(0, status)
        self.assertIn("0 dropped answers", out)

    def test_a_dropped_answer_with_no_reason_fails_and_names_the_call(self):
        status, out = self.run_check(
            "import ida_kernwin\n"
            "ida_kernwin.do_thing(1)\n")
        self.assertEqual(1, status)
        self.assertIn("keeps nothing", out)
        self.assertIn("do_thing", out)

    def test_a_dropped_answer_with_a_reason_passes(self):
        sdk_check.UNREAD["ida_kernwin.do_thing"] = "the effect is the answer"
        status, out = self.run_check(
            "import ida_kernwin\n"
            "ida_kernwin.do_thing(1)\n")
        self.assertEqual(0, status)
        self.assertIn("1 of the 1 keys have a reason, 0 do not", out)

    def test_an_entry_whose_call_reads_its_answer_now_is_stale(self):
        """The other direction: the table may not outlive the reason."""
        sdk_check.UNREAD["ida_kernwin.do_thing"] = "the effect is the answer"
        status, out = self.run_check(
            "import ida_kernwin\n"
            "ok = ida_kernwin.do_thing(1)\n")
        self.assertEqual(1, status)
        self.assertIn("any more", out)

    def test_a_void_return_is_not_an_answer(self):
        status, out = self.run_check(
            "import ida_kernwin\n"
            "ida_kernwin.quiet(1)\n")
        self.assertEqual(0, status)
        self.assertIn("0 dropped answers", out)

    def test_the_only_call_the_documentation_explains_is_a_channel(self):
        """``msg()`` returns the number of bytes it printed -- not a promise."""
        sdk_check.UNREAD["ida_kernwin.say"] = "a channel, not an answer"
        status, out = self.run_check(
            "import ida_kernwin\n"
            "ida_kernwin.say(1)\n")
        self.assertEqual(0, status)
        self.assertIn("1 dropped answers of IDA's over 1 calls", out)

    def test_a_package_call_that_returns_a_value_is_a_discard_too(self):
        """The rule is not IDA's alone: `ida_compat` and `pci_report` answer too."""
        with open(os.path.join(self.source_root, "helper.py"), "w", encoding="utf-8") as handle:
            handle.write("def helper(ea):\n"
                         "    \"\"\"Answer a bool.\"\"\"\n"
                         "    return True\n"
                         "\n"
                         "def quiet(ea):\n"
                         "    return None\n")
        status, out = self.run_check(
            "import pyclassinformer.helper as helper\n"
            "helper.helper(1)\n"
            "helper.quiet(1)\n")
        self.assertEqual(1, status)
        self.assertIn("helper.helper", out)
        self.assertNotIn("helper.quiet", out)     # no value is no answer

    def test_a_package_answer_with_a_reason_passes(self):
        with open(os.path.join(self.source_root, "helper.py"), "w", encoding="utf-8") as handle:
            handle.write("def helper(ea):\n"
                         "    return True\n")
        sdk_check.UNREAD_LOCAL["helper.helper"] = "the sentence is inside"
        status, out = self.run_check(
            "import pyclassinformer.helper as helper\n"
            "helper.helper(1)\n")
        self.assertEqual(0, status)
        self.assertIn("1 of the package's own over 1", out)

    def test_a_method_of_the_class_is_read_too(self):
        """The third shape of call: `self.helper()`, resolved in its own class."""
        sdk_check.UNREAD_METHOD.pop("Holder.helper", None)
        self.addCleanup(sdk_check.UNREAD_METHOD.pop, "Holder.helper", None)
        status, out = self.run_check(
            "class Holder(object):\n"
            "    def helper(self):\n"
            "        return 1\n"
            "    def run(self):\n"
            "        self.helper()\n")
        self.assertEqual(1, status)
        self.assertIn("Holder.helper", out)

    def test_a_method_with_a_reason_passes(self):
        sdk_check.UNREAD_METHOD["Holder.helper"] = "the sentence is inside"
        self.addCleanup(sdk_check.UNREAD_METHOD.pop, "Holder.helper", None)
        status, out = self.run_check(
            "class Holder(object):\n"
            "    def helper(self):\n"
            "        return 1\n"
            "    def run(self):\n"
            "        self.helper()\n")
        self.assertEqual(0, status)
        self.assertIn("1 of its methods over 1", out)

    def test_a_method_this_class_does_not_define_is_not_its_answer(self):
        """`self.Refresh()` is `Choose`'s, and `self.hook()` another module's."""
        status, out = self.run_check(
            "class Holder(object):\n"
            "    def run(self):\n"
            "        self.Refresh()\n"
            "        self.hook()\n")
        self.assertEqual(0, status)
        self.assertIn("0 of its methods", out)

    def test_an_import_inside_a_block_is_read_too(self):
        """`method_classifier` imports two modules under `if tree_categorize:`."""
        with open(os.path.join(self.source_root, "helper.py"), "w", encoding="utf-8") as handle:
            handle.write("def helper(ea):\n"
                         "    return 1\n")
        status, out = self.run_check(
            "if True:\n"
            "    import pyclassinformer.helper as helper\n"
            "helper.helper(1)\n")
        self.assertEqual(1, status)
        self.assertIn("helper.helper", out)

    def test_a_call_that_is_not_the_statement_keeps_its_answer(self):
        """``items.append(obj.make())`` reads the answer into the list."""
        status, out = self.run_check(
            "import ida_kernwin\n"
            "items = []\n"
            "items.append(ida_kernwin.do_thing(1))\n")
        self.assertEqual(0, status)
        self.assertIn("0 dropped answers", out)


class TestTheClassesTheKernelCallsInto(unittest.TestCase):
    """``overrides``: the classes the plugin derives from IDA's own.

    Until round 206 every check looked at what the plugin *calls*.  The other
    half of the interface is the one IDA calls into, and a name there that the
    SDK's class does not have is a method nothing calls -- silent at import and
    silent at run time.  The fixture is a class of the SDK's with one virtual,
    one pure virtual and one data member, so each rule of the check has
    something to stand on.
    """

    HEADER = ("struct idaapi widget_t\n"
              "{\n"
              "  int flags;                     ///< internal\n"
              "  virtual bool draw(int what) = 0;\n"
              "  virtual int paint() { return 0; }\n"
              "};\n"
              "\n"
              "class plugin_t\n"
              "{\n"
              "public:\n"
              "  int version;\n"
              "  int flags;\n"
              "  plugmod_t *(idaapi *init)(void);\n"
              "  const char *comment;\n"
              "  const char *wanted_name;\n"
              "};\n")

    #: the export list of the fixture: what the class has, qualified
    BRIEF = ("ida_kernwin.widget_t\n"
             "ida_kernwin.widget_t.draw\n"
             "ida_kernwin.widget_t.paint\n"
             "ida_kernwin.widget_t.flags\n"
             "ida_idaapi.plugin_t\n"
             "ida_idaapi.plugin_t.run\n")

    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.include = os.path.join(self.root, "include")
        os.makedirs(self.include)
        with open(os.path.join(self.include, "kernwin.hpp"), "w", encoding="utf-8") as handle:
            handle.write(self.HEADER)
        idapython = os.path.join(self.root, "plugins", "idapython")
        os.makedirs(idapython)
        with open(os.path.join(idapython, "api_contents.brief"), "w", encoding="utf-8") as handle:
            handle.write(self.BRIEF)
        self.sdk = sdk_check.Sdk(self.root)
        self.source_root = tempfile.mkdtemp()
        self.source = os.path.join(self.source_root, "plugin.py")
        self.saved_sources = sdk_check.plugin_sources
        sdk_check.plugin_sources = lambda: [self.source]
        self.saved_own = dict(sdk_check.OWN)
        sdk_check.OWN.clear()             # the table belongs to the real tree

    def tearDown(self):
        sdk_check.plugin_sources = self.saved_sources
        sdk_check.OWN.clear()
        sdk_check.OWN.update(self.saved_own)
        shutil.rmtree(self.root)
        shutil.rmtree(self.source_root)

    def run_check(self, text):
        with open(self.source, "w", encoding="utf-8") as handle:
            handle.write(textwrap.dedent(text))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            status = sdk_check.check_overrides(self.sdk)
        return status, out.getvalue()

    def test_a_method_the_base_has_is_an_override(self):
        status, out = self.run_check(
            "import ida_kernwin\n"
            "class mine(ida_kernwin.widget_t):\n"
            "    def draw(self, what):\n"
            "        return True\n"
            "    def paint(self):\n"
            "        return 1\n")
        self.assertEqual(0, status)
        self.assertIn("2 of their 2 methods are the base's", out)
        self.assertIn("1 pure virtuals of 1 C++ bases, 0 not implemented", out)

    def test_a_method_the_base_does_not_have_has_to_be_named_somewhere(self):
        status, out = self.run_check(
            "import ida_kernwin\n"
            "class mine(ida_kernwin.widget_t):\n"
            "    def draw(self, what):\n"
            "        return self.helper(what)\n"
            "    def helper(self, what):\n"
            "        return True\n")
        self.assertEqual(0, status)
        self.assertIn("1 named elsewhere", out)

    def test_a_helper_nothing_calls_fails(self):
        status, out = self.run_check(
            "import ida_kernwin\n"
            "class mine(ida_kernwin.widget_t):\n"
            "    def draw(self, what):\n"
            "        return True\n"
            "    def helper(self, what):\n"
            "        return True\n")
        self.assertEqual(1, status)
        self.assertIn("mine.helper", out)
        self.assertIn("nothing in the package names it", out)

    def test_a_name_that_only_differs_by_case_fails(self):
        """`Draw` is not `draw`: IDA calls the name it knows, and never this."""
        status, out = self.run_check(
            "import ida_kernwin\n"
            "class mine(ida_kernwin.widget_t):\n"
            "    def draw(self, what):\n"
            "        return True\n"
            "    def Draw(self, what):\n"
            "        return True\n")
        self.assertEqual(1, status)
        self.assertIn("only the case differs", out)
        self.assertIn("1 names that differ only by case", out)

    def test_a_pure_virtual_that_is_not_implemented_fails(self):
        status, out = self.run_check(
            "import ida_kernwin\n"
            "class mine(ida_kernwin.widget_t):\n"
            "    def paint(self):\n"
            "        return 1\n")
        self.assertEqual(1, status)
        self.assertIn("pure virtual `draw()`", out)

    def test_a_protocol_method_is_named_by_the_interpreter(self):
        status, out = self.run_check(
            "import ida_kernwin\n"
            "class mine(ida_kernwin.widget_t):\n"
            "    def draw(self, what):\n"
            "        return True\n"
            "    def __del__(self):\n"
            "        pass\n")
        self.assertEqual(0, status)
        self.assertIn("1 a protocol", out)

    def test_an_own_name_with_a_reason_passes_and_a_stale_one_fails(self):
        sdk_check.OWN["mine.helper"] = "called by a script outside this tree"
        status, out = self.run_check(
            "import ida_kernwin\n"
            "class mine(ida_kernwin.widget_t):\n"
            "    def draw(self, what):\n"
            "        return True\n"
            "    def helper(self, what):\n"
            "        return True\n")
        self.assertEqual(0, status)
        self.assertIn("1 on the list", out)

    def test_a_reason_the_package_mentions_now_is_stale(self):
        sdk_check.OWN["mine.helper"] = "called by a script outside this tree"
        status, out = self.run_check(
            "import ida_kernwin\n"
            "class mine(ida_kernwin.widget_t):\n"
            "    def draw(self, what):\n"
            "        return self.helper(what)\n"
            "    def helper(self, what):\n"
            "        return True\n")
        self.assertEqual(1, status)
        self.assertIn("mentions it now", out)

    def test_a_reason_for_a_method_no_class_defines_is_stale(self):
        sdk_check.OWN["mine.gone"] = "a method of an older round"
        status, out = self.run_check(
            "import ida_kernwin\n"
            "class mine(ida_kernwin.widget_t):\n"
            "    def draw(self, what):\n"
            "        return True\n")
        self.assertEqual(1, status)
        self.assertIn("no class of the plugin defines it", out)

    def test_the_fields_the_kernel_reads_are_the_header_s(self):
        """`plugin_t.init` is a function pointer, not a Python method."""
        status, out = self.run_check(
            "import ida_idaapi\n"
            "class mine(ida_idaapi.plugin_t):\n"
            "    wanted_name = 'x'\n"
            "    comment = 'y'\n"
            "    def init(self):\n"
            "        return None\n")
        self.assertEqual(0, status)
        self.assertIn("1 of their 1 methods are the base's", out)
        self.assertIn("2 of them fields the kernel reads", out)

    def test_a_field_with_a_typo_is_an_own_name_and_fails(self):
        status, out = self.run_check(
            "import ida_idaapi\n"
            "class mine(ida_idaapi.plugin_t):\n"
            "    wanted_nam = 'x'\n")
        self.assertEqual(1, status)
        self.assertIn("mine.wanted_nam", out)

    def test_a_base_through_the_alias_is_the_base(self):
        """`g_obj = ida_idaapi.plugmod_t` and then `class t(g_obj)`."""
        status, out = self.run_check(
            "import ida_idaapi\n"
            "g_obj = ida_idaapi.plugin_t\n"
            "class mine(g_obj):\n"
            "    wanted_name = 'x'\n")
        self.assertEqual(0, status)
        self.assertIn("1 classes derive from an IDA class", out)

    def test_a_class_that_is_not_ida_s_is_not_the_check_s_business(self):
        status, out = self.run_check(
            "class plain(object):\n"
            "    def anything(self):\n"
            "        return 1\n")
        self.assertEqual(0, status)
        self.assertIn("0 classes derive from an IDA class", out)


class TestTheShapeOfACallback(unittest.TestCase):
    """``overrides``' second half: the number of arguments IDA hands a callback.

    Round 206 compared the classes the kernel calls into by *name*; a name is
    half of a callback, and the other half is its shape -- IDA passes what the
    declaration says, and a method that wants one argument more raises a
    ``TypeError`` inside IDA's own loop.  Three sources can say what the shape
    is, and the fixture has one of each: a Python stub, a C++ declaration, and
    an example.
    """

    HEADER = ("struct idaapi widget_t\n"
              "{\n"
              "  virtual bool draw(int what) = 0;\n"
              "};\n"
              "\n"
              "struct plain_t\n"
              "{\n"
              "  virtual bool act(int x) = 0;\n"
              "  virtual int rest() { return 0; }\n"
              "};\n")

    BRIEF = ("ida_kernwin.widget_t\n"
             "ida_kernwin.widget_t.draw\n"
             "ida_kernwin.plain_t\n"
             "ida_kernwin.plain_t.act\n"
             "ida_kernwin.plain_t.rest\n"
             "ida_kernwin.hook_t\n"
             "ida_kernwin.hook_t.ready\n")

    STUB = ("class widget_t(object):\n"
            "    def draw(self, what):\n"
            "        pass\n")

    EXAMPLE = ("import ida_kernwin\n"
               "class hooks_t(ida_kernwin.hook_t):\n"
               "    def ready(self):\n"
               "        pass\n")

    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.include = os.path.join(self.root, "include")
        os.makedirs(self.include)
        with open(os.path.join(self.include, "kernwin.hpp"), "w", encoding="utf-8") as handle:
            handle.write(self.HEADER)
        idapython = os.path.join(self.root, "plugins", "idapython")
        os.makedirs(os.path.join(idapython, "pywraps"))
        os.makedirs(os.path.join(idapython, "examples"))
        with open(os.path.join(idapython, "api_contents.brief"), "w", encoding="utf-8") as handle:
            handle.write(self.BRIEF)
        with open(os.path.join(idapython, "pywraps", "py_kernwin_widget.py"),
                  "w", encoding="utf-8") as handle:
            handle.write(self.STUB)
        with open(os.path.join(idapython, "examples", "hooks.py"), "w", encoding="utf-8") as handle:
            handle.write(self.EXAMPLE)
        self.sdk = sdk_check.Sdk(self.root)
        self.source_root = tempfile.mkdtemp()
        self.source = os.path.join(self.source_root, "plugin.py")
        self.saved_sources = sdk_check.plugin_sources
        sdk_check.plugin_sources = lambda: [self.source]
        self.saved_own = dict(sdk_check.OWN)
        sdk_check.OWN.clear()

    def tearDown(self):
        sdk_check.plugin_sources = self.saved_sources
        sdk_check.OWN.clear()
        sdk_check.OWN.update(self.saved_own)
        shutil.rmtree(self.root)
        shutil.rmtree(self.source_root)

    def run_check(self, text):
        with open(self.source, "w", encoding="utf-8") as handle:
            handle.write(textwrap.dedent(text))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            status = sdk_check.check_overrides(self.sdk)
        return status, out.getvalue()

    def test_the_python_stub_is_the_first_shape_read(self):
        self.assertEqual((1, 1), sdk_check.callback_shape(
            self.sdk, sdk_check.harvest_signatures(self.sdk),
            "widget_t", "draw")[0])

    def test_a_callback_that_takes_the_argument_fits(self):
        status, out = self.run_check(
            "import ida_kernwin\n"
            "class mine(ida_kernwin.widget_t):\n"
            "    def draw(self, what):\n"
            "        return True\n")
        self.assertEqual(0, status)
        self.assertIn("1 a Python signature", out)

    def test_a_callback_that_wants_a_default_the_sdk_does_not_have_is_too_narrow(self):
        """``draw(self)`` cannot be handed the ``what`` IDA passes."""
        status, out = self.run_check(
            "import ida_kernwin\n"
            "class mine(ida_kernwin.widget_t):\n"
            "    def draw(self):\n"
            "        return True\n")
        self.assertEqual(1, status)
        self.assertIn("narrow", out)
        self.assertIn("mine.draw", out)

    def test_a_callback_that_requires_more_than_ida_hands_it_fails(self):
        """``act(self, x)`` where the declaration has no parameter at all."""
        status, out = self.run_check(
            "import ida_kernwin\n"
            "class mine(ida_kernwin.plain_t):\n"
            "    def act(self, x, y):\n"
            "        return True\n")
        self.assertEqual(1, status)
        self.assertIn("stricter", out)

    def test_the_cpp_declaration_is_the_second_shape_read(self):
        """`plain_t` has no Python stub: the header declares it (round 207)."""
        self.assertEqual({(1, 1)},
                         {(parameters, required) for parameters, required, _v, _l
                          in sdk_check.class_declarations(self.sdk, "plain_t")["act"]})
        status, out = self.run_check(
            "import ida_kernwin\n"
            "class mine(ida_kernwin.plain_t):\n"
            "    def act(self, x):\n"
            "        return True\n"
            "    def rest(self):\n"
            "        return 0\n")
        self.assertEqual(0, status)
        self.assertIn("2 the C++ declaration", out)

    def test_the_examples_are_the_third_shape_read(self):
        """`hook_t` is declared nowhere; the SDK's own example implements it."""
        status, out = self.run_check(
            "import ida_kernwin\n"
            "class mine(ida_kernwin.hook_t):\n"
            "    def ready(self):\n"
            "        return True\n")
        self.assertEqual(0, status)
        self.assertIn("1 the SDK's own examples", out)

    def test_a_callback_accepting_more_than_ida_passes_is_harmless(self):
        """The direction is the opposite of a model *function*'s (round 207)."""
        status, out = self.run_check(
            "import ida_kernwin\n"
            "class mine(ida_kernwin.plain_t):\n"
            "    def act(self, x, extra=None):\n"
            "        return True\n"
            "    def rest(self, extra=None):\n"
            "        return 0\n")
        self.assertEqual(0, status)
        self.assertIn("0 differently shaped", out)

    def test_a_callback_no_source_describes_is_a_finding(self):
        """Nothing says what `rest` takes if the class has no declaration."""
        os.remove(os.path.join(self.include, "kernwin.hpp"))
        status, out = self.run_check(
            "import ida_kernwin\n"
            "class mine(ida_kernwin.plain_t):\n"
            "    def act(self, x):\n"
            "        return True\n")
        self.assertEqual(1, status)
        self.assertIn("declares in no place", out)

    def test_the_pywraps_classes_are_harvested(self):
        """`Choose` is a plain Python class in `pywraps/py_kernwin_choose.py`."""
        signatures = sdk_check.harvest_signatures(self.sdk)
        self.assertEqual((["what"], 1),
                         signatures["py_kernwin_widget.widget_t.draw"][:2])


class TestTheNumbersTheDocumentationQuotes(unittest.TestCase):
    """`counts` (§4.33): the doc holds the checks' own output, verbatim.

    The §1 table of `docs/ida-9.5-api-check.md` is prose and drifts -- the
    `arguments` row still said "64, in 39 functions" after round 71 made it 66.
    The block below the table is the script's output copied in, so `counts` can
    compare it and say so.
    """

    BLOCK = ("<!-- sdk_check:begin -- written by --update -->\n"
             "```text\n%s```\n"
             "<!-- sdk_check:end -->\n")

    def _write(self, text):
        handle = tempfile.NamedTemporaryFile("w", suffix=".md", delete=False)
        handle.write(text)
        handle.close()
        self.addCleanup(os.unlink, handle.name)
        return handle.name

    def _run(self, fresh, path):
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            status = sdk_check.check_counts(fresh, path=path, readme=False,
                                            pinned=False)
        return status, buffer.getvalue()

    def test_the_block_is_read_without_its_fences(self):
        path = self._write("a\n" + self.BLOCK % "calls: 1\nsurface: 2\n")
        lines, first = sdk_check.documented_counts(path)
        self.assertEqual(["calls: 1", "surface: 2"], lines)
        self.assertEqual(2, first)          # the marker is on line 2

    def test_a_file_without_the_block_has_no_counts(self):
        path = self._write("# no block here\n")
        self.assertEqual((None, 0), sdk_check.documented_counts(path))

    def test_a_stale_line_is_a_failure_and_names_the_line(self):
        path = self._write("a\n" + self.BLOCK % "calls: 1\n")
        status, output = self._run(["calls: 2"], path)
        self.assertEqual(1, status)
        self.assertIn("1 stale", output)
        self.assertIn("the doc:    calls: 1", output)
        self.assertIn("the script: calls: 2", output)

    def test_a_line_the_documentation_does_not_have_is_a_failure(self):
        path = self._write("a\n" + self.BLOCK % "calls: 1\n")
        status, output = self._run(["calls: 1", "surface: 2"], path)
        self.assertEqual(1, status)
        self.assertIn("(no such line)", output)

    def test_agreeing_lines_pass(self):
        path = self._write("a\n" + self.BLOCK % "calls: 1\n")
        status, output = self._run(["calls: 1"], path)
        self.assertEqual(0, status)
        self.assertIn("1 agree, 0 stale", output)

    def test_no_block_at_all_is_a_failure_not_a_silent_pass(self):
        path = self._write("# no block here\n")
        status, output = self._run(["calls: 1"], path)
        self.assertEqual(1, status)
        self.assertIn("has no copy", output)

    def test_updating_keeps_everything_around_the_block(self):
        path = self._write("a\n" + self.BLOCK % "calls: 1\n" + "z\n")
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            status = sdk_check.check_counts(["calls: 2", "surface: 3"], path=path,
                                            update=True)
        self.assertEqual(0, status)
        with open(path, encoding="utf-8") as handle:
            self.assertEqual("a\n" + self.BLOCK % "calls: 2\nsurface: 3\n" + "z\n",
                             handle.read())

    def _readme(self, text):
        handle = tempfile.NamedTemporaryFile("w", suffix=".md", delete=False)
        handle.write(text)
        handle.close()
        self.addCleanup(os.unlink, handle.name)
        return handle.name

    def test_the_number_in_readme_is_the_number_of_sections(self):
        """It said 34 while the file had 36 (round 76)."""
        path = self._write(self.BLOCK % "" + "1. **a**\n\n2. **b**\n\n3. **c**\n")
        readme = self._readme("and the 3 things that comparison fixed.")
        self.assertEqual(0, sdk_check.check_counts([], path=path,
                                                   readme=readme, pinned=False))

    def test_a_stale_number_in_readme_is_a_failure(self):
        path = self._write(self.BLOCK % "" + "1. **a**\n\n2. **b**\n\n3. **c**\n")
        readme = self._readme("and the 34 things that comparison fixed.")
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            status = sdk_check.check_counts([], path=path, readme=readme,
                                            pinned=False)
        self.assertEqual(1, status)
        self.assertIn("README says 34, the file has 3", buffer.getvalue())

    def test_sections_that_are_not_a_run_of_numbers_are_a_failure(self):
        path = self._write(self.BLOCK % "" + "1. **a**\n\n3. **b**\n")
        readme = self._readme("the 2 things that comparison fixed")
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            status = sdk_check.check_counts([], path=path, readme=readme,
                                            pinned=False)
        self.assertEqual(1, status)
        self.assertIn("not 1..n", buffer.getvalue())

    def test_a_marker_with_no_end_is_an_error(self):
        path = self._write("<!-- sdk_check:begin -->\n```text\ncalls: 1\n")
        with self.assertRaises(ValueError):
            sdk_check.write_documented_counts(["calls: 2"], path)


class TestTheProseColumn(unittest.TestCase):
    """The table above the block quotes the same numbers, in sentences.

    It is not the block, so `counts` compared the block and left the column
    alone -- for four rounds, until round 90 read it: the `calls` row still said
    253 call sites where the check printed 261, and the `citations` row 624
    where it printed 817.
    """

    def _write(self, text):
        handle = tempfile.NamedTemporaryFile("w", suffix=".md", delete=False)
        handle.write(text)
        handle.close()
        self.addCleanup(os.unlink, handle.name)
        return handle.name

    def _run(self, fresh, path):
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            status = sdk_check.check_prose(fresh, path)
        return status, buffer.getvalue()

    def test_a_version_is_not_a_figure(self):
        """``9.5`` and ``§4.31`` are not counts of anything."""
        self.assertEqual(["261", "61"],
                         sdk_check.prose_figures(
                             ["calls: 261 call sites, 61 compared, §4.31 "
                              "and 9.5"], "calls"))

    def test_a_row_that_quotes_every_figure_passes(self):
        path = self._write("| `calls` | every call (261 call sites), 61 compared |\n")
        status, output = self._run(["calls: 261 call sites, 61 compared"], path)
        self.assertEqual(0, status)
        self.assertIn("1 rows, 0 with a figure", output)

    def test_a_row_that_does_not_is_a_failure_and_names_the_figure(self):
        path = self._write("| `calls` | every call (261 call sites), 61 compared |\n")
        status, output = self._run(["calls: 262 call sites, 61 compared"], path)
        self.assertEqual(1, status)
        self.assertIn("the `calls` row does not quote 262", output)

    def test_a_file_without_the_table_is_not_a_failure(self):
        path = self._write("# a file with no table\n")
        status, output = self._run(["calls: 262 call sites"], path)
        self.assertEqual(0, status)
        self.assertIn("0 rows", output)

    def test_the_real_documentation_has_every_row_the_check_reads(self):
        text = sdk_check.read_text(sdk_check.COUNT_DOC)
        for row in sdk_check.PROSE_ROWS:
            self.assertIn("| `%s` |" % row, text)

    def test_a_stale_prose_row_fails_the_whole_check(self):
        path = self._write("a\n" + TestTheNumbersTheDocumentationQuotes.BLOCK
                           % "calls: 261 call sites\n"
                           + "| `calls` | (261 call sites) |\n")
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            status = sdk_check.check_counts(["calls: 261 call sites, 61 compared"],
                                            path=path, readme=False)
        self.assertEqual(1, status)
        self.assertIn("does not quote 61", buffer.getvalue())


class TestFallbackRegions(unittest.TestCase):
    """Which deprecated calls only run on IDAs without the documented replacement.

    The plugin keeps the old call for older IDAs and takes the new one when
    `getattr`/`hasattr` finds it, so "8 deprecated calls" says nothing about
    what runs on 9.5.  The walk reads the guard idioms; these tests pin the
    reading, including the direction it must *not* take -- calling an
    unguarded call a fallback.
    """

    def _flags(self, source):
        walk = sdk_check._FallbackWalk("m", ast.parse(textwrap.dedent(source)))
        return {name: fallback for (_line, name), (_owner, fallback)
                in walk.sites.items()}

    def test_the_rest_of_the_function_after_a_getattr_guard_is_a_fallback(self):
        flags = self._flags("""
            def f(ea):
                getter = getattr(ida_funcs, "get_func_cmt_ea", None)
                if getter is not None:
                    return getter(ea, False)
                func = ida_funcs.get_func(ea)
                return ida_funcs.get_func_cmt(func, False)
        """)
        self.assertFalse(flags["getter"])
        self.assertTrue(flags["ida_funcs.get_func"])
        self.assertTrue(flags["ida_funcs.get_func_cmt"])

    def test_the_else_of_a_hasattr_guard_is_a_fallback_and_the_body_is_not(self):
        flags = self._flags("""
            def f(si, ea):
                if hasattr(ida_segment, "get_segment_info"):
                    ida_segment.get_segment_info(si, ea, 0)
                else:
                    ida_segment.getseg(ea)
        """)
        self.assertFalse(flags["ida_segment.get_segment_info"])
        self.assertTrue(flags["ida_segment.getseg"])

    def test_a_guard_whose_branch_can_fall_through_protects_nothing(self):
        flags = self._flags("""
            def f(ea):
                getter = getattr(ida_funcs, "get_func_cmt_ea", None)
                if getter is not None:
                    note = getter(ea, False)
                ida_funcs.get_func(ea)
        """)
        self.assertFalse(flags["ida_funcs.get_func"])

    def test_a_helper_that_only_tests_hasattr_is_a_guard(self):
        flags = self._flags("""
            def has_segment_info():
                \"\"\"A docstring is not a statement.\"\"\"
                return hasattr(ida_segment, "get_segment_info")

            def f(si, ea):
                if has_segment_info():
                    return ida_segment.get_segment_info(si, ea, 0)
                return ida_segment.getseg(ea)
        """)
        self.assertTrue(flags["ida_segment.getseg"])

    def test_an_unreadable_condition_is_not_a_guard(self):
        flags = self._flags("""
            def f(ea):
                if options.wide:
                    return None
                ida_funcs.get_func(ea)
        """)
        self.assertFalse(flags["ida_funcs.get_func"])


class TestDeprecatedCallsOnlyRunInFallbacks(unittest.TestCase):
    """The 8 deprecation notes of this tree, and the one that would bite.

    `docs/ida-9.5-api-check.md` §4.29 claims that every deprecated call in the
    plugin is a fallback for an IDA without the documented replacement.  This
    is the claim, checked against the plugin's sources -- and the control,
    `get_func_flags`, which the plugin calls with no guard at all.
    """

    DEPRECATED = [
        ("ida_funcs.get_func", "funcs.hpp", 326, ""),
        ("ida_funcs.get_func_cmt", "funcs.hpp", 392, ""),
        ("ida_funcs.getn_func", "funcs.hpp", 343, ""),
        ("ida_funcs.set_func_cmt", "funcs.hpp", 403, ""),
        ("ida_segment.get_segm_by_name", "segment.hpp", 1115, ""),
        ("ida_segment.get_segm_class", "segment.hpp", 1611, ""),
        ("ida_segment.getnseg", "segment.hpp", 1038, ""),
        ("ida_segment.getseg", "segment.hpp", 989, ""),
    ]

    def test_every_one_of_them_is_a_fallback(self):
        verdicts = sdk_check.deprecated_verdicts(self.DEPRECATED)
        live = sorted(key for key, (verdict, _places) in verdicts.items()
                      if verdict != "fallback")
        self.assertEqual([], live, "reached on 9.5: %r" % (live,))
        self.assertEqual(len(self.DEPRECATED), len(verdicts))

    def test_the_control_is_not_a_fallback(self):
        verdicts = sdk_check.deprecated_verdicts(
            [("ida_funcs.get_func_flags", "funcs.hpp", 884, "")])
        self.assertEqual("live", verdicts["ida_funcs.get_func_flags"][0])

    def test_the_documentation_has_a_row_for_each_of_them(self):
        with open(os.path.join(ROOT, "docs", "ida-9.5-api-check.md"),
                  encoding="utf-8") as handle:
            text = handle.read()
        start = text.index("29. **Eight deprecation notes")
        section = text[start:text.index("## 5. The message channel")]
        for key, header, lineno, _note in self.DEPRECATED:
            self.assertIn("`%s`" % key, section, key)


class TestThePythonLayersOwnDeprecations(unittest.TestCase):
    """`python_deprecations`: the table `pywraps/` keeps (§4.180).

    The header marks a C++ prototype; the Python layer marks a *name*, and the
    two lists overlap without being the same list.  The parse has to keep the
    name as the SDK writes it (a member keeps its class), the replacement it
    came with, and the line, because the report cites it.
    """

    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root)
        self.base = os.path.join(self.root, "plugins", "idapython")
        for name in ("apidoc", "python", "pywraps"):
            os.makedirs(os.path.join(self.base, name))

    def _write(self, relative, text):
        path = os.path.join(self.base, relative)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)
        return path

    def _table(self):
        return sdk_check.python_deprecations(sdk_check.Sdk(self.root))

    def test_a_renamed_function_keeps_its_replacement_and_its_line(self):
        self._write("pywraps/py_funcs.py",
                    "import ida_funcs\n"
                    "get_func_start = ida_funcs.get_func_start\n"
                    'get_func_cmt = ida_idaapi._ida_deprecated('
                    'get_func_cmt, "get_func_cmt_ea")\n')
        self.assertEqual(("rename", "get_func_cmt_ea", "pywraps/py_funcs.py:3"),
                         self._table()[("ida_funcs", "get_func_cmt")])

    def test_a_renamed_class_says_it_is_a_class(self):
        self._write("pywraps/py_funcs.py",
                    'lock_func = ida_idaapi._ida_deprecated_class('
                    'lock_func, "lock_func_ea")\n')
        self.assertEqual(("class", "lock_func_ea", "pywraps/py_funcs.py:1"),
                         self._table()[("ida_funcs", "lock_func")])

    def test_a_member_keeps_the_class_it_belongs_to(self):
        self._write("pywraps/py_typeinf.py",
                    'tinfo_t.set_declalign = ida_idaapi._ida_deprecated('
                    'tinfo_t.set_declalign, "tinfo_t.set_type_alignment")\n'
                    "tinfo_t.get_declalign = ida_typeinf.get_declalign\n")
        table = self._table()
        self.assertEqual(("rename", "tinfo_t.set_type_alignment", "pywraps/py_typeinf.py:1"),
                         table[("ida_typeinf", "tinfo_t.set_declalign")])
        self.assertEqual(1, len(table))

    def test_an_overload_names_itself_on_the_next_line(self):
        self._write("pywraps/py_funcs.py",
                    "is_visible_func = ida_idaapi._deprecated_overload(\n"
                    '    "is_visible_func",\n'
                    "    is_visible_func, func_t, _is_visible_func_pfn,\n"
                    '    "is_visible_func(func_t)",\n'
                    '    "is_visible_func(ea_t)")\n')
        self.assertEqual(("overload", "", "pywraps/py_funcs.py:1"),
                         self._table()[("ida_funcs", "is_visible_func")])

    def test_a_plain_assignment_is_not_a_deprecation(self):
        self._write("pywraps/py_funcs.py",
                    "get_func_start = ida_funcs.get_func_start\n"
                    "get_func = get_func_start\n")
        self.assertEqual({}, self._table())

    def test_the_module_is_the_python_one_and_not_the_file_name(self):
        self._write("pywraps/py_segment.py",
                    'getnseg = ida_idaapi._ida_deprecated(getnseg, "get_segment_info_by_num")\n')
        self._write("python/idc.py",
                    'MakeNameEx = ida_idaapi._ida_deprecated(MakeNameEx, "set_name")\n')
        table = self._table()
        self.assertIn(("ida_segment", "getnseg"), table)
        self.assertIn(("idc", "MakeNameEx"), table)
        self.assertNotIn(("py_segment", "getnseg"), table)

    def test_a_name_only_the_python_layer_knows_gets_a_verdict(self):
        self._write("pywraps/py_funcs.py",
                    'get_func = ida_idaapi._ida_deprecated(get_func, "get_func_start")\n'
                    'getn_func = ida_idaapi._ida_deprecated(getn_func, "get_func_ea_by_num")\n')
        extra, _lines = sdk_check.python_layer_report(
            sdk_check.Sdk(self.root), {"ida_funcs.get_func", "ida_funcs.getn_func"},
            {"ida_funcs.get_func"})
        # the one the header marks too is not repeated; the other one is added
        self.assertEqual([("ida_funcs.getn_func", "pywraps/py_funcs.py", 2,
                           "deprecated get_func_ea_by_num")], extra)

    def test_the_counts_are_what_the_report_says(self):
        self._write("pywraps/py_funcs.py",
                    'getn_func = ida_idaapi._ida_deprecated(getn_func, "get_func_ea_by_num")\n'
                    'is_visible_func = ida_idaapi._deprecated_overload(\n'
                    '    "is_visible_func", is_visible_func)\n')
        _extra, lines = sdk_check.python_layer_report(
            sdk_check.Sdk(self.root), {"ida_funcs.getn_func"}, set())
        self.assertIn("calls: the Python layer's own table rewrites 2 names of the SDK",
                      lines[0])
        self.assertIn("1 functions renamed (0 of them a member of an SDK class), "
                      "0 classes, 1 overloads", lines[0])
        self.assertIn("1 of the 1 called names are in it, 1 only the table knows "
                      "and 0 only the header", lines[0])

    def test_a_member_the_package_reads_is_a_complaint(self):
        # `show` is a name the package does reach (on a class of its own), and
        # the rule cannot tell which class -- which is why it is a complaint and
        # not a verdict
        self._write("pywraps/py_kernwin.py",
                    'menu_t.show = ida_idaapi._ida_deprecated(menu_t.show, "show_it")\n')
        _extra, lines = sdk_check.python_layer_report(
            sdk_check.Sdk(self.root), set(), set())
        self.assertEqual(2, len(lines))
        self.assertTrue(lines[1].startswith("  ! the package reads `menu_t.show`"), lines[1])

    def test_a_renamed_class_the_model_has_is_a_complaint(self):
        self._write("pywraps/py_kernwin.py",
                    'Form = ida_idaapi._ida_deprecated_class(Form, "Form_t")\n')
        _extra, lines = sdk_check.python_layer_report(
            sdk_check.Sdk(self.root), set(), set())
        self.assertEqual(2, len(lines))
        self.assertTrue(lines[1].startswith("  ! the model exposes the class `Form`"), lines[1])

    def test_the_table_is_read_once(self):
        self._write("pywraps/py_funcs.py",
                    'getn_func = ida_idaapi._ida_deprecated(getn_func, "get_func_ea_by_num")\n')
        sdk = sdk_check.Sdk(self.root)
        self.assertIs(sdk_check.python_deprecations(sdk), sdk_check.python_deprecations(sdk))


class TestTheNamesNothingSettles(unittest.TestCase):
    """`unknowns`: the three remainders in one table, and the table a document
    keeps (§4.181).

    The three checks that end in "and the rest are named" gave counts and,
    behind `--verbose`, rows.  Nothing added them up and nothing kept the rows
    anywhere a reader could see them all, so round 231 gathered them.  What is
    tested here is the machinery -- the table, the block, and the two ways the
    document can disagree with the walk -- not the names, which are the three
    checks' own.
    """

    @classmethod
    def setUpClass(cls):
        # one SDK for the five tests: a walk of the three checks is what the
        # rows are, and it does not depend on the document they are written to
        cls.root = tempfile.mkdtemp()
        cls.addClassCleanup(shutil.rmtree, cls.root)
        base = os.path.join(cls.root, "plugins", "idapython")
        for name in ("apidoc", "python", "pywraps"):
            os.makedirs(os.path.join(base, name))
        # the export list is empty, and empty is what a walk with no SDK is
        with open(os.path.join(base, "api_contents.brief"), "w",
                  encoding="utf-8") as handle:
            handle.write("")
        cls.sdk = sdk_check.Sdk(cls.root)

    def setUp(self):
        self.doc = os.path.join(self.root, "inventory.md")
        with open(self.doc, "w", encoding="utf-8") as handle:
            handle.write("# a document\n\n"
                         + sdk_check.UNKNOWNS_BEGIN
                         + " -- written by the command -->\n\n"
                         + sdk_check.UNKNOWNS_END + "\n")

    def _run(self, **kwargs):
        with contextlib.redirect_stdout(io.StringIO()):
            return sdk_check.check_unknowns(self.sdk, path=self.doc, **kwargs)

    def test_the_table_has_a_row_for_every_name_and_a_kind(self):
        rows = sdk_check.unknown_table(self.sdk)
        walked = sdk_check.unknown_rows(self.sdk)
        self.assertEqual(len(walked), len(rows) - 2)
        self.assertTrue(rows[0].startswith("| The name | Kind |"))
        for row in rows[2:]:
            self.assertRegex(row, r"^\| `[^`]+` \| (callable|surface|constant) \|")
            # the "where" column must not read as a citation: a colon and a
            # number would make a generated row a claim somebody made by hand
            self.assertNotRegex(row.split("|")[3], r"\w+\.py:\d+")

    def test_an_unwritten_block_is_red_and_update_writes_it(self):
        self.assertEqual(1, self._run())
        self.assertEqual(0, self._run(update=True))
        self.assertEqual(0, self._run())

    def test_a_row_the_walk_does_not_have_is_red(self):
        self._run(update=True)
        with open(self.doc, encoding="utf-8") as handle:
            text = handle.read()
        text = text.replace(sdk_check.UNKNOWNS_END,
                            "| `nonsense` | callable | nothing | made up |\n"
                            + sdk_check.UNKNOWNS_END)
        with open(self.doc, "w", encoding="utf-8") as handle:
            handle.write(text)
        self.assertEqual(1, self._run())

    def test_a_row_the_document_does_not_have_is_red(self):
        self._run(update=True)
        with open(self.doc, encoding="utf-8") as handle:
            lines = handle.read().split("\n")
        rows = [index for index, line in enumerate(lines) if line.startswith("| `")]
        self.assertTrue(rows, "the walk found nothing to remove")
        del lines[rows[0]]
        with open(self.doc, "w", encoding="utf-8") as handle:
            handle.write("\n".join(lines))
        self.assertEqual(1, self._run())

    def test_a_document_with_no_markers_is_refused(self):
        with open(self.doc, "w", encoding="utf-8") as handle:
            handle.write("# nothing here\n")
        self.assertEqual(1, self._run())
        with self.assertRaises(ValueError):
            sdk_check.write_documented_unknowns(["| a |"], self.doc)


class TestWhichSignatureBelongsToWhichName(unittest.TestCase):
    """`resolve_signature`: the one cross-module match the SDK allows (§4.31).

    `py_idaapi.require` is `ida_idaapi.require` -- the SWIG fragment is named
    `py_` plus the header's stem.  `idc.demangle_name(name, disable_mask)` is
    *not* `ida_name.demangle_name(name, disable_mask, demangle)`: it is a
    wrapper with its own two-argument signature.  Matching any module with the
    same short name reported both cases as mismatches.
    """

    SIGNATURES = {
        "py_idaapi.require": (["modulename", "package"], 1, False),
        "idc.demangle_name": (["name", "disable_mask"], 2, False),
        "ida_funcs.func_t.get_name": ([], 0, False),
    }

    def test_the_key_itself(self):
        self.assertEqual((["modulename", "package"], 1, False),
                         sdk_check.resolve_signature("py_idaapi.require",
                                                     self.SIGNATURES))

    def test_a_py_fragment_belongs_to_its_ida_module(self):
        self.assertEqual((["modulename", "package"], 1, False),
                         sdk_check.resolve_signature("ida_idaapi.require",
                                                     self.SIGNATURES))

    def test_a_wrapper_in_another_module_is_not_the_same_function(self):
        self.assertIsNone(sdk_check.resolve_signature("ida_name.demangle_name",
                                                      self.SIGNATURES))

    def test_a_method_matches_by_class_and_name(self):
        signatures = {"py_dirtree.dirtree_t.get_name": ([], 0, False)}
        self.assertEqual(([], 0, False),
                         sdk_check.resolve_signature("ida_dirtree.dirtree_t.get_name",
                                                     signatures))
        # a different class with the same method name is a different function
        self.assertIsNone(sdk_check.resolve_signature(
            "ida_dirtree.other_t.get_name", signatures))


class TestTheNamesTheSdkDocumentsNowhere(unittest.TestCase):
    """Round 223: "not resolvable" was one lump with one label.

    The summary said *41 names neither the Python layer nor a header mentions*,
    and three of those names are in the SDK's own export list -- the list
    `check_surface()` decides "the SDK has this name" with.  Two walks, one name,
    two answers.  The rest were the model's own, and nothing said so.  Now every
    unresolved callable is `listed`, `own`, `protocol` or `elsewhere`, and a name
    that is none of the four fails the check.
    """

    def test_a_knob_of_the_model_is_its_own(self):
        for key in ("ida_kernwin.Form.MOCK_check_form",
                    "ida_kernwin.Form._MOCK_check_group",
                    "ida_kernwin._MOCK_Radio.selected",
                    "ida_kernwin._MOCK_Check.checked"):
            self.assertEqual("mock", sdk_check.own_callable(key)[0], key)

    def test_a_private_helper_is_the_models_own(self):
        for key in ("ida_bytes._kind", "ida_name._free_variation",
                    "ida_typeinf.tinfo_t._load_entry"):
            self.assertEqual("private", sdk_check.own_callable(key)[0], key)

    def test_a_member_of_a_private_class_is_the_models_own(self):
        for key in ("ida_dirtree._StdDirtree.find_entry",
                    "ida_dirtree._StdDirtree.resolve_cursor"):
            self.assertEqual("private-class", sdk_check.own_callable(key)[0], key)

    def test_one_public_name_needs_a_sentence(self):
        """`udt_type_data_t.append`: the mock's way of building a structure.

        The sentence used to end "the SDK's `udt_type_data_t` is a `qvector`
        typedef and exports `add_member()`, no `append`" -- and the second half
        of that was wrong: `typeinf.i:378` instantiates `qvector<udm_t>` as
        `udtmembervec_template_t`, whose `append` is `api_contents.brief:17345`
        (round 249).  What the sentence says now is why the *model* writes the
        method: its class is plain Python.
        """
        rule, why = sdk_check.own_callable("ida_typeinf.udt_type_data_t.append")
        self.assertEqual("named", rule)
        self.assertIn("plain Python", why)
        self.assertIn("which is not so", why)

    def test_a_public_name_with_no_rule_is_not_owned(self):
        for key in ("ida_kernwin.Form.thirteen", "ida_bytes.get_everything",
                    "ida_typeinf.udt_type_data_t.prepend"):
            self.assertEqual((None, None), sdk_check.own_callable(key), key)

    def test_every_name_the_summary_counts_has_a_rule(self):
        """The three rules and the table are the whole answer, and it adds up.

        The walk itself is run by hand with an SDK; what a run of the suite can
        hold is the arithmetic: the rules and the named table have to account for
        the *model's own* names in the document's own sentence.
        """
        with open(os.path.join(ROOT, "docs", "ida-9.5-api-check.md"),
                  encoding="utf-8") as handle:
            text = " ".join(handle.read().split())
        match = re.search(r"(\d+) the model's own \((\d+) by one of "
                          r"three rules, (\d+) named one by one\)", text)
        self.assertIsNotNone(match, "the signatures summary lost its split")
        own, by_rule, named = (int(group) for group in match.groups())
        self.assertEqual(own, by_rule + named)


class TestTheModelReadsItsParameters(unittest.TestCase):
    """`docs/ida-9.5-api-check.md` §4.30 decides every parameter the model ignores.

    Two rounds found an ignored parameter by accident (`get_chooser_rows(what)`,
    `add_func(end)`); this is the sweep that makes it a decision instead.
    """

    def test_every_unread_parameter_is_a_documented_decision(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            status = sdk_check.check_arguments(None)
        self.assertEqual(status, 0, output.getvalue())
        self.assertIn("0 are not", output.getvalue())

    def test_the_sweep_finds_the_parameters_of_a_snippet(self):
        tree = ast.parse(textwrap.dedent("""
            def f(first, second, *rest):
                return first

            class C(object):
                def method(self, used, ignored=0):
                    return used
        """))
        found = []
        for node, owner in sdk_check._walk_definitions(tree):
            names = [a.arg for a in node.args.posonlyargs + node.args.args]
            if names and names[0] in ("self", "cls"):
                names = names[1:]
            used = {c.id for c in ast.walk(node) if isinstance(c, ast.Name)}
            found.append((owner, node.name, [n for n in names if n not in used]))
        self.assertEqual([("", "f", ["second"]), ("C", "method", ["ignored"])],
                         found)


class TestTheAuditCoversEveryCall(unittest.TestCase):
    """`docs/ida-9.5-api-check.md` says it covers every IDAPython call.

    `check_coverage` is the audit turned on itself: a name the plugin calls
    that the documentation never mentions is a hole, and this test is what
    keeps the hole from opening again.
    """

    def test_every_called_api_is_named_in_the_documentation(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            status = sdk_check.check_coverage(None)
        self.assertEqual(status, 0, output.getvalue())
        self.assertIn("0 are not", output.getvalue())


class TestTheFormVerdict(unittest.TestCase):
    """The `form` check's judgement, on strings, without the SDK.

    The check compiles the dialog with the SDK's own ``CompileEx()`` and
    compares it with the mock's model (round 152).  Its rules are the ones
    round 149's text broke, so they are pinned here on that text's own compiled
    string -- the one IDA answered ``form: error at %/`` to.
    """

    #: what ``CompileEx()`` wrote for the text of rounds 126-149: the id of
    #: ``acts`` closes three separate blocks
    R149 = ("PyClassInformer Options\n\n%/\n\n"
            "<##Search area##Only .rdata section:R18>"
            " <##All data sections:R17>16>\n"
            "<##Report only##Report only: do not change the database (no name,"
            " comment or folder):C10>2>\n\n"
            "<##Actions##Display RTTI parsed results on the Output"
            " window:C13>\n"
            "<##Remember these answers for the next run (a small file next to"
            " the plugin):C9>2>\n"
            "<##Export a JSON report after parsing:C5>2>\n")

    def test_a_text_that_compiles_has_no_problem(self):
        text = "T\n\n%/\n<##Box##A:C3>\n<B:C4>2>\n"
        self.assertEqual(sdk_check.form_verdict(text, text), [])

    def test_the_model_and_the_sdk_have_to_agree(self):
        text = "T\n\n%/\n<A:C3>2>\n"
        problems = sdk_check.form_verdict(text, text.replace("C3", "C4"))
        self.assertIn("the mock's CompileEx() model and the SDK's disagree",
                      problems)

    def test_a_field_id_given_twice_is_a_problem(self):
        problems = sdk_check.form_verdict(self.R149, self.R149)
        self.assertIn("field id(s) used twice: 2", problems)

    def test_a_colon_in_a_label_is_a_problem(self):
        problems = sdk_check.form_verdict(self.R149, self.R149)
        self.assertTrue([one for one in problems if "holds a colon" in one],
                        problems)

    def test_a_second_change_callback_is_a_problem(self):
        text = "T\n\n%/\n%/\n<A:C3>2>\n"
        problems = sdk_check.form_verdict(text, text)
        self.assertIn("a '%' that is not the one change callback", problems)

    def test_a_sdk_without_the_wrapper_is_a_problem(self):
        """The check has to fail when it cannot run, not pass silently."""
        root = tempfile.mkdtemp(prefix="sdk_without_the_wrapper_")
        self.addCleanup(shutil.rmtree, root, True)
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            status = sdk_check.check_form(sdk_check.Sdk(root))
        self.assertEqual(status, 1)
        self.assertIn("has no pywraps/py_kernwin_askform.py",
                      output.getvalue())


class TestTheControlVerdict(unittest.TestCase):
    """The `controls` check's judgement (round 154).

    ``form`` compiles the dialog's *text* with the SDK's IDAPython; this check
    writes the same six things to the SDK's controls and to the mock's and
    compares what the two answer.  What it caught is modelled here: a radio
    item that keeps a flag of its own, which is what ``tests/mock_ida`` did
    before this round, so ``alldata.selected = False`` was an answer the model
    could hold and the SDK could not.
    """

    def setUp(self):
        import ida_kernwin
        self.kernwin = ida_kernwin
        self.form_module = ida_kernwin.Form

    def test_a_radio_item_has_no_off(self):
        """The SDK's setter ignores the value: writing the item selects it
        (py_kernwin_askform.py:387-393)."""
        form = sdk_check.mock_form(self.form_module)
        self.assertTrue(form.rdata.selected)        # position 0 to start with
        self.assertFalse(form.alldata.selected)
        form.alldata.selected = False               # "off" -- which selects it
        self.assertEqual(1, form.search_area.value)
        self.assertTrue(form.alldata.selected)
        self.assertFalse(form.rdata.selected)

    def test_a_checkbox_keeps_the_answer_off(self):
        """A checkbox is a bit, so False is an answer it can hold
        (py_kernwin_askform.py:364-376)."""
        form = sdk_check.mock_form(self.form_module)
        form.rtti.checked = True
        self.assertEqual(2, form.acts.value)
        form.rtti.checked = False
        self.assertEqual(0, form.acts.value)
        self.assertFalse(form.rtti.checked)
        self.assertFalse(form.report_only.checked)

    def test_the_check_finds_no_difference_between_the_model_and_itself(self):
        form = sdk_check.mock_form(self.form_module)
        self.assertEqual([], sdk_check.controls_verdict(form, form))

    def test_a_model_that_can_say_off_for_a_radio_is_a_problem(self):
        """The mock of round 153: one flag per item, set and read directly."""
        honest = self.form_module.RadGroupControl

        class LyingRadio(object):
            def __init__(self, group, pos):
                self.pos = pos
                self.selected = False

        class LyingGroup(object):
            tag = "R"

            def __init__(self, names):
                self.names = names
                self.value = 0
                for pos, name in enumerate(names):
                    setattr(self, name, LyingRadio(self, pos))

        sdk_side = sdk_check.mock_form(self.form_module)
        self.form_module.RadGroupControl = LyingGroup
        self.addCleanup(setattr, self.form_module, "RadGroupControl", honest)
        mock_side = sdk_check.mock_form(self.form_module)
        problems = sdk_check.controls_verdict(sdk_side, mock_side)
        self.assertTrue(problems)
        # the step of this round is named, and so is what each side answered
        self.assertTrue([one for one in problems
                         if one.startswith("alldata.selected = False")],
                        problems)
        self.assertIn("the SDK answers", problems[0])

    def test_a_model_that_cannot_answer_is_a_problem(self):
        """A model whose form has no controls is a check that cannot run: it
        says so, instead of raising out of the script (round 154)."""
        root = tempfile.mkdtemp(prefix="sdk_with_a_stub_wrapper_")
        self.addCleanup(shutil.rmtree, root, True)
        os.makedirs(os.path.join(root, "pywraps"))
        open(os.path.join(root, "pywraps", "py_kernwin_askform.py"), "w", encoding="utf-8").close()
        saved = (sdk_check.load_sdk_wrapper, sdk_check.sdk_form,
                 sdk_check.mock_form)
        sdk_check.load_sdk_wrapper = lambda path: type("Wrapper", (),
                                                     {"Form": object})
        sdk_check.sdk_form = lambda form_class: object()      # no controls
        sdk_check.mock_form = lambda form_class: object()
        try:
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                status = sdk_check.check_controls(sdk_check.Sdk(root))
        finally:
            (sdk_check.load_sdk_wrapper, sdk_check.sdk_form,
             sdk_check.mock_form) = saved
        self.assertEqual(status, 1)
        self.assertIn("cannot answer for its controls", output.getvalue())

    def test_a_sdk_without_the_wrapper_is_a_problem(self):
        """The check has to fail when it cannot run, not pass silently."""
        root = tempfile.mkdtemp(prefix="sdk_without_the_wrapper_")
        self.addCleanup(shutil.rmtree, root, True)
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            status = sdk_check.check_controls(sdk_check.Sdk(root))
        self.assertEqual(status, 1)
        self.assertIn("has no pywraps/py_kernwin_askform.py", output.getvalue())
class TestWhatInNothingIsMadeOf(unittest.TestCase):
    """Round 250: the names nothing settles, counted by what they are.

    The document used to say they were "the model's own private helpers, its own
    records and knobs, its own database" -- four words for nine kinds of thing,
    and one of them ("database") not a thing any tool could check.  The counts
    come from the model's own syntax tree, and a name no rule claims is printed
    rather than folded into the nearest kind.
    """

    def test_the_model_syntax_says_what_each_name_is(self):
        kinds, members = sdk_check.model_shape()
        self.assertEqual("record", kinds["ida_kernwin"]["MESSAGES"])
        self.assertEqual("constant", kinds["ida_auto"]["WAIT_CALLS"])
        self.assertEqual("class", kinds["image"]["Image"])
        self.assertEqual("function", kinds["ida_name"]["_is_valid_name"])
        self.assertIn("add_xref", members["Image"])

    def test_a_name_no_rule_claims_is_said_to_be_unaccounted_for(self):
        table = sdk_check.nothing_kinds(
            [("surface", "nowhere_at_all", "ida_auto.py", "why")])
        self.assertEqual(["nowhere_at_all"], table["NOT ACCOUNTED FOR"])

    def test_each_kind_has_a_rule_that_gives_it(self):
        """Every kind the line can print is one the rules really produce."""
        rows = [("callable", "ida_name._is_valid_name", "ida_name.py", ""),
                ("callable", "ida_typeinf.udm_t.__repr__", "ida_typeinf.py", ""),
                ("surface", "MOCK_THING", "ida_kernwin.py", ""),
                ("surface", "DISABLED", "ida_kernwin.py.Form", ""),
                ("surface", "structstore", "structstore.py", ""),
                ("surface", "Image", "image.py", ""),
                ("surface", "get_by_tid", "structstore.py", ""),
                ("surface", "MESSAGES", "ida_kernwin.py", ""),
                ("surface", "WAIT_CALLS", "ida_auto.py", "")]
        found = sdk_check.nothing_kinds(rows)
        self.assertEqual(set(sdk_check.NOTHING_KINDS), set(found))
        for kind in sdk_check.NOTHING_KINDS:
            self.assertEqual(1, len(found[kind]), kind)

    def test_the_printed_line_adds_up_to_the_rows(self):
        """The line a reader trusts: the total, and the nine numbers under it.

        The three checks are stubbed, because what this test is about is the
        arithmetic of the line: an SDK that is not there would make every name
        of the model unknown, and the rows would then say nothing about the
        composition.
        """
        root = tempfile.mkdtemp(prefix="pci_nothing_")
        self.addCleanup(shutil.rmtree, root, True)
        sdk = sdk_check.Sdk(root)
        #: `where` names the model's file and no line: a header-and-line
        #: literal in `tests/` is read as a citation into the real SDK, and the
        #: composition is decided by the name, not by where the name sits
        rows = [("callable", "ida_name._is_valid_name", "ida_name.py", "why"),
                ("callable", "ida_typeinf.udm_t.__repr__", "ida_typeinf.py",
                 "why"),
                ("surface", "MOCK_THING", "ida_kernwin.py", "why"),
                ("surface", "DISABLED", "ida_kernwin.py.Form", "why"),
                ("surface", "MESSAGES", "ida_kernwin.py", "why")]
        table = sdk_check.nothing_kinds(rows)
        self.assertEqual(len(rows), sum(len(names) for names in table.values()))
        saved = (sdk_check.unknown_table, sdk_check.contents_settlement,
                 sdk_check.unknown_rows)
        sdk_check.unknown_table = lambda sdk: ["| a | b | c | d |", "| --- | --- | --- | --- |"] + [
            "| `{0}` | {1} | {2} | {3} |".format(name, bucket, where, why)
            for bucket, name, where, why in rows]
        sdk_check.contents_settlement = lambda sdk: {}
        sdk_check.unknown_rows = lambda sdk: rows
        self.addCleanup(setattr, sdk_check, "unknown_table", saved[0])
        self.addCleanup(setattr, sdk_check, "contents_settlement", saved[1])
        self.addCleanup(setattr, sdk_check, "unknown_rows", saved[2])
        doc = os.path.join(root, "inventory.md")
        with open(doc, "w", encoding="utf-8") as handle:
            handle.write(sdk_check.UNKNOWNS_BEGIN + " -->\n\n"
                         + sdk_check.UNKNOWNS_END + "\n")
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            sdk_check.check_unknowns(sdk, path=doc)
        line = [one for one in output.getvalue().split("\n")
                if one.startswith("in nothing:")]
        self.assertEqual(1, len(line), output.getvalue())
        self.assertIn("in nothing: {0} names".format(len(rows)), line[0])
        for kind in sdk_check.NOTHING_KINDS:
            self.assertIn("%d %s" % (len(table.get(kind, [])), kind), line[0])
        self.assertTrue(line[0].endswith("and 0 not accounted for"), line[0])


class TestWhatTheApiContentsSettles(unittest.TestCase):
    """Round 248: a fourth place a name can be -- the SDK's own list of its API.

    The three checks behind `unknowns` read the headers, `pywraps/` and the
    Python layer, and a name SWIG generates is in none of them:
    ``UI_Hooks.hook()``, the ``qvector`` template's ``size()``, the
    ``dirtree_t`` methods a private class of the model implements.  All of them
    are in `plugins/idapython/api_contents.brief`, which names the class the
    name belongs to and gives no signature.  What is tested here is the five
    ways that settles a name -- round 249 added the fifth, the `qvector` a
    header says the model's class is -- and that a name it does not have is
    untouched; the walk is the real model's, because that is what the rows are.
    """

    #: names the real model has, so the row is in the walk -- one per way
    OWN = "ida_kernwin.UI_Hooks.hook"
    BASE = "ida_dirtree._StdDirtree.find_entry"
    ELSEWHERE = "ida_dirtree._StdDirtree.get_name"
    USES = "ida_typeinf.udt_type_data_t.__iter__"
    NOWHERE = "ida_bytes._ea"

    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="pci_api_contents_")
        self.addCleanup(shutil.rmtree, self.root, True)
        self.base = os.path.join(self.root, "plugins", "idapython")
        for name in ("apidoc", "python", "pywraps", "swig"):
            os.makedirs(os.path.join(self.base, name))
        #: the file the signatures check reads as the export list: the walk
        #: needs it, and empty is the SDK with no names in it
        self.contents()

    def contents(self, *lines):
        """Write the SDK's own list -- empty when no line is given."""
        with open(os.path.join(self.base, "api_contents.brief"), "w",
                  encoding="utf-8") as handle:
            handle.write("".join(line + "\n" for line in lines))
        return sdk_check.Sdk(self.root)

    def test_the_dotted_names_and_their_lines_are_read(self):
        sdk = self.contents("ida_kernwin", "", "ida_kernwin.UI_Hooks.hook")
        self.assertEqual({"ida_kernwin": 1, "ida_kernwin.UI_Hooks.hook": 3},
                         sdk_check.api_contents(sdk))

    def test_an_sdk_without_the_list_has_no_names_in_it(self):
        self.assertEqual({}, sdk_check.api_contents(sdk_check.Sdk(self.root)))
        self.assertEqual({}, sdk_check.contents_settlement(self.sdk_without_list()))

    def sdk_without_list(self):
        bare = tempfile.mkdtemp(prefix="pci_api_bare_")
        self.addCleanup(shutil.rmtree, bare, True)
        os.makedirs(os.path.join(bare, "plugins", "idapython"))
        return sdk_check.Sdk(bare)

    def test_a_name_on_the_class_the_model_has_it_in(self):
        sdk = self.contents("ida_kernwin.UI_Hooks.__init__",
                            "ida_kernwin.UI_Hooks.hook")
        kind, sentence = sdk_check.contents_settlement(sdk)[self.OWN]
        self.assertEqual("own", kind)
        self.assertIn("lists `ida_kernwin.UI_Hooks.hook`", sentence)
        self.assertIn("api_contents.brief:2", sentence)

    def test_a_name_on_the_base_a_private_class_implements(self):
        sdk = self.contents("ida_dirtree.dirtree_t.find_entry")
        kind, sentence = sdk_check.contents_settlement(sdk)[self.BASE]
        self.assertEqual("base", kind)
        self.assertIn("`ida_dirtree.dirtree_t.find_entry`", sentence)

    def test_a_name_on_another_class_of_the_module_is_not_the_base(self):
        # `dirspec_t` has the name and `dirtree_t` does not: the model's class
        # implements `dirtree_t`, so the name is the model's own spelling
        sdk = self.contents("ida_dirtree.dirspec_t.get_name")
        kind, sentence = sdk_check.contents_settlement(sdk)[self.ELSEWHERE]
        self.assertEqual("elsewhere", kind)
        self.assertIn("`ida_dirtree.dirspec_t.get_name`", sentence)
        self.assertIn("`dirtree_t`, has no such name", sentence)

    def test_a_dunder_the_sdk_itself_uses_the_same_way(self):
        """The model iterates a `udt_type_data_t`, and `typeinf.i` does too."""
        with open(os.path.join(self.base, "swig", "typeinf.i"), "w",
                  encoding="utf-8") as handle:
            handle.write("    udt = udt_type_data_t()\n"
                         "    for udm in udt:\n"
                         "        yield udm_t(udm)\n")
        sdk = sdk_check.Sdk(self.root)
        kind, sentence = sdk_check.contents_settlement(sdk)[self.USES]
        self.assertEqual("uses", kind)
        self.assertIn("swig/typeinf.i:2", sentence)
        self.assertIn("the SDK's own code uses one", sentence)

    def test_a_dunder_no_sdk_code_uses_is_not_settled(self):
        self.assertIsNone(sdk_check.sdk_uses(self.sdk_without_list(),
                                            "udt_type_data_t", "for"))
        self.assertNotIn(self.USES, sdk_check.contents_settlement(
            sdk_check.Sdk(self.root)))

    def test_a_name_in_nothing_keeps_the_reason_it_had(self):
        sdk = self.contents("ida_kernwin.UI_Hooks.hook")
        rows = {row[1]: row for row in sdk_check.unknown_rows(sdk)}
        self.assertIn(self.NOWHERE, rows)
        self.assertNotIn("API contents", rows[self.NOWHERE][3])
        self.assertIn("a private helper of the model", rows[self.NOWHERE][3])

    def test_a_settled_row_says_what_settled_it_and_what_still_leaves_it(self):
        """The reason is replaced, not appended to, when the SDK names the name.

        `chooser_row_info_vec_t.clear` was "the SDK documents this name, for
        another class of that module" while `api_contents.brief:11262` has it
        on that very class: the two halves could not stand together, so a row
        the SDK's own list settles says what settled it and then why it is
        still on the list -- the missing signature (round 249).
        """
        sdk = self.contents("ida_kernwin.UI_Hooks.hook")
        why = {row[1]: row[3] for row in sdk_check.unknown_rows(sdk)}[self.OWN]
        self.assertTrue(why.startswith(
            "the SDK's own API contents lists `ida_kernwin.UI_Hooks.hook`"), why)
        self.assertTrue(why.endswith("states no signature for it"), why)
        self.assertNotIn("export list", why)

    def test_the_walk_is_one_row_per_name_settled_or_not(self):
        """A sentence in a reason does not add or remove a row: 174 stays 174."""
        sdk = self.contents("ida_kernwin.UI_Hooks.hook",
                            "ida_dirtree.dirtree_t.find_entry")
        plain = len(sdk_check.unknown_rows(sdk_check.Sdk(self.root)))
        with_sdk = self.contents("ida_kernwin.UI_Hooks.hook",
                                 "ida_dirtree.dirtree_t.find_entry")
        self.assertEqual(len(sdk_check.unknown_rows(sdk)),
                         len(sdk_check.unknown_rows(with_sdk)))
        self.assertEqual(plain, len(sdk_check.unknown_rows(sdk)))

    #: round 249's way: a class the SDK declares to be a `qvector`, and the
    #: member the SWIG instantiation of that vector lists
    VECTOR = "ida_typeinf.udt_type_data_t.__len__"
    ITERATED = "ida_kernwin.chooser_row_info_vec_t.__iter__"

    def headers(self, *lines):
        """Write `include/typeinf.hpp`, where a `qvector` is declared."""
        folder = os.path.join(self.root, "include")
        if not os.path.isdir(folder):
            os.makedirs(folder)
        with open(os.path.join(folder, "typeinf.hpp"), "w",
                  encoding="utf-8") as handle:
            handle.write("".join(line + "\n" for line in lines))

    def swig_file(self, *lines):
        """Write `swig/typeinf.i`, which instantiates the templates."""
        with open(os.path.join(self.base, "swig", "typeinf.i"), "w",
                  encoding="utf-8") as handle:
            handle.write("".join(line + "\n" for line in lines))

    def test_a_vector_of_the_sdk_is_read_from_the_header(self):
        """`struct X : public qvector<T> {};` and the struct that derives of it."""
        self.headers("struct udtmembervec_t : public qvector<udm_t> {};",
                     "struct udt_type_data_t : public udtmembervec_t // #udt")
        vectors = sdk_check.cpp_vectors(self.contents())
        element, parent, header, derived = vectors["udtmembervec_t"]
        self.assertEqual(("udm_t", None), (element, parent))
        self.assertTrue(header.startswith("typeinf.hpp:"), header)
        self.assertIsNone(derived)
        element, parent, header, derived = vectors["udt_type_data_t"]
        self.assertEqual(("udm_t", "udtmembervec_t"), (element, parent))
        self.assertTrue(header.startswith("typeinf.hpp:"), header)
        self.assertTrue(derived.startswith("typeinf.hpp:"), derived)
        self.assertNotEqual(header, derived, "the derivation's line is its own")

    def test_a_typedef_of_a_qvector_is_read_too(self):
        self.headers("typedef qvector<chooser_row_info_t> chooser_row_info_vec_t;")
        element, parent, header, derived = sdk_check.cpp_vectors(
            self.contents())["chooser_row_info_vec_t"]
        self.assertEqual(("chooser_row_info_t", None), (element, parent))
        self.assertTrue(header.startswith("typeinf.hpp:"), header)
        self.assertIsNone(derived)

    def test_the_instantiation_the_swig_file_names_is_read(self):
        self.swig_file("%template(udtmembervec_template_t) qvector<udm_t>;")
        name, where = sdk_check.swig_templates(self.contents())["qvector<udm_t>"]
        self.assertEqual("udtmembervec_template_t", name)
        self.assertTrue(where.startswith("typeinf.i:"), where)

    def test_a_vector_class_settles_the_member_its_instantiation_lists(self):
        """Three files, three citations, and the sentence says all three."""
        self.headers("struct udtmembervec_t : public qvector<udm_t> {};",
                     "struct udt_type_data_t : public udtmembervec_t")
        self.swig_file("%template(udtmembervec_template_t) qvector<udm_t>;")
        sdk = self.contents("ida_typeinf.udtmembervec_template_t.__len__")
        kind, sentence = sdk_check.vector_settlement(
            sdk, "ida_typeinf", ["udt_type_data_t"], "__len__",
            sdk_check.api_contents(sdk))
        self.assertEqual("vector", kind)
        #: the sentences' citations are read back from the tool rather than
        #: written here: a header-and-line literal in this file is a citation
        #: into the *real* SDK, where that line is not this test's struct
        _element, _parent, header, derived = sdk_check.cpp_vectors(
            sdk)["udt_type_data_t"]
        self.assertIn("`" + header + "`", sentence)
        self.assertIn("`" + derived + "`", sentence)
        self.assertIn("`" + sdk_check.swig_templates(
            sdk)["qvector<udm_t>"][1] + "`", sentence)
        self.assertIn("api_contents.brief:", sentence)

    def test_the_iteration_a_list_does_not_spell_out_says_so(self):
        """`__iter__` is not in the list: Python iterates by `__getitem__`."""
        self.headers("typedef qvector<chooser_row_info_t> chooser_row_info_vec_t;")
        self.swig_file("%template(chooser_row_info_vec_t) qvector<chooser_row_info_t>;")
        sdk = self.contents("ida_kernwin.chooser_row_info_vec_t.__getitem__",
                            "ida_kernwin.chooser_row_info_vec_t.__len__")
        kind, sentence = sdk_check.contents_settlement(sdk)[self.ITERATED]
        self.assertEqual("vector", kind)
        self.assertIn("spells no `__iter__`", sentence)
        self.assertIn("iterates an object with `__getitem__` by index", sentence)

    def test_a_member_the_instantiation_does_not_list_settles_nothing(self):
        self.headers("typedef qvector<chooser_row_info_t> chooser_row_info_vec_t;")
        self.swig_file("%template(chooser_row_info_vec_t) qvector<chooser_row_info_t>;")
        sdk = self.contents("ida_kernwin.chooser_row_info_vec_t.clear")
        self.assertIsNone(sdk_check.vector_settlement(
            sdk, "ida_kernwin", ["chooser_row_info_vec_t"], "prepend",
            sdk_check.api_contents(sdk)))

    def test_the_summary_line_counts_the_four_ways(self):
        """The line a reader trusts: the total, the four ways, the remainder.

        The numbers come from the same walk the rows do, and a line that said
        fewer than the rows would be a line nobody could check -- so the test
        takes both from the tool and compares them, and holds the four phrases
        a reader greps for.
        """
        sdk = self.contents("ida_kernwin.UI_Hooks.hook",
                            "ida_dirtree.dirtree_t.find_entry",
                            "ida_dirtree.dirspec_t.get_name")
        settled = sdk_check.contents_settlement(sdk)
        kinds = collections.Counter(kind for kind, _sentence in settled.values())
        rows = len(sdk_check.unknown_rows(sdk))
        doc = os.path.join(self.root, "inventory.md")
        with open(doc, "w", encoding="utf-8") as handle:
            handle.write(sdk_check.UNKNOWNS_BEGIN + " -->\n\n"
                         + sdk_check.UNKNOWNS_END + "\n")
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            sdk_check.check_unknowns(sdk, path=doc)
        line = [one for one in output.getvalue().split("\n")
                if one.startswith("contents:")]
        self.assertEqual(1, len(line), output.getvalue())
        self.assertIn("contents: %d of the %d" % (len(settled), rows), line[0])
        for kind, words in (("own", "on the class the model has it in"),
                            ("base", "on the public base of a private class"),
                            ("elsewhere", "on another class of the module and not"
                                          " on that base"),
                            ("vector", "on the `qvector` instantiation an SDK"
                                       " class derives from"),
                            ("uses", "its own code uses")):
            self.assertIn("%d %s" % (kinds[kind], words), line[0])
        self.assertIn("%d are in nothing" % (rows - len(settled)), line[0])
        self.assertGreaterEqual(kinds["base"], 1, "the test's own names settled nothing")




class TestTheCountWrittenInThreePlaces(unittest.TestCase):
    """§4.180's number is written three times, and nothing read two of them.

    The comment above `python_deprecations()` said 125 names while §4.180 of
    the document and the line the `calls` check prints both said 134, from
    round 230 to round 251.  Nobody noticed for two reasons, and both are
    tested here: the count lives in prose, and the comment's sentence is
    *wrapped* over two comment lines -- "At the" ends one line and "pinned SDK
    ..." starts the next -- so a search for the phrase does not even find the
    sentence, let alone the number in it.
    """

    #: the three phrasings, as each place writes them
    SECTION = ("At the pinned SDK the table is **{0}** names: **123** functions "
               "renamed")
    COMMENT = ("this name used to take now emits a warning and dispatches\n"
               "#: elsewhere).  At the\n"
               "#: pinned SDK {0} names are rewritten that way, 40 of them in "
               "``ida_funcs``\n"
               "#: and 36 in ``ida_frame`` alone (round 230).")
    PRINTED = ("calls: the Python layer's own table rewrites {0} names of the SDK "
               "(`_ida_deprecated`/`_ida_deprecated_class`/`_deprecated_overload`)")

    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root)
        self.doc = os.path.join(self.root, "api-check.md")
        self.script = os.path.join(self.root, "sdk_check.py")

    def _write(self, section=134, comment=134):
        with open(self.doc, "w", encoding="utf-8") as handle:
            handle.write(self.SECTION.format(section) + "\n")
        with open(self.script, "w", encoding="utf-8") as handle:
            handle.write("#: " + self.COMMENT.format(comment) + "\n")

    def _check(self, printed=134):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            status = sdk_check.check_pinned_table(
                [self.PRINTED.format(printed)], self.doc, self.script)
        return status, output.getvalue()

    def test_the_three_that_agree_are_quiet(self):
        self._write()
        status, printed = self._check()
        self.assertEqual(0, status, printed)
        self.assertIn("134 names", printed)
        self.assertIn("the section, the comment and the check agree", printed)

    def test_a_stale_comment_is_refused(self):
        """The round 230..251 state: the comment says 125, the others 134."""
        self._write(comment=125)
        status, printed = self._check()
        self.assertEqual(1, status, printed)
        self.assertIn("the three places disagree", printed)
        self.assertIn("the comment says 125", printed)
        self.assertIn("the section says 134", printed)

    def test_a_stale_section_is_refused_too(self):
        self._write(section=134, comment=125)
        status, printed = self._check(printed=125)
        self.assertEqual(1, status, printed)
        self.assertIn("the section says 134", printed)
        self.assertIn("the check says 125", printed)

    def test_a_wrapped_sentence_is_still_read(self):
        """The sentence is two comment lines; the marker between them is not
        a word, and the number after it is still the sentence's number."""
        self._write()
        self.assertIn("At the\n#: pinned SDK", "#: " + self.COMMENT.format(134))
        status, printed = self._check()
        self.assertEqual(0, status, printed)
        self.assertIn("134", sdk_check.flat_text(sdk_check.read_text(self.script)))

    def test_a_place_that_says_nothing_is_not_agreement(self):
        """A reworded sentence must fail the check, not pass it by silence."""
        with open(self.doc, "w", encoding="utf-8") as handle:
            handle.write("The table holds some names.\n")
        with open(self.script, "w", encoding="utf-8") as handle:
            handle.write("#: nothing about it\n")
        status, printed = self._check()
        self.assertEqual(1, status, printed)
        self.assertIn("states no single figure", printed)

    def test_a_place_that_says_two_numbers_says_nothing(self):
        """A file that mentions both 125 and 134 is not compared at all."""
        self._write()
        with open(self.script, "a", encoding="utf-8") as handle:
            handle.write("#: at the pinned SDK 125 names were rewritten then,"
                         " and 134 names now\n")
        figures = sdk_check.pinned_table_figures(self.doc, self.script)
        self.assertNotIn("the comment", figures)
        self.assertEqual(134, figures["the section"])

    def test_the_repositorys_own_three_agree(self):
        """The real document and the real script, read as the check reads them."""
        figures = sdk_check.pinned_table_figures()
        self.assertEqual({"the section", "the comment"}, set(figures), figures)
        self.assertEqual(figures["the section"], figures["the comment"],
                         "§4.180 and the comment above `python_deprecations()` "
                         "disagree: {}".format(figures))



class TestTheTwoTablesOfSection13(unittest.TestCase):
    """§13 states in prose what two printed lines say, and nothing compared them.

    §9, §10 and §12's tables are written by `--update`; the two in §13 are
    hand-written, and until round 253 no check read them: the composition line
    could have said ten protocol methods while the table said eleven and both
    would have looked like a fact.  The comparison below is what stands between
    the two, and it is asked of plain data so it needs no SDK.
    """

    #: the five ways, as §13 words them
    CONTENTS = """
| How the SDK names it | How many | What it says |
| --- | --- | --- |
| on the class the model has it in | **22** | one |
| on the public base of a private class of the model | **9** | two |
| on another class of the module, and not on that base | **1** | three |
| on the `qvector` instantiation an SDK class derives from | **4** | four |
| by the SDK's own code using the class as the model does | **1** | five |

"""

    #: the nine kinds, as §13 words them (its own order, by count)
    NOTHING = """
| What the name is | How many | One of them |
| --- | --- | --- |
| a private name of the model | **37** | `ida_name._is_valid_name()` |
| a `MOCK_` knob of the model | **26** | `Form.MOCK_compile()` |
| a record the model keeps for the tests | **25** | `ida_kernwin.MESSAGES` |
| a member of a class the model defines | **20** | `Image.add_xref()` |
| a constant the model owns | **12** | `ida_auto.WAIT_CALLS` |
| a Python protocol method | **10** | `segment_info_t.__repr__` |
| a function of the model | **6** | `structstore.get_by_tid()` |
| a module of the model | **1** | `structstore` itself |
| a class the model defines | **0** | none |

"""

    def kinds(self):
        return {"own": 22, "base": 9, "elsewhere": 1, "vector": 4, "uses": 1}

    def composition(self):
        return {"a `MOCK_` knob of the model": [None] * 26,
                "a Python protocol method": [None] * 10,
                "a private name of the model": [None] * 37,
                "a member of a class the model defines": [None] * 20,
                "a module of the model": [None] * 1,
                "a class the model defines": [],
                "a function of the model": [None] * 6,
                "a record the model keeps for the tests": [None] * 25,
                "a constant the model owns": [None] * 12}

    def doc(self, contents=None, nothing=None):
        """§13's two tables as the section has them, or with one replaced."""
        return (sdk_check.CONTENTS_HEAD
                + (contents or self.CONTENTS).split("\n", 1)[1]
                + sdk_check.NOTHING_HEAD + (nothing or self.NOTHING).split("\n", 1)[1])

    def problems(self, text=None):
        return sdk_check.contents_table_problems(
            text if text is not None else self.doc(), self.kinds(), self.composition())

    def test_tables_that_quote_the_lines_are_quiet(self):
        """The fourteen rows and the two lines say the same fourteen numbers."""
        self.assertEqual([], self.problems())
        text = self.doc()
        rows = (len(sdk_check.documented_table(text, sdk_check.CONTENTS_HEAD))
                + len(sdk_check.documented_table(text, sdk_check.NOTHING_HEAD)))
        self.assertEqual(len(sdk_check.CONTENTS_MARK) + len(sdk_check.NOTHING_KINDS),
                         rows)

    def test_a_number_the_line_does_not_print_is_named(self):
        self.assertEqual([("a Python protocol method", 11, 10)],
                         self.problems(self.doc(nothing=self.NOTHING.replace(
                             "**10**", "**11**"))))

    def test_a_row_the_document_no_longer_has_is_named(self):
        """A reworded row is a row nothing compares, and it says so."""
        self.assertEqual([("a module of the model", None, 1)],
                         self.problems(self.doc(nothing=self.NOTHING.replace(
                             "a module of the model", "a module the model has"))))

    def test_the_five_ways_are_matched_by_their_own_words(self):
        """The `uses` row is worded "by the SDK's own code using ...", which is
        neither the line's phrase nor a prefix of it."""
        self.assertEqual([("contents uses", 2, 1)],
                         self.problems(self.doc(contents=self.CONTENTS.replace(
                             "**1** | five", "**2** | five"))))

    def test_a_document_without_the_tables_says_every_row_is_missing(self):
        problems = self.problems("nothing here\n")
        self.assertEqual(len(sdk_check.CONTENTS_MARK) + len(sdk_check.NOTHING_KINDS),
                         len(problems))
        self.assertEqual({None}, {theirs for _where, theirs, _line in problems})

    def test_a_kind_with_two_rows_is_ambiguous_rather_than_fine(self):
        twice = self.NOTHING.replace(
            "| a module of the model | **1** | `structstore` itself |",
            "| a module of the model | **1** | `structstore` itself |\n"
            "| a module of the model | **1** | again |")
        self.assertEqual([("a module of the model", None, 1)],
                         self.problems(self.doc(nothing=twice)))


class TestTheCitationShapeInATest(unittest.TestCase):
    """A citation-shaped string in a test has to name a file somebody has.

    ``sdk_check.citations`` reads the strings of the whole tree, so a stand-in
    module's own sentence -- ``sample.py`` at line 1, saying a line ends in a
    space -- is a citation of a file no SDK has.  Twelve of those, written by rounds 260 to 262 in four
    test files, were invisible for exactly as long as the comparison could not be
    run: the first run against a real SDK (round 263) reported them as the twelve
    hard errors, and the documentation's verbatim block -- 1582 resolved, 0 hard
    errors -- was red until they were built at run time instead of written.

    This is the same rule without an SDK: the name in front of ``:NN`` is a file
    of this tree, a name a document cites, or one of the three the SDK has and no
    document cites.
    """

    #: In the SDK, and cited by no document of this repository.
    UNQUOTED = {"py_bytes.hpp", "pywraps/py_funcs.py", "pywraps/py_typeinf.py"}

    def documents(self):
        """Every ``name.py:NN`` shape a document writes, as its names."""
        pattern = re.compile(r"\b([A-Za-z_][A-Za-z0-9_/.-]*\.(?:py|hpp|h|c|i)):(\d+)")
        names = set()
        for path in glob.glob(os.path.join(ROOT, "docs", "*.md")) + \
                [os.path.join(ROOT, "README.md")]:
            with open(path, encoding="utf-8") as handle:
                names.update(name for name, _line in pattern.findall(handle.read()))
        return names, pattern

    def test_every_citation_shaped_string_names_a_file_somebody_has(self):
        cited, pattern = self.documents()
        here = set()
        for folder, folders, names in os.walk(ROOT):
            folders[:] = [name for name in folders
                          if name not in (".git", "__pycache__", ".arena")]
            here.update(names)
        invented = []
        for path in sorted(glob.glob(os.path.join(ROOT, "tests", "*.py"))):
            with open(path, encoding="utf-8") as handle:
                for name, line in pattern.findall(handle.read()):
                    base = os.path.basename(name)
                    if base in here or name in cited or base in cited \
                            or name in self.UNQUOTED or base in self.UNQUOTED:
                        continue
                    invented.append((os.path.basename(path), name, line))
        self.assertEqual([], invented,
                         "citation-shaped strings that name no file: "
                         + repr(invented))


class TestWhichCheckoutThisIs(unittest.TestCase):
    """``checkout_line()``: the SDK a run compares against, said out loud.

    The two numbers the documentation quotes are the *pinned* commit's.  Round
    266 pushed a document whose citation count was one behind the tree -- a
    sentence carrying a citation was added after the last run that counts them --
    and the only thing that noticed was the job that runs on a push, because a
    hand run printed the same clean summary as always.  The line this class holds
    is the run saying which commit it is reading: a checkout of another one, or
    of a tarball with no history, cannot look like the pinned one.
    """

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="pci_sdk_")

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def _workflow(self, commit):
        path = os.path.join(self.dir, "sdk.yml")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("env:\n  IDA_SDK_COMMIT: %s\n" % commit)
        return path

    def _checkout(self, commit=None):
        """A ``src/`` inside a git folder, at ``commit`` or with no commit."""
        root = os.path.join(self.dir, "sdk")
        os.makedirs(os.path.join(root, "src"), exist_ok=True)
        with open(os.path.join(root, "src", "include"), "w",
                  encoding="utf-8") as handle:
            handle.write("")
        if shutil.which("git") is None:
            self.skipTest("no git in this session")
        subprocess.run(["git", "init", "--quiet", root], check=True, timeout=120)
        if commit is not None:
            subprocess.run(["git", "-C", root, "-c", "user.name=t",
                            "-c", "user.email=t@example.com", "commit", "--quiet",
                            "--allow-empty", "-m", "one"], check=True, timeout=120)
        return os.path.join(root, "src")

    def test_the_pin_is_read_out_of_the_workflow(self):
        self.assertEqual("0123456", sdk_check.pinned_commit(self._workflow("0123456")))
        self.assertEqual("", sdk_check.pinned_commit(os.path.join(self.dir, "no.yml")))

    def test_a_checkout_with_no_history_says_so(self):
        line = sdk_check.checkout_line(self._checkout())
        self.assertIn("no git history", line)
        self.assertIn(sdk_check.pinned_commit()[:7], line)

    def test_a_checkout_at_the_pinned_commit_says_agreement(self):
        """The shape a push prints: the run names the commit and no complaint."""
        src = self._checkout(commit=True)
        head = sdk_check.checkout_commit(src)
        self.assertEqual(7, len(head), head)
        pin = sdk_check.pinned_commit()[:7]
        line = sdk_check.checkout_line(src)
        if head == pin:
            self.assertEqual("sdk: the checkout is %s, the commit the workflow "
                             "pins" % head, line)
        else:
            self.assertEqual("sdk: the checkout is %s and the workflow pins %s -- "
                             "the numbers below are not the ones a push prints"
                             % (head, pin), line)

    def test_another_commit_is_not_the_pinned_one(self):
        """A checkout that is not the pin cannot read like one (round 266)."""
        src = self._checkout(commit=True)
        head = sdk_check.checkout_commit(src)
        line = sdk_check.checkout_line(src)
        if head != sdk_check.pinned_commit()[:7]:
            self.assertIn("not the ones a push prints", line)
            self.assertIn(head, line)
            self.assertIn(sdk_check.pinned_commit()[:7], line)

    def test_a_git_that_cannot_be_run_answers_nothing(self):
        """``rev-parse`` missing or refusing: no history, said by the line."""
        src = self._checkout(commit=True)
        saved = sdk_check.subprocess.run

        def refuse(*_args, **_kwargs):
            raise OSError("no git here")

        sdk_check.subprocess.run = refuse
        try:
            self.assertEqual("", sdk_check.checkout_commit(src))
        finally:
            sdk_check.subprocess.run = saved

    def test_no_workflow_at_all_says_which_checkout_this_is(self):
        """A copy of the tools without the workflow: the run says so."""
        src = self._checkout(commit=True)
        head = sdk_check.checkout_commit(src)
        saved = sdk_check.pinned_commit
        sdk_check.pinned_commit = lambda path=None: ""
        try:
            line = sdk_check.checkout_line(src)
        finally:
            sdk_check.pinned_commit = saved
        self.assertIn("pins no commit", line)
        self.assertIn(head, line)

    def test_the_repositorys_workflow_names_the_commit_the_document_names(self):
        """The same rule ``test_workflows`` holds, read from this side."""
        pin = sdk_check.pinned_commit()
        self.assertRegex(pin, r"^[0-9a-f]{40}$")
        with open(os.path.join(ROOT, "docs", "ida-9.5-api-check.md"),
                  encoding="utf-8") as handle:
            self.assertIn(pin[:7], handle.read())


if __name__ == "__main__":
    unittest.main()
