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

import contextlib
import io
import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "tools"))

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

    def test_what_is_not_a_number_stays_unresolved(self):
        self.assertIsNone(sdk_check._eval("(ea_t)(-1)", {}))        # BADADDR
        self.assertIsNone(sdk_check._eval("uval_t(-1)", {}))        # BADIDX
        self.assertIsNone(sdk_check._eval("SOMETHING_UNKNOWN", {}))
        self.assertIsNone(sdk_check._eval("", {}))


class TestHeaderReader(unittest.TestCase):
    """`#define`, `enum` (explicit *and* implicit members) and `const` blocks."""

    def setUp(self):
        self.root = tempfile.mkdtemp()
        include = os.path.join(self.root, "include")
        os.makedirs(include)
        with open(os.path.join(include, "pro.h"), "w") as f:
            f.write("#define IDA_SDK_VERSION      950\n"
                    "#define BADADDR ea_t(-1)  ///< this value is used for 'bad address'\n")
        with open(os.path.join(include, "kernwin.hpp"), "w") as f:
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

    def test_a_cast_is_not_a_number(self):
        self.assertNotIn("BADADDR", sdk_check._header_constants(self.sdk))


class TestCitationRule(unittest.TestCase):
    def test_a_blank_or_brace_line_is_a_wrong_citation(self):
        for text in ("", "   ", "{", "}", "};", "  };"):
            self.assertTrue(sdk_check.BLANKISH.match(text), text)
        for text in ("int x;", "  ///< comment", "struct udm_t",
                     "  },  ///< a member, not a brace"):
            self.assertFalse(sdk_check.BLANKISH.match(text), text)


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


if __name__ == "__main__":
    unittest.main()
