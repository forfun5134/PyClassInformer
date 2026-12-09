"""Names that are not ASCII (round 179).

The C++ this tool looks at can be compiled with non-ASCII identifiers -- MSVC
mangles them as UTF-8 bytes inside `. ?AV...@@` -- and nothing in the suite had
ever used one.  Asking the question found two defects that had been sitting in
plain sight:

* `tests/fakepe.py` sized a type descriptor's allocation with
  ``header + len(mangled) + 1`` and then wrote ``mangled.encode("utf-8")``.  For
  an ASCII name the two agree; for `日本語クラス` the string is 13 characters and
  25 bytes, so the fixture wrote past the block it had reserved and the parser
  read ``.?AV日本語ク`` -- four characters of the name.  Any test that had used
  such a name would have been testing a truncated one.
* `pci_port.MAX_NAME_LENGTH` was compared with ``len(name)``.  ``MAXNAMELEN``
  bounds a ``char`` array (name.hpp:26), so what a database measures is *bytes*:
  a name of 300 Chinese characters is 900 bytes and no ``char[512]`` holds it.
  For ASCII the two measures agree, which is why nothing had noticed.

The plugin's answer to a name it cannot store was already right and stays right:
the report and the port file carry the name whole, and only the write into the
database refuses it -- with the reason.  That is what the last two tests here
hold.
"""

import json
import unittest

import harness

import pyclassinformer.lib_classes_checker as libchk
import pyclassinformer.pci_port as pci_port
import pyclassinformer.pci_report as pci_report

import ida_name

CJK = "日本語クラス"
GREEK = "Ελληνικά"


class ANonAsciiFixture(unittest.TestCase):
    """The synthetic image has to be able to hold the name at all."""

    def setUp(self):
        classes = [{"name": CJK, "bases": [], "vftables": [
            {"offset": 0, "methods": [CJK + "::speak"]}]},
            {"name": GREEK, "bases": [CJK], "vftables": [
                {"offset": 0, "methods": [GREEK + "::μιλώ"]}]}]
        self.img, self.expected = harness.build(classes, x64=True)
        self.result = harness.quiet(harness.parse, self.img)
        libchk.set_libflag(self.result)
        self.doc = json.loads(pci_report.build_json(self.result))

    def by_class(self):
        return {row["class"]: row for row in self.doc["vftables"]}

    def test_the_class_name_is_not_cut(self):
        """The allocation is sized in bytes; sized in characters it cut the name."""
        self.assertEqual({CJK, GREEK}, set(self.by_class()))

    def test_the_type_descriptor_holds_the_whole_mangled_name(self):
        row = self.by_class()[CJK]
        self.assertEqual(".?AV" + CJK + "@@", row["type_descriptor"]["mangled"])

    def test_the_methods_keep_their_names(self):
        row = self.by_class()[CJK]
        self.assertEqual([CJK + "::speak"], [method["name"] for method in row["methods"]])

    def test_the_base_class_name_is_whole(self):
        row = self.by_class()[GREEK]
        self.assertEqual([CJK], [base["class"] for base in row["hierarchy"][0][1:]])

    def test_every_writer_carries_the_name(self):
        text = pci_report.build_text(self.result)
        csv_text = pci_report.build_csv(self.result)
        document = json.loads(pci_port.build_document(self.result))
        self.assertIn(CJK, text)
        self.assertIn(CJK, csv_text)
        self.assertEqual([CJK, GREEK],
                         [row["class"] for row in document["vftables"]])


class TheLengthOfAName(unittest.TestCase):
    """``MAXNAMELEN`` is a ``char`` array, so the measure is bytes."""

    def test_ascii_measures_the_same_either_way(self):
        self.assertFalse(pci_port.name_too_long("a" * pci_port.MAX_NAME_LENGTH))
        self.assertTrue(pci_port.name_too_long("a" * (pci_port.MAX_NAME_LENGTH + 1)))

    def test_the_boundary_is_exclusive(self):
        """511 bytes fit, 512 do not: the array is 512 with the trailing zero."""
        exact = "a" * pci_port.MAX_NAME_LENGTH
        self.assertFalse(pci_port.name_too_long(exact))
        self.assertTrue(pci_port.name_too_long(exact + "a"))

    def test_three_bytes_a_character_is_three_times_the_name(self):
        fitting = "日" * (pci_port.MAX_NAME_LENGTH // 3)
        self.assertFalse(pci_port.name_too_long(fitting))
        self.assertLessEqual(len(fitting) * 3, pci_port.MAX_NAME_LENGTH)
        just_over = "日" * (pci_port.MAX_NAME_LENGTH // 3 + 1)
        self.assertGreater(len(just_over), pci_port.MAX_NAME_LENGTH // 3)
        self.assertGreater(len(just_over.encode("utf-8")), pci_port.MAX_NAME_LENGTH)
        self.assertTrue(pci_port.name_too_long(just_over))

    def test_the_model_refuses_the_same_names(self):
        """The mock's ``set_name()`` models the same ``char[512]``."""
        self.assertFalse(ida_name.set_name(0x140001000, "日" * 171))
        self.assertTrue(ida_name.set_name(0x140001000, "a" * pci_port.MAX_NAME_LENGTH))


class ANameTheDatabaseCannotKeep(unittest.TestCase):
    """Carried by the report, refused by the write, and the reason said."""

    def test_the_characters_are_the_database_s(self):
        """``is_ident()`` is the authority, and this model's ``ida.cfg`` is ASCII."""
        self.assertFalse(pci_port.name_ida_can_keep(CJK))
        self.assertTrue(pci_port.name_ida_can_keep("Dog::speak"))

    def test_the_refusal_says_which_of_the_two_it_is(self):
        sentence = pci_port.refusal_sentence("characters", CJK, 0x140001000)
        self.assertIn("would be stored with '_' in it here", sentence)
        self.assertIn(CJK, sentence)

    def test_the_length_costs_and_the_characters_cost_differently(self):
        long_ascii = "a" * (pci_port.MAX_NAME_LENGTH + 1)
        self.assertIn("bytes", pci_port.refusal_sentence("too_long", long_ascii, 1))
        self.assertNotIn("bytes", pci_port.refusal_sentence("characters", CJK, 1))


if __name__ == "__main__":
    unittest.main()
