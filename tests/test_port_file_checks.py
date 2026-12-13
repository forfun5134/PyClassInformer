"""Every way a port file can be refused, and the one that got through (round 180).

`pci_port.document_problem()` is the gate in front of the write: a report, a
file of saved options or another tool's JSON has to be refused *before* a name
is written, and the sentence has to say what is wrong.  It has seventeen
refusals and five of them had never been reached by the suite -- the format
version, the list of vftables, an entry without a class, an entry without slots,
and an entry whose slot count does not match its slots.

Asking the question turned up a defect of a kind this file warns about itself:
the row numbers are checked with an explicit `isinstance(..., bool)` guard,
because "True is an int in Python and a flag is not an address" -- but the two
*version* checks had no such guard, so a document saying
`"format_version": true` was accepted as version 1, in `document_problem()` and
in `document_from_report()` both.  `is_a_version()` is now the one place that
rule is written, and both read it -- the options file's own function, named by
the port file (round 194: this paragraph was a round early, the rule was written
twice until then).

The last test here is a gate rather than a case: it counts the refusal
sentences in the source and requires the table to reach every one of them, so a
new refusal cannot be added without a case that reaches it.
"""

import ast
import inspect
import json
import unittest

import harness
import pyclassinformer.pci_port as pci_port
import pyclassinformer.pci_report as pci_report

KIND = pci_port.KIND


def document(**changes):
    base = {"format": KIND, "format_version": 1, "vftables": []}
    base.update(changes)
    return base


ROW = {"vftable": 0x1000, "class": "Dog", "slots": 1,
       "methods": [{"name": "Dog::speak"}]}


def row(**changes):
    entry = dict(ROW)
    entry.update(changes)
    return entry


#: ``(name, document, the words the refusal has to carry)`` -- one case per
#: ``return`` of `document_problem()`, in the order the function asks
CASES = (
    ("not an object", ["a list, not a document"], "the document is not a JSON object"),
    ("no format marker", {"format_version": 1, "vftables": []},
     "it is not a PyClassInformer port file"),
    ("no version", document(format_version="1"), "it has no format_version"),
    ("a newer version", document(format_version=pci_port.FORMAT_VERSION + 1),
     "it was written by a newer version"),
    ("no vftables", document(vftables={"a": 1}), "it has no list of vftables"),
    ("an entry that is not an object", document(vftables=["Dog"]),
     "vftable entry 0 is not an object"),
    ("an entry without a class", document(vftables=[{"slots": 0, "methods": []}]),
     "vftable entry 0 has no class"),
    ("an entry without slots", document(vftables=[{"class": "Dog"}]),
     "vftable entry 0 has no slots"),
    ("a slot count that is not the number of slots",
     document(vftables=[row(slots=3)]), "vftable entry 0 says 3 slots and carries 1"),
    ("a comment that is not text", document(vftables=[row(comment=7)]),
     "vftable entry 0 has a comment that is not text"),
    ("a bases list that is not names", document(vftables=[row(bases=[1])]),
     "vftable entry 0 has a bases list that is not a list of class names"),
    ("text that is not text", document(vftables=[row(mangled=7)]),
     "vftable entry 0 has a mangled that is not text"),
    ("a number that is not a number", document(vftables=[row(vftable=True)]),
     "vftable entry 0 has a vftable that is not a number"),
    ("a flag that is not a flag", document(vftables=[row(library="yes")]),
     "vftable entry 0 has a library that is not true or false"),
    ("a slot without a name", document(vftables=[row(methods=[{"ea": 1}])]),
     "vftable entry 0 has a slot without a name"),
    ("slot text that is not text",
     document(vftables=[row(methods=[{"name": "Dog::speak", "signature": 7}])]),
     "vftable entry 0 has a slot whose signature is not text"),
    ("a slot flag that is not a flag",
     document(vftables=[row(methods=[{"name": "Dog::speak", "pure": "yes"}])]),
     "vftable entry 0 has a slot whose pure is not true or false"),
)


class EveryRefusal(unittest.TestCase):

    def test_the_good_document_is_quiet(self):
        self.assertEqual("", pci_port.document_problem(document(vftables=[row()])))

    def test_every_refusal_is_reached_and_says_what_is_wrong(self):
        seen = set()
        for name, value, words in CASES:
            answer = pci_port.document_problem(value)
            self.assertNotEqual("", answer, name)
            self.assertIn(words, answer, name)
            seen.add(answer)
        self.assertEqual(len(CASES), len(seen), "two cases produce one sentence")

    def test_a_document_with_walk_stopped_at_none_is_a_document(self):
        """``None`` is how the port says this slot walk ran to the end."""
        self.assertEqual("", pci_port.document_problem(
            document(vftables=[row(walk_stopped_at=None)])))


class TheFileThisPluginWrites(unittest.TestCase):
    """The round trip: the port file of a real parse is a port file."""

    def test_a_written_port_file_is_read_back(self):
        image, _expected = harness.build(harness.SI_CLASSES)
        result = harness.quiet(harness.parse, image)
        document = json.loads(pci_port.build_document(result))
        self.assertEqual("", pci_port.document_problem(document))
        self.assertTrue(document["vftables"], "the port file has no vftables")


class TheKeysNobodyReads(unittest.TestCase):
    """A key this version does not read is a field the analyst thought travelled.

    The format is open in both directions, so an unknown key is *ignored* and
    the file is applied (round 122) -- but it was ignored in silence, and a slot
    whose ``"signature"`` is spelled ``"siganature"`` is a slot with no
    signature, which is the one comparison that keeps a name off a slot that
    holds another method (round 121).  One line per place now says which keys
    were not read and which ones are (round 242).
    """

    def document_of_the_dog(self):
        return json.loads(pci_port.build_document(
            harness.quiet(harness.parse, harness.build(harness.SI_CLASSES)[0])))

    def test_the_written_file_has_nothing_to_say(self):
        self.assertEqual([], pci_port.keys_not_read(self.document_of_the_dog()))

    def test_a_converted_report_has_nothing_to_say(self):
        image, _expected = harness.build(harness.SI_CLASSES, x64=True)
        result = harness.quiet(harness.parse, image)
        report = json.loads(pci_report.build_json(result))
        document, why_not = pci_port.document_from_report(report)
        self.assertEqual("", why_not)
        self.assertEqual([], pci_port.keys_not_read(document))

    def test_the_three_places_are_three_answers(self):
        document = self.document_of_the_dog()
        document["future_key"] = 1
        document["vftables"][0]["later"] = 2
        document["vftables"][0]["methods"][0]["siganature"] = "@UEAAXXZ"
        self.assertEqual([("the port file", "file", ["future_key"]),
                          ("vftable entry 0", "vftable", ["later"]),
                          ("slot 0 of vftable entry 0", "slot", ["siganature"])],
                         pci_port.keys_not_read(document))

    def test_a_slot_key_is_said_and_the_file_is_still_applied(self):
        """The typo does not cost the file: it costs the analyst a sentence."""
        image, _expected = harness.build(harness.SI_CLASSES)
        result = harness.quiet(harness.parse, image)
        document = json.loads(pci_port.build_document(result))
        slot = document["vftables"][0]["methods"][0]
        slot["siganature"] = slot.pop("signature")
        self.assertEqual("", pci_port.document_problem(document))
        counters, out = harness.capture_stdout(pci_port.apply_document, document, result)
        self.assertIn("slot 0 of vftable entry 0 has a key this version does not "
                      "read ('siganature')", out)
        self.assertIn("a slot carries name, method, signature", out)
        # the file still matches: a typo costs a sentence, not the port
        self.assertEqual(len(document["vftables"]), counters["vftables"])
        self.assertEqual(0, counters["unmatched"])

    def test_the_file_and_the_vftable_name_the_keys_they_do_read(self):
        document = self.document_of_the_dog()
        document["future_key"] = 1
        document["vftables"][0]["later"] = 2
        out = harness.capture_stdout(pci_port._say_keys_not_read, document)[1]
        self.assertIn("the port file has a key this version does not read "
                      "('future_key')", out)
        self.assertIn("the file carries format, format_version, generated", out)
        self.assertIn("vftable entry 0 has a key this version does not read "
                      "('later')", out)
        self.assertIn("a vftable carries class, mangled, comment", out)

    def test_a_document_of_the_wrong_shape_is_not_a_crash(self):
        """``apply_document()`` refuses these first; this reader must not raise.

        ``keys_not_read()`` is the one part of the apply that looks at *every*
        key of the document, so a caller that skipped the gate would meet the
        first damaged entry here.  It answers "no keys to speak of" instead --
        the same promise ``document_problem()`` makes for the fields (round 93).
        """
        for document in ([], {}, {"vftables": "Dog"}, {"vftables": ["Dog"]},
                         {"vftables": [{"methods": "Dog"}]},
                         {"vftables": [{"methods": ["Dog"]}]}):
            self.assertEqual([], pci_port.keys_not_read(document), repr(document))
            self.assertEqual(
                "", harness.capture_stdout(pci_port._say_keys_not_read, document)[1],
                repr(document))

    def test_two_keys_in_one_place_are_one_line(self):
        document = self.document_of_the_dog()
        document["vftables"][0]["methods"][0]["a_key"] = 1
        document["vftables"][0]["methods"][0]["another_key"] = 2
        out = harness.capture_stdout(pci_port._say_keys_not_read, document)[1]
        self.assertEqual(1, out.count("Warning:"), out)
        self.assertIn("has 2 keys this version does not read", out)
        self.assertIn("they are not applied", out)


class AVersionIsNotAFlag(unittest.TestCase):
    """``True == 1``, and neither of the two version checks was guarded."""

    def test_the_port_file(self):
        self.assertEqual("it has no format_version",
                         pci_port.document_problem(document(format_version=True)))

    def test_the_report(self):
        report = {"tool": pci_port.REPORT_TOOL, "format_version": True,
                  "vftables": []}
        self.assertEqual("the report has no format_version",
                         pci_port.document_from_report(report)[1])

    def test_the_rule_itself(self):
        for value, expected in ((1, True), (0, True), (True, False), (False, False),
                                (1.0, False), ("1", False), (None, False)):
            self.assertEqual(expected, pci_port.is_a_version(value), repr(value))

    def test_the_two_files_share_the_one_rule(self):
        """One body, not two spellings of the same sentence.

        Round 180 wrote the rule twice (the options file and the port file) and
        the paragraph above claimed one place; round 194 made the claim true
        with an alias, ``is_a_version = pci_config.is_a_version``
        (`pci_port.py:1007`), and this test compared the two names with
        ``assertIs``.

        Round 210 found that identity is not the claim that survives a reload.
        ``ida_idaapi.require()`` reloads the module it is given -- the package
        calls it in the twenty places `sdk_check` lists -- so after any reload
        of ``pci_config`` the port file's alias names the function of the
        *previous* module, while the rule is still written once.  Harmless for
        a pure rule; a shuffled run of the suite is where it showed (seed 4,
        where this file landed after a test that reloads the plugin).  What is
        checked now is the thing round 194 was about: the port file may *name*
        the rule, and it may not write it again.
        """
        import pyclassinformer.pci_config as pci_config
        with open(pci_port.__file__, encoding="utf-8") as handle:
            source = handle.read()
        self.assertEqual([], [node.name for node in ast.parse(source).body
                              if isinstance(node, ast.FunctionDef)
                              and node.name == "is_a_version"],
                         "the port file wrote the rule again")
        self.assertIn("is_a_version = pci_config.is_a_version", source)
        self.assertEqual(pci_config.is_a_version(1), pci_port.is_a_version(1))


class TheTableIsTheFunction(unittest.TestCase):
    """Every ``return`` of `document_problem()` has a case above."""

    def test_no_refusal_is_left_untested(self):
        source = inspect.getsource(pci_port.document_problem)
        returns = [node for node in ast.walk(ast.parse(source))
                   if isinstance(node, ast.Return)]
        refusals = [node for node in returns
                    if not (isinstance(node.value, ast.Constant)
                            and node.value.value == "")]
        self.assertEqual(len(CASES), len(refusals),
                         "the table has %d cases and the function %d refusals"
                         % (len(CASES), len(refusals)))


if __name__ == "__main__":
    unittest.main()
