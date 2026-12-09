"""The same database, 32-bit and 64-bit (round 177).

The suite runs at one pointer width -- 241 fixture builds at 64 bits and 11 at
32 bits, and the eleven are all in `test_rtti`, `test_ida_compat`, `test_utils`
and `test_ida_9_5_api`.  The report, the port file, the comments and the result
list had never seen a 32-bit database, which is the shape of an *unknown* rather
than of a doubt: nobody had asked, so nobody knew.

The two widths differ in exactly three things the parser reads, and this file
holds them apart from the things that must not differ:

* the locator's signature is 1 on x64 and 0 on x86 (`msvc_rtti.py` checks it);
* a 64-bit locator has a `pSelf` field, and a 32-bit one has not;
* every address is half the size, and `imagebase` is `0x400000` rather than
  `0x140000000`.

What must *not* differ is the answer: the classes, their methods, the hierarchy
paths, the summary counts and the rows of every writer.  A class that is found
at one width and lost at the other would be a real defect, and nothing in the
suite would have said so before this file existed.
"""

import json
import unittest

import harness

import pyclassinformer.lib_classes_checker as libchk
import pyclassinformer.pci_port as pci_port
import pyclassinformer.pci_report as pci_report


class BothWidths(unittest.TestCase):
    """The same fixture, parsed twice, at the two pointer widths."""

    def parse(self, x64):
        image, expected = harness.build(harness.MI_CLASSES, x64=x64)
        result = harness.quiet(harness.parse, image)
        libchk.set_libflag(result)
        return image, json.loads(pci_report.build_json(result))

    def both(self):
        x64 = self.parse(True)
        x86 = self.parse(False)
        return x64, x86

    def rows(self):
        """``{(class, offset): row}`` for the two widths' JSON reports."""
        return [{ (row["class"], row["offset"]): row for row in doc["vftables"]}
                for _image, doc in self.both()]

    def test_the_same_classes_and_methods_are_found(self):
        x64, x86 = self.rows()
        self.assertEqual(sorted(x64), sorted(x86))
        for key in x64:
            self.assertEqual([method["name"] for method in x64[key]["methods"]],
                             [method["name"] for method in x86[key]["methods"]],
                             key)

    def test_the_summary_counts_are_the_same(self):
        x64, x86 = self.both()
        self.assertEqual(x64[1]["summary"], x86[1]["summary"])

    def test_the_architecture_is_the_one_that_was_parsed(self):
        x64, x86 = self.both()
        self.assertEqual("x64", x64[1]["architecture"])
        self.assertEqual("x86", x86[1]["architecture"])
        self.assertEqual(0x140000000, x64[1]["imagebase"])
        self.assertEqual(0x400000, x86[1]["imagebase"])

    def test_the_locator_signature_is_the_pointer_width(self):
        """``COL::signature`` is 1 on x64 and 0 on x86 -- and is checked."""
        x64, x86 = self.rows()
        for key in x64:
            self.assertEqual(1, x64[key]["signature"], key)
            self.assertEqual(0, x86[key]["signature"], key)

    def test_only_the_64_bit_locator_names_itself(self):
        """``pSelf`` is a 64-bit field; the 32-bit locator has no such pointer."""
        x64, x86 = self.rows()
        for key in x64:
            self.assertIsNotNone(x64[key]["self"], key)
            self.assertIsNone(x86[key]["self"], key)

    def test_the_hierarchy_paths_are_the_same(self):
        x64, x86 = self.rows()
        for key in x64:
            self.assertEqual(x64[key]["all_hierarchy_paths"],
                             x86[key]["all_hierarchy_paths"], key)
            self.assertEqual(x64[key]["num_base_classes"],
                             x86[key]["num_base_classes"], key)

    def test_every_writer_writes_the_same_rows(self):
        """The CSV, the text report and the JSON agree, at either width."""
        seen = []
        for x64 in (True, False):
            image, doc = self.parse(x64)
            result = harness.quiet(harness.parse, image)
            csv_rows = [line for line in pci_report.build_csv(result).splitlines()
                        if line.strip()][1:]            # the first line is the header
            text = pci_report.build_text(result)
            seen.append((len(csv_rows), [row["class"] for row in doc["vftables"]],
                         text))
        self.assertEqual(seen[0][0], seen[1][0])
        self.assertEqual(seen[0][1], seen[1][1])
        for name in set(seen[0][1]):
            self.assertIn(name, seen[1][2], "the text report lost %s at x86" % name)

    def test_the_port_file_round_trips_at_both_widths(self):
        """The port file names the classes, and the same names at either width."""
        names = []
        for x64 in (True, False):
            image, doc = self.parse(x64)
            result = harness.quiet(harness.parse, image)
            document = json.loads(pci_port.build_document(result))
            names.append(sorted({row["class"] for row in document["vftables"]}))
            self.assertTrue(names[-1], "no classes to port at x64=%s" % x64)
        self.assertEqual(names[0], names[1])


if __name__ == "__main__":
    unittest.main()
