"""Tests of the JSON/CSV/text report writers."""

import csv
import io
import json
import os
import shutil
import tempfile
import unittest

import harness


class TestReport(unittest.TestCase):

    def setUp(self):
        self.img, self.expected = harness.build(harness.MI_CLASSES, x64=True)
        self.result = harness.quiet(harness.parse, self.img)
        import pyclassinformer.lib_classes_checker as libchk
        libchk.set_libflag(self.result)
        import pyclassinformer.pci_report as pci_report
        self.report = pci_report
        self.tmpdir = tempfile.mkdtemp(prefix="pci_test_")

    def tearDown(self):
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    # ------------------------------------------------------------------
    def test_json_structure(self):
        doc = json.loads(self.report.build_json(self.result))
        self.assertEqual(doc["tool"], "PyClassInformer")
        self.assertEqual(doc["format_version"], self.report.FORMAT_VERSION)
        self.assertEqual(doc["architecture"], "x64")
        self.assertEqual(doc["plugin_version"], self.report.PLUGIN_VERSION)
        self.assertEqual(doc["ida_version"], "9.5")
        self.assertEqual(doc["imagebase"], self.img.imagebase)
        self.assertGreaterEqual(len(doc["vftables"]), 4)

        by_name = {}
        for entry in doc["vftables"]:
            by_name.setdefault(entry["class"], []).append(entry)
        self.assertEqual(set(by_name), {"Base1", "Base2", "Derived"})

        derived = sorted(by_name["Derived"], key=lambda e: e["offset"])
        self.assertEqual([e["offset"] for e in derived], [0, 8])
        self.assertEqual(derived[0]["vftable"], self.expected["vftables"] and
                         [ea for ea, info in self.expected["vftables"].items()
                          if info["class"] == "Derived" and info["offset"] == 0][0])
        self.assertEqual(derived[0]["col"], [info["col"] for info in self.expected["vftables"].values()
                                             if info["class"] == "Derived" and info["offset"] == 0][0])
        self.assertEqual(derived[0]["class_hierarchy_descriptor"]["ea"],
                         self.expected["classes"]["Derived"]["chd"])
        self.assertEqual(derived[0]["type_descriptor"]["ea"],
                         self.expected["classes"]["Derived"]["td"])
        self.assertEqual(derived[0]["type_descriptor"]["mangled"], ".?AVDerived@@")
        self.assertEqual(derived[0]["num_base_classes"], 3)
        self.assertTrue(derived[0]["flag_names"] == ["MULTINH"])
        self.assertEqual(len(derived[0]["methods"]), 2)
        self.assertEqual(derived[1]["hierarchy"][0][0]["class"], "Derived")
        self.assertEqual(derived[1]["hierarchy"][0][1]["class"], "Base2")

        # the owner and the RVA say which class and which row this is; the
        # text report shows the same two values in its vftable line
        self.assertEqual(derived[0]["owner"], "Derived")
        self.assertEqual(derived[1]["owner"], "Base2")
        for entry in doc["vftables"]:
            self.assertEqual(entry["rva"], entry["vftable"] - doc["imagebase"])

    def test_json_is_valid_for_empty_result(self):
        doc = json.loads(self.report.build_json({}))
        self.assertEqual(doc["vftables"], [])
        self.assertEqual(doc["summary"]["vftables"], 0)

    def test_hierarchy_column_is_the_comment_text(self):
        """The column has no trailing ';' and matches the annotation text."""
        u = self.report.get_utils()
        texts = {(col.name, col.offset): self.report.hierarchy_summary(col, self.result, u)
                 for col in self.result.values()}
        self.assertEqual(texts[("Base1", 0)], "Base1")
        self.assertEqual(texts[("Derived", 0)], "Derived: Base1")
        self.assertFalse(any(text.endswith(";") for text in texts.values()), texts)

    def test_hierarchy_column_names_the_owning_base_class(self):
        """The vftable of a base subobject is grouped with its base class."""
        u = self.report.get_utils()
        cols = [col for col in self.result.values()
                if col.name == "Derived" and col.offset == 0x8]
        self.assertEqual(len(cols), 1)
        self.assertEqual(self.report.hierarchy_summary(cols[0], self.result, u), "Base2")

    def test_csv_header_matches_columns(self):
        rows = list(csv.reader(io.StringIO(self.report.build_csv(self.result))))
        self.assertEqual(rows[0], [c["title"] for c in self.report.COLUMNS])
        self.assertEqual(len(rows) - 1, len(self.result))

    def test_csv_rows_match_chooser_rows(self):
        import pyclassinformer.pci_chooser as pci_chooser
        chooser = pci_chooser.pci_chooser_t("[t]", self.result)
        csv_rows = list(csv.reader(io.StringIO(self.report.build_csv(self.result))))[1:]
        chooser_rows = []
        for i in range(chooser.OnGetSize()):
            chooser_rows.append(chooser.OnGetLine(i))
        u = chooser.u
        expected_rows = []
        for ea in self.report.sorted_vftables(self.result):
            expected_rows.append(self.report.row_values(self.result[ea], self.result, u, vftable=ea))
        self.assertEqual(chooser_rows, expected_rows)
        self.assertEqual(len(csv_rows), len(expected_rows))
        for csv_row, values in zip(csv_rows, expected_rows):
            self.assertEqual(csv_row, values)

    def test_text_report_is_labelled(self):
        """The dump can be pasted into a bug report: every structure is named."""
        text = self.report.build_text(self.result)
        for structure in ("vftable 0x", "COL 0x", "TD 0x", "CHD 0x", "BCD 0x"):
            self.assertIn(structure, text)
        self.assertNotIn("vtable at :", text)
        for field in ("mdisp ", "pdisp ", "vdisp ", "BCA 0x"):
            self.assertIn(field, text)
        self.assertIn("MULTINH", text)
        self.assertIn("2 contained", text)
        self.assertIn("hierarchy: Derived (0,-1,0) -> Base2 (8,-1,0)", text)

    def test_text_report_keeps_the_constant_fields_out(self):
        """A field whose value MSVC always writes is printed only when it
        deviates, so that the dump stays short and an anomaly stays visible."""
        text = self.report.build_text(self.result)
        self.assertNotIn("signature ", text)      # 1 on x64, 0 on x86
        self.assertNotIn("attributes ", text)     # HASPCHD only, and that is implied
        self.assertNotIn("self 0x", text)         # points at the COL itself
        self.assertNotIn("cdOffset", text)        # 0 for a normal class
        # the CHD is named once per vftable, not once per hierarchy entry
        last_block = text.split("vftable 0x")[-1]
        bcd_lines = [line for line in last_block.splitlines() if "BCD " in line]
        self.assertEqual(len(bcd_lines), 3, last_block)
        for line in bcd_lines:
            self.assertNotIn("CHD", line)

    def test_text_report_names_the_subobject_of_a_second_vftable(self):
        """The second vftable of a class belongs to a base class subobject."""
        text = self.report.build_text(self.result)
        self.assertIn("vftable 0x", text)
        self.assertIn("(Derived +0x8, vftable of Base2)", text)
        # the primary vftable is just the class
        self.assertIn(" (Derived): ", text)

    def test_text_report_agrees_with_the_chooser(self):
        """The dump and the list show the same vftables with the same numbers.

        Every vftable row of the chooser must have exactly one line in the
        text report, with the same count of slots, pure methods and ctors.
        """
        import pyclassinformer.pci_chooser as pci_chooser
        text = self.report.build_text(self.result)
        chooser = pci_chooser.pci_chooser_t("[t]", self.result)
        for i in range(chooser.OnGetSize()):
            row = chooser.OnGetLine(i)
            vftable, methods, offset, pure, ctors = row[0], row[1], row[5], row[8], row[9]
            lines = [line for line in text.splitlines()
                     if line.startswith("vftable {} ".format(vftable))]
            self.assertEqual(len(lines), 1, vftable)
            line = lines[0]
            self.assertIn("{} slot{}".format(methods, "" if methods == "1" else "s"), line)
            if pure == "0":
                self.assertNotIn("pure", line)
            else:
                self.assertIn("{} pure".format(pure), line)
            if ctors == "0":
                self.assertNotIn("ctor", line)
            else:
                self.assertIn("{} ctor".format(ctors), line)
            if offset != "0x0":
                self.assertIn("+{}".format(offset), line)

    def test_text_report(self):
        text = self.report.build_text(self.result)
        self.assertIn("PyClassInformer summary", text)
        self.assertIn("Derived", text)
        self.assertIn("Base2", text)

    def test_write_all_formats(self):
        for fmt in ("json", "csv", "txt"):
            path = os.path.join(self.tmpdir, "report." + fmt)
            self.report.write(path, self.result)
            self.assertTrue(os.path.isfile(path))
            self.assertGreater(os.path.getsize(path), 10)
        with open(os.path.join(self.tmpdir, "report.json"), "rb") as f:
            json.loads(f.read().decode("utf-8"))
        with open(os.path.join(self.tmpdir, "report.csv"), "rb") as f:
            # utf-8 BOM for spreadsheet applications
            self.assertTrue(f.read(3) == b"\xef\xbb\xbf")

    def test_export_with_explicit_path(self):
        path = os.path.join(self.tmpdir, "explicit.json")
        self.assertEqual(self.report.export(self.result, path=path), path)
        with open(path, "rb") as f:
            self.assertEqual(json.loads(f.read().decode("utf-8"))["tool"], "PyClassInformer")

    def test_export_unsupported_format(self):
        path = os.path.join(self.tmpdir, "x.bin")
        self.assertIsNone(self.report.export(self.result, path=path))

    def test_export_last(self):
        self.report.remember(self.result)
        path = os.path.join(self.tmpdir, "last.json")
        self.assertEqual(self.report.export_last(path=path), path)

    def test_sorted_vftables_is_deterministic(self):
        order1 = self.report.sorted_vftables(self.result)
        order2 = self.report.sorted_vftables(dict(reversed(list(self.result.items()))))
        self.assertEqual(order1, order2)
        names = [self.result[ea].name for ea in order1]
        self.assertEqual(names, sorted(names))


class TestTextLayout(unittest.TestCase):
    """The fields that are normally constant are printed when they deviate.

    The test builds the objects by hand: a real compiler has to be asked very
    politely to emit a broken locator, and the point here is only what the
    report does with the values it is given.
    """

    def setUp(self):
        from types import SimpleNamespace
        import pyclassinformer.msvc_rtti as msvc_rtti
        self.msvc_rtti = msvc_rtti
        self.saved_u = getattr(msvc_rtti, "u", None)
        msvc_rtti.u = SimpleNamespace(x64=True, PTR_SIZE=8)
        self.SimpleNamespace = SimpleNamespace

    def tearDown(self):
        self.msvc_rtti.u = self.saved_u

    # ------------------------------------------------------------------
    def _render(self, **overrides):
        N = self.SimpleNamespace
        bcd = overrides.pop("bcd", {})
        chd = overrides.pop("chd", {})
        col = {
            "ea": 0x1000, "name": "C", "sig": 1, "offset": 0, "cdOffset": 0,
            "tdea": 0x2000, "chdea": 0x3000, "selfea": 0x1000,
            "td": N(ea=0x2000, class_name="C", demangled="class C", mangled=".?AVC@@"),
            "vfeas": [0x5000], "refeas": [], "libflag": 0, "pure_virtual_count": 0,
        }
        col.update(overrides)
        col["LIBLIB"] = 1
        col["LIBNOTLIB"] = 2
        bcd_values = {"ea": 0x4000, "name": "C", "depth": 0, "mdisp": 0, "pdisp": -1,
                      "vdisp": 0, "tdea": 0x2000, "nb_cbs": 0, "attributes": 0x40,
                      "chdea": 0x3000, "flag_names": "HASPCHD"}
        bcd_values.update(bcd)
        col["bases"] = [N(**bcd_values)]
        chd_values = {"ea": 0x3000, "sig": 0, "attribute": 0, "nb_classes": 1,
                      "bcaea": 0x4000, "flag_names": ""}
        chd_values.update(chd)
        col["chd"] = N(**chd_values)
        col["get_owner_name"] = lambda vftables=None: col["name"]
        col["get_paths_by_offset"] = lambda offset=None: []
        col["get_hierarchy_order"] = lambda: ""
        self.col = N(**col)
        return self.msvc_rtti.rtti_parser.render({0x5000: self.col})

    # ------------------------------------------------------------------
    def test_a_plain_class_is_short(self):
        text = self._render()
        self.assertEqual(len(text.splitlines()), 5, text)
        self.assertIn("vftable 0x5000 (C): ", text)
        self.assertIn("  COL 0x1000: TD 0x2000, CHD 0x3000", text)
        self.assertIn("    CHD 0x3000: 1 entry, BCA 0x4000", text)
        self.assertIn("BCD 0x4000: C, mdisp 0, pdisp -1, vdisp 0, TD 0x2000", text)

    def test_an_unexpected_col_signature_is_printed(self):
        self.assertIn("signature 0x2", self._render(sig=2))

    def test_an_offset_and_a_foreign_self_pointer_are_printed(self):
        text = self._render(offset=0x10, cdOffset=0x20, selfea=0x1234)
        self.assertIn("offset 0x10", text)
        self.assertIn("cdOffset 0x20", text)
        self.assertIn("self 0x1234", text)

    def test_attributes_are_named_without_the_hex_value(self):
        text = self._render(chd={"attribute": 0x1})
        self.assertIn("CHD 0x3000: MULTINH, 1 entry, BCA 0x4000", text)

    def test_an_unnamed_attribute_bit_is_printed_as_a_value(self):
        text = self._render(chd={"attribute": 0x80})
        self.assertIn("0x80", text)

    def test_a_base_class_with_extra_attributes_is_printed(self):
        text = self._render(bcd={"attributes": 0x42})
        self.assertIn("attributes AMBIGUOUS|HASPCHD", text)

    def test_a_base_class_with_a_foreign_chd_is_printed(self):
        text = self._render(bcd={"chdea": 0x3300})
        self.assertIn("CHD 0x3300", text)

    def test_a_hierarchy_path_gets_a_line(self):
        N = self.SimpleNamespace
        path = [N(ea=0x4000 + depth * 0x10, name=name, depth=depth, mdisp=mdisp,
                  pdisp=-1, vdisp=0, tdea=0x2000, nb_cbs=0, attributes=0x40,
                  chdea=0x3000, flag_names="HASPCHD")
                for name, mdisp, depth in (("D", 0, 0), ("B", 0, 1))]
        self._render()
        self.col.get_paths_by_offset = lambda offset=None: [path]
        self.col.get_hierarchy_order = lambda: "D (0,-1,0) -> B (0,-1,0)"
        text = self.msvc_rtti.rtti_parser.render({0x5000: self.col})
        self.assertIn("hierarchy: D (0,-1,0) -> B (0,-1,0)", text)

    def test_a_library_class_is_tagged(self):
        text = self._render(libflag=1)
        self.assertIn("lib, 1 slot", text)


class TestRanges(unittest.TestCase):

    def test_touching_ranges_are_merged(self):
        import pyclassinformer.msvc_rtti as msvc_rtti
        self.assertEqual(msvc_rtti.merge_ranges([(0x10, 0x20), (0x20, 0x30)]),
                         [(0x10, 0x30)])

    def test_disjoint_ranges_are_kept_apart(self):
        import pyclassinformer.msvc_rtti as msvc_rtti
        self.assertEqual(msvc_rtti.merge_ranges([(0x30, 0x40), (0x10, 0x20)]),
                         [(0x10, 0x20), (0x30, 0x40)])

    def test_a_single_range_stays_a_single_range(self):
        import pyclassinformer.msvc_rtti as msvc_rtti
        self.assertEqual(msvc_rtti.merge_ranges([(0x10, 0x20)]), [(0x10, 0x20)])


class TestReportWithoutRTTI(unittest.TestCase):

    def test_export_returns_none(self):
        import pyclassinformer.pci_report as pci_report
        self.assertIsNone(pci_report.export({}, path="/tmp/never.json"))
        self.assertIsNone(pci_report.export_last(path="/tmp/never.json"))


if __name__ == "__main__":
    unittest.main()
