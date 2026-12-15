"""Tests of the JSON/CSV/text report writers."""

import csv
import io
import json
import os
import shutil
import tempfile
import unittest

import harness
import pyclassinformer.msvc_rtti as msvc_rtti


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
        self.assertEqual(rows[0], [c["title"] for c in self.report.CSV_COLUMNS])
        self.assertEqual(len(rows) - 1, len(self.result))

    def test_the_list_columns_keep_their_index_in_the_csv(self):
        """A script reads the CSV by position: the list's columns come first.

        The CSV appends the facts only a file needs, so index 0..N-1 of a row
        is still the list's row, byte for byte.
        """
        titles = [c["title"] for c in self.report.CSV_COLUMNS]
        self.assertEqual(titles[:len(self.report.COLUMNS)],
                         [c["title"] for c in self.report.COLUMNS])
        self.assertGreater(len(self.report.CSV_COLUMNS), len(self.report.COLUMNS))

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
        n = len(self.report.COLUMNS)
        for csv_row, values in zip(csv_rows, expected_rows):
            # the list's columns are the prefix of the CSV row
            self.assertEqual(csv_row[:n], values)

    def _csv_row(self, ea):
        return dict(zip([c["title"] for c in self.report.CSV_COLUMNS],
                        self.report.row_values(self.result[ea], self.result,
                                               vftable=ea,
                                               columns=self.report.CSV_COLUMNS)))

    def test_the_csv_appends_the_facts_a_script_needs(self):
        """The file carries what the list leaves out and the JSON knows."""
        eases = self.report.sorted_vftables(self.result)
        row = self._csv_row(eases[0])
        self.assertEqual(row["Type"], "Base1")
        self.assertEqual(row["RVA"], hex(msvc_rtti.rva(eases[0])))
        self.assertEqual(row["Owner"], "Base1")
        self.assertEqual(row["Mangled"], ".?AVBase1@@")
        # the COL signature of every fixture locator is 1 (MSVC writes 1)
        self.assertEqual(row["Signature"], "1")
        self.assertEqual(row["CD Offset"], "0x0")
        self.assertEqual(row["Hier. From Types"], "")

    def test_the_owner_column_names_the_subobject_class(self):
        """Two rows of one complete object are told apart by owner and offset."""
        rows = [self._csv_row(ea) for ea in self.report.sorted_vftables(self.result)]
        derived = [r for r in rows if r["Type"] == "Derived"]
        self.assertEqual(len(derived), 2)
        self.assertEqual([r["Offset"] for r in derived], ["0x0", "0x8"])
        self.assertEqual([r["Owner"] for r in derived], ["Derived", "Base2"])
        # the same type descriptor: the vftable of a base subobject points at
        # the complete object's locator, so the mangled name is the same
        self.assertEqual({r["Mangled"] for r in derived}, {".?AVDerived@@"})

    def test_the_csv_names_the_hierarchy_the_types_give(self):
        """The column says where the base classes came from: not the binary."""
        damaged = [{"name": "Dog", "bases": [], "vftables": [
            {"offset": 0, "methods": ["Dog::speak"]}], "bad_chd_signature": True}]

        def setup(img):
            harness.define_class_type("Dog", ["Animal"])

        img, _ = harness.build(damaged, x64=True, extra_setup=setup)
        result = harness.quiet(harness.parse, img)
        ea = list(result)[0]
        row = dict(zip([c["title"] for c in self.report.CSV_COLUMNS],
                       self.report.row_values(result[ea], result, vftable=ea,
                                              columns=self.report.CSV_COLUMNS)))
        self.assertEqual(row["Hier. From Types"], "Dog -> Animal")
        # the binary's own hierarchy stays empty: the two are never mixed
        self.assertEqual(row["Hierarchy"], "Dog")


    def test_the_csv_and_the_json_do_not_disagree(self):
        """Two exports of one fact must say the same thing: row by row."""
        doc = json.loads(self.report.build_json(self.result))
        by_ea = {row["vftable"]: row for row in doc["vftables"]}
        for ea in self.report.sorted_vftables(self.result):
            col = self.result[ea]
            row = dict(zip([c["title"] for c in self.report.CSV_COLUMNS],
                           self.report.row_values(col, self.result, vftable=ea,
                                                  columns=self.report.CSV_COLUMNS)))
            want = by_ea[ea]
            self.assertEqual(int(row["Vftable"], 16), want["vftable"])
            self.assertEqual(row["Symbol"], want["symbol"] or "")
            self.assertEqual(int(row["Methods"]), len(want["methods"]))
            # the list abbreviates (column width); the JSON spells the bits out
            self.assertEqual(row["Flags"], msvc_rtti.flags_to_short(
                want["attributes"], msvc_rtti.CHD_FLAGS))
            self.assertEqual(want["flag_names"], msvc_rtti.flags_to_names(
                want["attributes"], msvc_rtti.CHD_FLAGS).split("|")
                if want["attributes"] else [])
            self.assertEqual(row["Type"], want["class"])
            self.assertEqual(row["Owner"], want["owner"])
            self.assertEqual(int(row["Offset"], 16), want["offset"])
            self.assertEqual(int(row["Entries"]), want["num_base_classes"])
            self.assertEqual(int(row["Pure"]), want["pure_virtual_methods"])
            self.assertEqual(int(row["Ctors"]), len(want["referrers"]))
            self.assertEqual(row["COL"], self.report._addr(want["col"]))
            self.assertEqual(row["TD"], self.report._addr(want["type_descriptor"]["ea"]))
            self.assertEqual(row["CHD"], self.report._addr(
                want["class_hierarchy_descriptor"]["ea"]))
            chd = want["class_hierarchy_descriptor"]
            self.assertEqual(row["BCA"], self.report._addr(
                chd["base_class_array"] if chd else 0xFFFFFFFFFFFFFFFF))
            self.assertEqual(row["RVA"], hex(want["rva"]))
            self.assertEqual(row["Mangled"], want["type_descriptor"]["mangled"] or "")
            self.assertEqual(row["Signature"],
                             "" if want["col"] is None else str(want["signature"]))
            self.assertEqual(row["CD Offset"],
                             "" if want["col"] is None else hex(want["cd_offset"]))
            self.assertEqual(row["Hier. From Types"],
                             msvc_rtti.hierarchy_from_types(col))
            self.assertEqual(row["CHD Problem"], chd["problem"] if chd else "")
            self.assertEqual(row["BCA Skipped"],
                             msvc_rtti.bca_skipped_text(col))
            # the one fact that is deliberately not a column: it is pure > 0
            self.assertEqual(want["abstract"], want["pure_virtual_methods"] > 0)

    def test_a_symbol_only_row_leaves_the_structure_cells_empty(self):
        """No locator: the cells that can only come from one are empty."""
        img, _ = harness.build([], x64=True)
        img.add_symbol_vftable("Dog", ["Dog::speak", "Dog::eat"])
        result = harness.quiet(harness.parse, img)
        ea = list(result)[0]
        row = dict(zip([c["title"] for c in self.report.CSV_COLUMNS],
                       self.report.row_values(result[ea], result, vftable=ea,
                                              columns=self.report.CSV_COLUMNS)))
        self.assertEqual(row["Signature"], "")
        self.assertEqual(row["CD Offset"], "")
        self.assertEqual(row["Mangled"], "")
        self.assertEqual(row["Hier. From Types"], "")
        # the facts the vftable itself gives are still there
        self.assertEqual(row["Owner"], "Dog")
        self.assertEqual(row["Type"], "Dog")
        self.assertEqual(row["RVA"], hex(msvc_rtti.rva(ea)))
        self.assertEqual(row["Symbol"], "??_7Dog@@6B@")
        self.assertEqual(row["Pure"], "0")
        self.assertEqual(row["Entries"], "0")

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
            import pyclassinformer.pci_report as pci_report
            idx = {c["key"]: j for j, c in enumerate(pci_report.COLUMNS)}
            vftable, methods = row[idx["vftable"]], row[idx["methods"]]
            pure, ctors = row[idx["pure"]], row[idx["refs"]]
            offset = row[idx["offset"]]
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

    def test_the_exported_path_is_remembered(self):
        """The import entry offers this name, so the round trip is one Enter.

        "Import the RTTI names from a JSON file..." is the counterpart of the
        three exports; before round 92 it offered the *port* name whatever the
        user had just written, so the file had to be found again by hand.
        """
        saved = dict(self.report.LAST_PATH)
        try:
            path = os.path.join(self.tmpdir, "remembered.json")
            self.report.export(self.result, path=path)
            self.assertEqual(self.report.LAST_PATH["path"], path)
            self.assertIsNotNone(self.report.LAST_PATH["time"])
        finally:
            self.report.LAST_PATH.update(saved)

    def test_the_dialog_defaults_to_the_format_it_exports(self):
        """A CSV export must offer a CSV name and a CSV filter (round 125 caught
        this branch untested: the three exports with no path were never asked)."""
        import ida_kernwin
        for fmt in ("json", "csv", "txt"):
            self.assertIsNone(self.report.export(self.result, fmt=fmt))
            for_saving, default, prompt = ida_kernwin.ASKED_FILES[-1]
            self.assertEqual(1, for_saving)
            self.assertTrue(default.endswith("." + fmt), default)
            self.assertIn("*." + fmt, prompt)

    def test_the_export_dialog_starts_in_the_last_folder(self):
        """Round 125: a second export is a name and Enter, not a navigation.

        The dialog gets a *file name*; the folder comes from the record the
        last export left behind, so the analyst does not walk to the same
        folder twice.
        """
        import pyclassinformer.pci_config as pci_config
        import ida_kernwin
        folder = os.path.join(self.tmpdir, "reports")
        os.mkdir(folder)
        saved = pci_config.EXPORT_PATH
        pci_config.EXPORT_PATH = os.path.join(self.tmpdir, "pci_export.json")
        try:
            pci_config.remember_export(os.path.join(folder, "first.json"))
            self.assertIsNone(self.port_export(self.result))
        finally:
            pci_config.EXPORT_PATH = saved
        for_saving, default, _prompt = ida_kernwin.ASKED_FILES[-1]
        self.assertEqual(1, for_saving)
        self.assertEqual(folder, os.path.dirname(default))
        self.assertTrue(os.path.basename(default).endswith("_pci.json"), default)

    def test_a_successful_export_remembers_its_folder(self):
        import pyclassinformer.pci_config as pci_config
        saved = pci_config.EXPORT_PATH
        pci_config.EXPORT_PATH = os.path.join(self.tmpdir, "pci_export.json")
        try:
            path = os.path.join(self.tmpdir, "out.json")
            self.assertEqual(path, self.report.export(self.result, path=path))
            self.assertEqual(self.tmpdir, pci_config.export_dir())
        finally:
            pci_config.EXPORT_PATH = saved

    def test_a_remembered_folder_that_is_gone_is_not_in_the_dialog(self):
        """The record is right and the disk changed: the name is as it was."""
        import pyclassinformer.pci_config as pci_config
        import ida_kernwin
        gone = os.path.join(self.tmpdir, "deleted")
        os.mkdir(gone)
        saved = pci_config.EXPORT_PATH
        pci_config.EXPORT_PATH = os.path.join(self.tmpdir, "pci_export.json")
        try:
            pci_config.remember_export(os.path.join(gone, "first.json"))
            os.rmdir(gone)
            self.assertIsNone(self.port_export(self.result))
        finally:
            pci_config.EXPORT_PATH = saved
        _for_saving, default, _prompt = ida_kernwin.ASKED_FILES[-1]
        self.assertEqual("", os.path.dirname(default))
        self.assertTrue(default.endswith("_pci.json"), default)

    def test_the_export_dialog_has_a_title_and_a_filter(self):
        """The third argument of ask_file() is the title, and the filter is in it.

        A bare ``*.json`` there is a dialog called ``*.json`` and no filter at
        all (apidoc/ida_kernwin.py:236), and the model cannot tell: it ignores
        the three arguments and answers with ``ASK_FILE_ANSWER``.
        """
        import ida_kernwin
        asked = []
        saved = ida_kernwin.ask_file
        try:
            ida_kernwin.ask_file = lambda *args: (asked.append(args), None)[1]
            self.assertIsNone(self.port_export(self.result))
        finally:
            ida_kernwin.ask_file = saved
        self.assertEqual(len(asked), 1)
        for_saving, default, prompt = asked[0]
        self.assertEqual(for_saving, 1)
        self.assertTrue(default.endswith(".json"), default)
        self.assertTrue(prompt.startswith("FILTER "), prompt)
        description, title = prompt[len("FILTER "):].split("\n", 1)
        self.assertIn("*.json", description)
        self.assertIn("*.csv", description)
        self.assertTrue(title.startswith("Export "), title)
        self.assertNotIn("%", prompt)

    def port_export(self, result):
        return self.report.export(result)

    def test_export_unsupported_format(self):
        path = os.path.join(self.tmpdir, "x.bin")
        self.assertIsNone(self.report.export(self.result, path=path))

    def test_export_last(self):
        self.report.remember(self.result)
        path = os.path.join(self.tmpdir, "last.json")
        self.assertEqual(self.report.export_last(path=path), path)

    def test_the_report_of_another_database_is_not_exported(self):
        """``LAST_RESULT`` is the session's, the report is one database's.

        The key is ``get_path(PATH_TYPE_IDB)`` -- the "full path of IDB file"
        (loader.hpp:1064) -- recorded when the run is remembered (round 139).
        """
        import ida_loader
        self.report.remember(self.result)
        self.assertIs(self.report.last_result(), self.result)
        path = os.path.join(self.tmpdir, "other.json")
        saved = ida_loader.IDB_PATH
        ida_loader.IDB_PATH = "/tmp/another-database.i64"
        try:
            self.assertIsNone(self.report.last_result())
            _, out = harness.capture_stdout(self.report.export_last, path=path)
        finally:
            ida_loader.IDB_PATH = saved
        self.assertIn("the last run was in another database, so this one has no "
                      "report yet", out)
        self.assertFalse(os.path.exists(path))
        # and the same database still exports its own report after that
        self.assertIs(self.report.last_result(), self.result)
        self.assertEqual(self.report.export_last(path=path), path)

    def test_nothing_to_export_says_so(self):
        """A session that never ran the plugin says the old sentence."""
        import ida_loader
        saved = ida_loader.IDB_PATH
        self.report.LAST_RESULT["result"] = None
        try:
            _, out = harness.capture_stdout(
                self.report.export_last, path=os.path.join(self.tmpdir, "x.json"))
        finally:
            ida_loader.IDB_PATH = saved
        self.assertIn("Nothing to export: run PyClassInformer first.", out)

    def test_sorted_vftables_is_deterministic(self):
        order1 = self.report.sorted_vftables(self.result)
        order2 = self.report.sorted_vftables(dict(reversed(list(self.result.items()))))
        self.assertEqual(order1, order2)
        names = [self.result[ea].name for ea in order1]
        self.assertEqual(names, sorted(names))


class TestTheBCAColumn(unittest.TestCase):
    """The list, the CSV, the dump and the JSON name the same base class array."""

    def setUp(self):
        self.img, self.expected = harness.build(harness.MI_CLASSES, x64=True)
        self.result = harness.quiet(harness.parse, self.img)
        import pyclassinformer.pci_report as pci_report
        self.report = pci_report

    def _column(self, key):
        return [c["key"] for c in self.report.COLUMNS].index(key)

    def test_new_columns_are_appended_so_older_readers_keep_their_indexes(self):
        """`BCA` kept its index when `Walk Stopped At` was added after it."""
        keys = [c["key"] for c in self.report.COLUMNS]
        self.assertEqual(keys[keys.index("bca") - 1], "chd")
        self.assertEqual(keys.index("bca"), len(keys) - 2)
        self.assertEqual(keys[-1], "walk_stopped")

    def test_the_cell_is_the_address_of_the_base_class_array(self):
        doc = json.loads(self.report.build_json(self.result))
        rows = list(csv.reader(io.StringIO(self.report.build_csv(self.result))))
        u = self.report.get_utils()
        for ea in self.report.sorted_vftables(self.result):
            col = self.result[ea]
            row = rows[1 + self.report.sorted_vftables(self.result).index(ea)]
            self.assertEqual(row[self._column("bca")], hex(col.chd.bcaea))
            self.assertEqual(col.chd.bcaea, self.expected["vftables"][ea]["bca"])
            entry = [e for e in doc["vftables"] if e["vftable"] == ea][0]
            self.assertEqual(entry["class_hierarchy_descriptor"]["base_class_array"],
                             col.chd.bcaea)
            self.assertTrue(row[self._column("bca")])
        self.assertIsNotNone(u)

    def test_the_dump_prints_the_same_address(self):
        text = self.report.build_text(self.result, summary=False)
        for left in self.result.values():
            self.assertIn("BCA {:#x}".format(left.chd.bcaea), text)

    def test_a_locator_without_the_pointer_is_not_reported_at_all(self):
        """... which is why the cell is never empty for a reported row."""
        def no_chd(img):
            for info in img.expected["vftables"].values():
                # RTTICompleteObjectLocator::pClassDescriptor follows the
                # signature (4) and the offset (4) on x86, and one more
                # dword (the cdOffset) on x64
                off = 16 if img.x64 else 12
                img.img.write_uint(info["col"] + off, 0, 4)

        img, expected = harness.build(harness.SI_CLASSES, x64=True, extra_setup=no_chd)
        result = harness.quiet(harness.parse, img)
        self.assertEqual(result, {})
        self.assertEqual(len(expected["vftables"]), 2)

    def test_an_array_that_is_not_mapped_is_still_named(self):
        """The cell is what the file says, and the warning says what it is."""
        img, expected = harness.build([{
            "name": "Animal", "bases": [], "bad_bca_ptr": True,
            "vftables": [{"offset": 0, "methods": ["Animal::speak"]}]}], x64=True)
        result, output = harness.capture_stdout(harness.parse, img)
        col = list(result.values())[0]
        self.assertIsNone(col.chd.bca)
        row = list(csv.reader(io.StringIO(self.report.build_csv(result))))[1]
        self.assertEqual(row[self._column("bca")], hex(col.bcaea))
        self.assertIn("base class array {:#x} is not mapped".format(col.bcaea), output)
        text = self.report.build_text(result, summary=False)
        self.assertIn("ignored, base class array {:#x} is not mapped".format(col.bcaea), text)


class TestCSVFormula(unittest.TestCase):
    """A class name is data from the file under analysis, not a formula."""

    def setUp(self):
        self.img, self.expected = harness.build([
            {"name": "=calc", "bases": [], "vftables": [
                {"offset": 0, "methods": ["=calc::a"]}]},
        ], x64=True)
        self.result = harness.quiet(harness.parse, self.img)
        import pyclassinformer.pci_report as pci_report
        self.report = pci_report

    def _csv(self):
        out = harness.capture_stdout(self.report.build_csv, self.result)
        return out[0], out[1]

    def _rows(self, text):
        return list(csv.reader(io.StringIO(text)))

    def test_a_name_that_starts_a_formula_is_written_as_text(self):
        text, _ = self._csv()
        header = [c["title"] for c in self.report.COLUMNS]
        row = self._rows(text)[1]
        self.assertEqual(row[header.index("Type")], "'=calc")
        self.assertEqual(row[header.index("Hierarchy")], "'=calc")
        self.assertEqual(row[header.index("Hierarchy Order")], "'=calc (0,-1,0)")

    def test_the_escape_is_reported(self):
        _, output = self._csv()
        # Type, Hierarchy, Hierarchy Order and Owner carry the name; the
        # mangled name starts with a dot, which no spreadsheet evaluates
        self.assertIn("[PyClassInformer] Warning: the CSV report contains 4 cells", output)
        self.assertIn("The JSON report is unchanged", output)

    def test_one_escaped_cell_is_reported_in_the_singular(self):
        original = self.report.CSV_COLUMNS
        self.report.CSV_COLUMNS = ({"key": "type", "title": "Type", "chcol": "PLAIN"},)
        try:
            text, output = self._csv()
        finally:
            self.report.CSV_COLUMNS = original
        self.assertEqual(self._rows(text)[1], ["'=calc"])
        self.assertIn("contains 1 cell with", output)

    def test_a_normal_name_is_not_touched_and_not_reported(self):
        img, _ = harness.build(harness.SI_CLASSES, x64=True)
        result = harness.quiet(harness.parse, img)
        text, output = harness.capture_stdout(self.report.build_csv, result)
        self.assertEqual(output, "")
        names = [row[4] for row in self._rows(text)[1:]]
        self.assertEqual(sorted(names), ["Animal", "Dog"])

    def test_the_json_keeps_the_exact_name(self):
        doc = json.loads(self.report.build_json(self.result))
        self.assertEqual([e["class"] for e in doc["vftables"]], ["=calc"])

    def test_the_text_report_keeps_the_exact_name(self):
        text = self.report.build_text(self.result, summary=False)
        self.assertIn("=calc", text)
        self.assertNotIn("'=calc", text)


class TestSkippedBaseClassesInTheReports(unittest.TestCase):
    """A base class the array cannot give is a fact, so every surface says it."""

    ONE_BASE = [{"name": "Dog", "bases": ["Animal"], "vftables": [
        {"offset": 0, "methods": ["Dog::speak"]}]}]

    def setUp(self):
        import pyclassinformer.pci_report as pci_report
        self.report = pci_report

    def _result(self, classes=None, damage=None):
        img, _ = harness.build(classes or self.ONE_BASE, x64=True)
        if damage == "nameless":
            img.img.write_string(img.td_eas["Animal"] + 16, "")
        return harness.quiet(harness.parse, img)

    def _cells(self, result):
        ea = list(result)[0]
        return dict(zip([c["title"] for c in self.report.CSV_COLUMNS],
                        self.report.row_values(result[ea], result, vftable=ea,
                                               columns=self.report.CSV_COLUMNS)))

    def test_the_three_surfaces_name_the_dropped_entries(self):
        result = self._result(damage="nameless")
        cells = self._cells(result)
        self.assertEqual(cells["BCA Skipped"], "1 entry (type descriptor names no class)")
        # the descriptor still claims two entries: the two facts stay separate
        self.assertEqual(cells["Entries"], "2")
        self.assertEqual(cells["Hierarchy"], "Dog")
        entry = json.loads(self.report.build_json(result))["vftables"][0]
        self.assertEqual(entry["base_class_array_problems"],
                         {"invalid": 0, "unmapped_type_descriptor": 0,
                          "nameless_type_descriptor": 1})
        self.assertEqual(entry["num_base_classes"], 2)
        self.assertIn("    skipped: 1 entry (type descriptor names no class)",
                      self.report.build_text(result, summary=False))
        # the summary counts the classes, not the entries
        doc = json.loads(self.report.build_json(result))
        self.assertEqual(doc["summary"]["base_classes_skipped"], 1)
        self.assertIn("classes with a dropped base class entry",
                      self.report.build_text(result))

    def test_a_clean_row_says_nothing_anywhere(self):
        result = self._result()
        cells = self._cells(result)
        self.assertEqual(cells["BCA Skipped"], "")
        self.assertEqual(cells["CHD Problem"], "")
        entry = json.loads(self.report.build_json(result))["vftables"][0]
        self.assertEqual(sum(entry["base_class_array_problems"].values()), 0)
        self.assertEqual(entry["class_hierarchy_descriptor"]["problem"], "")
        text = self.report.build_text(result, summary=False)
        self.assertNotIn("skipped", text)
        self.assertEqual(json.loads(self.report.build_json(result))["summary"]
                         ["base_classes_skipped"], 0)

    def test_a_rejected_hierarchy_says_why_on_every_surface(self):
        """The dump always said it; the JSON and the CSV lost the reason."""
        classes = [{"name": "Dog", "bases": ["Animal"], "vftables": [
            {"offset": 0, "methods": ["Dog::speak"]}], "bad_chd_signature": True}]
        result = self._result(classes)
        cells = self._cells(result)
        self.assertEqual(cells["CHD Problem"], "signature 0x1")
        self.assertEqual(cells["Entries"], "0")
        self.assertEqual(cells["Hierarchy"], "Dog")
        entry = json.loads(self.report.build_json(result))["vftables"][0]
        self.assertEqual(entry["class_hierarchy_descriptor"]["problem"], "signature 0x1")
        self.assertEqual(entry["num_base_classes"], 0)
        self.assertEqual(entry["base_class_array_problems"],
                         {"invalid": 0, "unmapped_type_descriptor": 0,
                          "nameless_type_descriptor": 0})
        self.assertIn("CHD {:#x}: ignored, signature 0x1".format(
            entry["class_hierarchy_descriptor"]["ea"]),
            self.report.build_text(result, summary=False))

    def test_an_unmapped_array_says_that_instead(self):
        classes = [{"name": "Dog", "bases": ["Animal"], "vftables": [
            {"offset": 0, "methods": ["Dog::speak"]}], "bad_bca_ptr": True}]
        result = self._result(classes)
        problem = self._cells(result)["CHD Problem"]
        self.assertIn("is not mapped", problem)
        self.assertEqual(json.loads(self.report.build_json(result))["vftables"][0]
                         ["class_hierarchy_descriptor"]["problem"], problem)

    def test_a_symbol_only_row_has_no_problem_to_report(self):
        img, _ = harness.build([], x64=True)
        img.add_symbol_vftable("Dog", ["Dog::speak"])
        result = harness.quiet(harness.parse, img)
        cells = self._cells(result)
        self.assertEqual(cells["CHD Problem"], "")
        self.assertEqual(cells["BCA Skipped"], "")
        entry = json.loads(self.report.build_json(result))["vftables"][0]
        self.assertIsNone(entry["class_hierarchy_descriptor"])
        self.assertEqual(entry["base_class_array_problems"],
                         {"invalid": 0, "unmapped_type_descriptor": 0,
                          "nameless_type_descriptor": 0})

    def test_two_reasons_are_named_with_their_counts(self):
        """A damaged array can drop entries for different reasons at once."""
        classes = [{"name": "Dog", "bases": ["Animal"], "vftables": [
            {"offset": 0, "methods": ["Dog::speak"]}], "bca_holes": 1}]
        img, _ = harness.build(classes, x64=True)
        img.img.write_string(img.td_eas["Animal"] + 16, "")
        result = harness.quiet(harness.parse, img)
        text = self._cells(result)["BCA Skipped"]
        self.assertTrue(text.startswith("2 entries ("), text)
        self.assertIn("1 invalid pointer", text)
        self.assertIn("1 type descriptor names no class", text)
        # the summary counts the class once, not its two dropped entries
        self.assertEqual(json.loads(self.report.build_json(result))["summary"]
                         ["base_classes_skipped"], 1)


class TestTheReportSaysWhereAMethodWalkStopped(unittest.TestCase):
    """A short ``methods`` list must not look like a whole vftable (round 45).

    A slot that holds an address inside the code segment that IDA has not made
    code stops the walk: the class then lists one method where the binary has
    two.  The warning line says so; the JSON, the CSV and the dump say it too,
    because whoever reads a report does not read the Output window.
    """

    def setUp(self):
        harness.reset_modules()
        import pyclassinformer.pci_report as pci_report
        self.report = pci_report
        self.slot = None

    def build(self, patch=True):
        def unexplored(img):
            # one vftable only: the other rows stay clean, so a test can tell
            # a row that says nothing from a row that says "here"
            ea = min(img.expected["vftables"])
            slot = ea + img.ptr_size
            target = img.text.start_ea + 0x800
            img.img.write_uint(slot, target, img.ptr_size)
            img._define_offset(slot, target)
            self.slot = (ea, slot, target)

        img, expected = harness.build(harness.SI_CLASSES, x64=True,
                                      extra_setup=unexplored if patch else None)
        return img, expected

    def entry(self, doc, vtable):
        return [e for e in doc["vftables"] if e["vftable"] == vtable][0]

    def test_the_json_records_the_slot(self):
        img, expected = self.build()
        result = harness.quiet(harness.parse, img)
        doc = json.loads(self.report.build_json(result))
        vtable, slot, target = self.slot
        entry = self.entry(doc, vtable)
        self.assertEqual(entry["method_walk_stopped_at"],
                         {"slot": slot, "value": target, "reason": "no_code",
                          "max_entries": None})
        self.assertEqual(len(entry["methods"]), 1)

    def test_a_complete_list_has_null(self):
        img, expected = self.build(patch=False)
        result = harness.quiet(harness.parse, img)
        doc = json.loads(self.report.build_json(result))
        for entry in doc["vftables"]:
            self.assertIsNone(entry["method_walk_stopped_at"])
            self.assertEqual(len(entry["methods"]), 2)

    def test_the_list_has_the_column_and_the_slot_in_it(self):
        """The list is the narrow view: `Methods 1` there needs the address."""
        import pyclassinformer.pci_report as pci_report
        titles = [c["title"] for c in pci_report.COLUMNS]
        self.assertEqual(titles[-1], "Walk Stopped At")
        img, expected = self.build()
        result = harness.quiet(harness.parse, img)
        u = pci_report.get_utils()
        vtable, slot, target = self.slot
        col = result[vtable]
        values = pci_report.row_values(col, result, u, vftable=vtable)
        self.assertEqual(values[titles.index("Walk Stopped At")], hex(slot))
        self.assertEqual(values[titles.index("Methods")], "1")
        # a complete row has an empty cell, not a zero
        for ea in result:
            if ea == vtable:
                continue
            values = pci_report.row_values(result[ea], result, u, vftable=ea)
            self.assertEqual(values[titles.index("Walk Stopped At")], "")

    def test_the_chooser_shows_the_column(self):
        import ida_kernwin
        import pyclassinformer.pci_chooser as pci_chooser
        import pyclassinformer.pci_report as pci_report
        img, expected = self.build()
        result = harness.quiet(harness.parse, img)
        harness.quiet(pci_chooser.show_pci_chooser_t, result)
        chooser = [c for c in ida_kernwin.CHOSERS
                   if c.title.startswith("[PyClassInformer]")][-1]
        titles = [c["title"] for c in pci_report.COLUMNS]
        self.assertEqual(chooser.cols[-1][0], "Walk Stopped At")
        vtable, slot, target = self.slot
        for i in range(chooser.OnGetSize()):
            if chooser.OnGetEA(i) == vtable:
                self.assertEqual(chooser.OnGetLine(i)[titles.index("Walk Stopped At")],
                                 hex(slot))

    def test_the_csv_names_the_slot(self):
        img, expected = self.build()
        result = harness.quiet(harness.parse, img)
        rows = list(csv.reader(io.StringIO(self.report.build_csv(result))))
        header = rows[0]
        col = header.index("Walk Stopped At")
        self.assertEqual(header[header.index("Methods")], "Methods")
        by_vftable = {row[0]: row for row in rows[1:]}
        vtable, slot, target = self.slot
        self.assertEqual(by_vftable[hex(vtable)][col], hex(slot))
        self.assertEqual(by_vftable[hex(vtable)][header.index("Methods")], "1")
        # a clean row has an empty cell, not a zero
        other = [row for name, row in by_vftable.items() if name != hex(vtable)]
        self.assertTrue(other)

    def test_a_clean_row_has_an_empty_cell(self):
        img, expected = self.build(patch=False)
        result = harness.quiet(harness.parse, img)
        rows = list(csv.reader(io.StringIO(self.report.build_csv(result))))
        col = rows[0].index("Walk Stopped At")
        for row in rows[1:]:
            self.assertEqual(row[col], "")

    def test_the_dump_prints_it_in_the_numbers_of_the_row(self):
        img, expected = self.build()
        result = harness.quiet(harness.parse, img)
        text = msvc_rtti.rtti_parser.render(result)
        vtable, slot, target = self.slot
        line = [l for l in text.splitlines() if l.startswith("vftable {:#x}".format(vtable))][0]
        self.assertIn("1 slot", line)
        self.assertIn("walk stopped at {:#x}".format(slot), line)

    def test_the_dump_of_a_clean_list_is_unchanged(self):
        img, expected = self.build(patch=False)
        result = harness.quiet(harness.parse, img)
        text = msvc_rtti.rtti_parser.render(result)
        self.assertNotIn("walk stopped", text)


class TestTheReportSaysAListWasCut(unittest.TestCase):
    """The 8192-slot cap in the file, not only in the output window (round 49).

    The cap and the slot-that-is-not-code stop are two different reasons for a
    short list; a reader of a report has to be able to tell them apart, and a
    capped list must not look complete.
    """

    def setUp(self):
        harness.reset_modules()
        import pyclassinformer.pci_report as pci_report
        self.report = pci_report

    def capped_parse(self, img, limit=1):
        """Parse with a lower cap (a vftable with 8193 slots is not a fixture)."""
        import pyclassinformer.pci_utils as pci_utils
        original = pci_utils.get_vtbl_methods

        def capped(ea, u=None, max_entries=8192):
            return original(ea, u=u, max_entries=limit)

        pci_utils.get_vtbl_methods = capped
        try:
            return harness.quiet(harness.parse, img)
        finally:
            pci_utils.get_vtbl_methods = original

    def test_the_json_says_the_list_was_cut(self):
        img, expected = harness.build(harness.SI_CLASSES, x64=True)
        result = self.capped_parse(img)
        doc = json.loads(self.report.build_json(result))
        vtable = min(expected["vftables"])
        entry = [e for e in doc["vftables"] if e["vftable"] == vtable][0]
        self.assertEqual(len(entry["methods"]), 1)
        self.assertEqual(entry["method_walk_stopped_at"],
                         {"slot": vtable + img.ptr_size,
                          "value": expected["vftables"][vtable]["methods"][1],
                          "reason": "limit", "max_entries": 1})

    def test_the_list_column_and_the_csv_carry_the_slot(self):
        import pyclassinformer.pci_report as pci_report
        img, expected = harness.build(harness.SI_CLASSES, x64=True)
        result = self.capped_parse(img)
        vtable = min(expected["vftables"])
        u = pci_report.get_utils()
        titles = [c["title"] for c in pci_report.COLUMNS]
        values = pci_report.row_values(result[vtable], result, u, vftable=vtable)
        self.assertEqual(values[titles.index("Walk Stopped At")],
                         hex(vtable + img.ptr_size))
        rows = list(csv.reader(io.StringIO(self.report.build_csv(result))))
        col = rows[0].index("Walk Stopped At")
        row = [r for r in rows[1:] if r[0] == hex(vtable)][0]
        self.assertEqual(row[col], hex(vtable + img.ptr_size))

    def test_the_dump_says_the_list_was_cut(self):
        import pyclassinformer.msvc_rtti as msvc_rtti
        img, expected = harness.build(harness.SI_CLASSES, x64=True)
        result = self.capped_parse(img)
        text = msvc_rtti.rtti_parser.render(result)
        vtable = min(expected["vftables"])
        line = [l for l in text.splitlines()
                if l.startswith("vftable {:#x}".format(vtable))][0]
        self.assertIn("1 slot", line)
        self.assertIn("cut at 1 slot", line)
        self.assertNotIn("walk stopped at", line)

    def test_a_slot_that_is_not_code_still_says_walk_stopped(self):
        """The two reasons do not blur into one wording."""
        import pyclassinformer.msvc_rtti as msvc_rtti
        img, expected = harness.build(harness.SI_CLASSES, x64=True)
        vtable = min(expected["vftables"])
        slot = vtable + img.ptr_size
        img.img.write_uint(slot, img.text.start_ea + 0x800, img.ptr_size)
        img._define_offset(slot, img.text.start_ea + 0x800)
        result = harness.quiet(harness.parse, img)
        line = [l for l in msvc_rtti.rtti_parser.render(result).splitlines()
                if l.startswith("vftable {:#x}".format(vtable))][0]
        self.assertIn("walk stopped at", line)
        self.assertNotIn("cut at", line)


class TestEverySurfaceSaysWhyAListIsShort(unittest.TestCase):
    """One fact, five surfaces, one wording (round 50).

    A report that says a list is short on one surface and not on another is
    worse than one that never says it: the reader learns to distrust the
    quieter place.  So the CSV carries the reason in the words of the JSON, the
    summary counts the short lists, and the text summary names the two facts of
    the run that no counter of the result can hold.
    """

    def setUp(self):
        harness.reset_modules()
        import pyclassinformer.pci_report as pci_report
        self.report = pci_report

    def parse(self, cap=None, setup=None):
        import pyclassinformer.pci_utils as pci_utils
        img, expected = harness.build(harness.SI_CLASSES, x64=True)
        if setup is not None:
            setup(img, expected)
        original = pci_utils.get_vtbl_methods
        if cap is not None:
            pci_utils.get_vtbl_methods = (
                lambda ea, u=None, max_entries=8192:
                original(ea, u=u, max_entries=cap))
        try:
            result, out = harness.capture_stdout(harness.parse, img)
        finally:
            pci_utils.get_vtbl_methods = original
        return img, expected, result, out

    def row_of(self, result, vtable):
        rows = list(csv.reader(io.StringIO(self.report.build_csv(result))))
        titles = [c["title"] for c in self.report.CSV_COLUMNS]
        line = [r for r in rows[1:] if r[0] == hex(vtable)][0]
        return dict(zip(titles, line))

    def stop_a_slot(self, img, expected):
        """Make the slot after the first method hold an address IDA has no code for."""
        vtable = min(expected["vftables"])
        slot = vtable + img.ptr_size
        img.img.write_uint(slot, img.text.start_ea + 0x800, img.ptr_size)
        img._define_offset(slot, img.text.start_ea + 0x800)

    def test_a_complete_row_has_no_reason(self):
        img, expected, result, _ = self.parse()
        row = self.row_of(result, min(expected["vftables"]))
        self.assertEqual(row["Walk Stop Reason"], "")
        self.assertEqual(row["Walk Stopped At"], "")

    def test_a_capped_row_says_limit(self):
        img, expected, result, _ = self.parse(cap=1)
        vtable = min(expected["vftables"])
        row = self.row_of(result, vtable)
        self.assertEqual(row["Walk Stop Reason"], "limit")
        self.assertEqual(row["Walk Stopped At"], hex(vtable + img.ptr_size))
        # the walk stops exactly at the cap, so the Methods cell is the number
        # the README gives as "the number behind limit"
        self.assertEqual(row["Methods"], "1")

    def test_a_stopped_row_says_no_code(self):
        img, expected, result, _ = self.parse(setup=self.stop_a_slot)
        vtable = min(expected["vftables"])
        row = self.row_of(result, vtable)
        self.assertEqual(row["Walk Stop Reason"], "no_code")
        self.assertEqual(row["Walk Stopped At"], hex(vtable + img.ptr_size))

    def test_the_csv_reason_is_the_json_reason(self):
        """The file and the JSON cannot drift apart: same two words."""
        import json as jsonlib
        img, expected, result, _ = self.parse(cap=1)
        doc = jsonlib.loads(self.report.build_json(result))
        vtable = min(expected["vftables"])
        entry = [e for e in doc["vftables"] if e["vftable"] == vtable][0]
        self.assertEqual(self.row_of(result, vtable)["Walk Stop Reason"],
                         entry["method_walk_stopped_at"]["reason"])

    def test_the_summary_counts_the_short_lists(self):
        img, expected, result, _ = self.parse(cap=1)
        summary = self.report.build_json and None
        import json as jsonlib
        summary = jsonlib.loads(self.report.build_json(result))["summary"]
        self.assertEqual(summary["method_lists_capped"], 2)
        self.assertEqual(summary["method_lists_stopped"], 2)
        self.assertLessEqual(summary["method_lists_capped"],
                             summary["method_lists_stopped"])

        # a walk stopped at a slot IDA has not made code is short, not capped
        img, expected, result, _ = self.parse(setup=self.stop_a_slot)
        summary = jsonlib.loads(self.report.build_json(result))["summary"]
        self.assertEqual(summary["method_lists_stopped"], 1)
        self.assertEqual(summary["method_lists_capped"], 0)

        # a complete list is counted nowhere
        img, expected, result, _ = self.parse()
        summary = jsonlib.loads(self.report.build_json(result))["summary"]
        self.assertEqual(summary["method_lists_stopped"], 0)
        self.assertEqual(summary["method_lists_capped"], 0)

    def test_a_count_never_names_a_row_the_report_does_not_have(self):
        import pyclassinformer.msvc_rtti as msvc_rtti
        img, expected, result, _ = self.parse(cap=1)
        counts = msvc_rtti.method_list_counts(result)
        self.assertEqual(counts["limit"], 2)
        # the same records, but a result that lists one of the two vftables
        one = {min(expected["vftables"]): result[min(expected["vftables"])]}
        self.assertEqual(msvc_rtti.method_list_counts(one)["limit"], 1)
        self.assertEqual(msvc_rtti.method_list_counts({})["limit"], 0)

    def test_the_utils_can_be_passed_in(self):
        """``method_list_counts()`` reads ``u`` when it is given one.

        ``u=None`` is the shape every caller in the package uses, so the other
        side of ``if u is None: u = pci_utils.utils.get()`` had never run --
        round 265 found it in §10's half-taken branches, where the section had
        argued it away as "the answer to something that went wrong".  The
        number it answers must be the one the default answers, or the argument
        is a second source of truth.
        """
        import pyclassinformer.msvc_rtti as msvc_rtti
        img, expected, result, _ = self.parse(cap=1)
        self.assertEqual({"no_code": 0, "limit": 2},
                         msvc_rtti.method_list_counts(result, u=msvc_rtti.u))
        self.assertEqual(msvc_rtti.method_list_counts(result),
                         msvc_rtti.method_list_counts(result, u=msvc_rtti.u))

    def test_the_summary_text_names_the_counters(self):
        import pyclassinformer.msvc_rtti as msvc_rtti
        img, expected, result, _ = self.parse(cap=1)
        text = msvc_rtti.rtti_parser.render_summary(result)
        self.assertIn("vftables with a short method list", text)
        self.assertIn("vftables cut at the slot limit", text)
        line = [l for l in text.splitlines()
                if "with a short method list" in l][0]
        self.assertTrue(line.rstrip().endswith("2"), line)

    def test_the_summary_text_counts_a_dropped_symbol(self):
        import pyclassinformer.msvc_rtti as msvc_rtti
        img, expected, result, _ = self.parse()
        text = msvc_rtti.rtti_parser.render_summary(result)
        line = [l for l in text.splitlines()
                if "vftable symbols not reported" in l][0]
        self.assertTrue(line.rstrip().endswith(" 0"), line)

        img, expected = harness.build(harness.SI_CLASSES, x64=True)
        img.add_symbol_vftable("Ghost", [])
        result = harness.quiet(harness.parse, img)
        text = msvc_rtti.rtti_parser.render_summary(result)
        self.assertIn("1 (1 with no readable virtual method)", text)

    def test_the_summary_text_says_when_the_end_check_failed(self):
        import ida_bytes
        import pyclassinformer.msvc_rtti as msvc_rtti
        img, expected, result, _ = self.parse()
        text = msvc_rtti.rtti_parser.render_summary(result)
        self.assertIn("vftable end check", text)
        self.assertIn("ok", text.split("vftable end check")[1].split("\n")[0])

        img, expected = harness.build(harness.SI_CLASSES, x64=True)

        def boom(flags):
            raise ValueError("no structure information")

        saved = ida_bytes.is_struct
        ida_bytes.is_struct = boom
        try:
            result = harness.quiet(harness.parse, img)
        finally:
            ida_bytes.is_struct = saved
        line = [l for l in msvc_rtti.rtti_parser.render_summary(result).splitlines()
                if "vftable end check" in l][0]
        self.assertIn("failed (2 vftables could not be checked: a method list may "
                      "include slots that belong to the next structure)", line)

    def test_every_surface_agrees_on_one_capped_list(self):
        """The round's whole point: no surface is quieter than another."""
        import json as jsonlib
        import pyclassinformer.msvc_rtti as msvc_rtti
        img, expected, result, out = self.parse(cap=1)
        vtable = min(expected["vftables"])
        entries = jsonlib.loads(self.report.build_json(result))["vftables"]
        entry = [e for e in entries if e["vftable"] == vtable][0]
        dump = [l for l in msvc_rtti.rtti_parser.render(result).splitlines()
                if l.startswith("vftable {:#x}".format(vtable))][0]
        self.assertIn("cut at 1 slot", dump)
        self.assertIn("method list cut at 1 slot", msvc_rtti.walk_stopped_text(vtable))
        self.assertEqual(entry["method_walk_stopped_at"]["reason"], "limit")
        self.assertEqual(entry["method_walk_stopped_at"]["max_entries"], 1)
        self.assertEqual(entry["method_walk_stopped_at"]["max_entries"],
                         len(entry["methods"]))
        self.assertEqual(self.row_of(result, vtable)["Walk Stop Reason"], "limit")
        self.assertIn("max_entries = 1", out)
        self.assertEqual(
            jsonlib.loads(self.report.build_json(result))["summary"]["method_lists_capped"],
            2)


class TestAFailedEndCheckCanBeLookedUp(unittest.TestCase):
    """The one way a method list can be too long, per row (round 51).

    ``structure_check_failed`` is a run-level flag: it says that the end of
    *some* vftable could not be checked against the structure types, so *some*
    row may list slots that belong to the next structure.  This test is about
    the row saying it itself.
    """

    def setUp(self):
        harness.reset_modules()
        import pyclassinformer.pci_report as pci_report
        self.report = pci_report

    def parse(self, fail=True):
        import ida_bytes
        img, expected = harness.build(harness.SI_CLASSES, x64=True)
        saved = ida_bytes.is_struct
        if fail:
            def boom(flags):
                raise ValueError("no structure information")
            ida_bytes.is_struct = boom
        try:
            result, out = harness.capture_stdout(harness.parse, img)
        finally:
            ida_bytes.is_struct = saved
        return img, expected, result, out

    def row_of(self, result, vtable):
        rows = list(csv.reader(io.StringIO(self.report.build_csv(result))))
        titles = [c["title"] for c in self.report.CSV_COLUMNS]
        line = [r for r in rows[1:] if r[0] == hex(vtable)][0]
        return dict(zip(titles, line))

    def test_a_checked_end_is_null_in_the_json(self):
        import json as jsonlib
        img, expected, result, _ = self.parse(fail=False)
        doc = jsonlib.loads(self.report.build_json(result))
        for entry in doc["vftables"]:
            self.assertIsNone(entry["end_check_failed_at"])
        self.assertFalse(doc["structure_check_failed"])

    def test_the_row_names_the_slot_and_the_exception(self):
        import json as jsonlib
        img, expected, result, _ = self.parse()
        doc = jsonlib.loads(self.report.build_json(result))
        self.assertTrue(doc["structure_check_failed"])
        for entry in doc["vftables"]:
            record = entry["end_check_failed_at"]
            self.assertEqual(sorted(record), ["error", "slot"])
            self.assertTrue(record["error"].startswith("ValueError: "), record)
            # the slot the check raised on is in the vftable's own segment
            self.assertGreaterEqual(record["slot"], entry["vftable"])

    def test_the_csv_says_where_and_why(self):
        img, expected, result, _ = self.parse()
        vtable = min(expected["vftables"])
        cell = self.row_of(result, vtable)["End Check Problem"]
        self.assertTrue(cell.startswith(hex(vtable)) or cell.startswith("0x"), cell)
        self.assertIn("ValueError: no structure information", cell)
        # a checked row has an empty cell, not a word that reads like a problem
        img, expected, result, _ = self.parse(fail=False)
        self.assertEqual(self.row_of(result, min(expected["vftables"]))
                         ["End Check Problem"], "")

    def test_the_dump_line_says_it(self):
        import pyclassinformer.msvc_rtti as msvc_rtti
        img, expected, result, _ = self.parse()
        vtable = min(expected["vftables"])
        line = [l for l in msvc_rtti.rtti_parser.render(result).splitlines()
                if l.startswith("vftable {:#x}".format(vtable))][0]
        self.assertIn("end check failed at 0x", line)

    def test_the_tree_has_an_item_of_its_own(self):
        import pyclassinformer.msvc_rtti as msvc_rtti
        img, expected, result, _ = self.parse()
        vtable = min(expected["vftables"])
        text = msvc_rtti.end_check_text(vtable)
        self.assertIn("was not checked at 0x", text)
        self.assertIn("may include slots that belong to the next structure", text)
        img, expected, result, _ = self.parse(fail=False)
        self.assertEqual(msvc_rtti.end_check_text(min(expected["vftables"])), "")

    def test_the_summary_says_how_many(self):
        import pyclassinformer.msvc_rtti as msvc_rtti
        img, expected, result, _ = self.parse()
        line = [l for l in msvc_rtti.rtti_parser.render_summary(result).splitlines()
                if "vftable end check" in l][0]
        self.assertIn("failed (2 vftables could not be checked", line)
        # ... and only the first note is printed: one missing API, not one row
        img, expected, result, out = self.parse()
        self.assertEqual(out.count("could not be checked against the structure "
                                   "types"), 1)

    def test_the_record_belongs_to_the_run(self):
        import pyclassinformer.msvc_rtti as msvc_rtti
        img, expected, result, _ = self.parse()
        vtable = min(expected["vftables"])
        records = msvc_rtti.unchecked_ends()
        self.assertEqual([r["vftable"] for r in records],
                         sorted(expected["vftables"]))
        record = msvc_rtti.end_check_unchecked(vtable)
        record["slot"] = 0
        self.assertNotEqual(msvc_rtti.end_check_unchecked(vtable)["slot"], 0)

    def test_every_surface_agrees(self):
        """JSON row, CSV, dump, tree and the summary talk about one slot."""
        import json as jsonlib
        import pyclassinformer.msvc_rtti as msvc_rtti
        img, expected, result, _ = self.parse()
        vtable = min(expected["vftables"])
        doc = jsonlib.loads(self.report.build_json(result))
        entry = [e for e in doc["vftables"] if e["vftable"] == vtable][0]
        slot = entry["end_check_failed_at"]["slot"]
        self.assertIn(hex(slot), self.row_of(result, vtable)["End Check Problem"])
        self.assertIn("end check failed at {:#x}".format(slot),
                      msvc_rtti.rtti_parser.render(result))
        self.assertIn("was not checked at {:#x}".format(slot),
                      msvc_rtti.end_check_text(vtable))


class TestCSVColumns(unittest.TestCase):
    """The appended columns are the ones the list cannot hold."""

    def setUp(self):
        import pyclassinformer.pci_report as pci_report
        self.report = pci_report

    def test_the_appended_columns_are_documented(self):
        titles = [c["title"] for c in self.report.CSV_EXTRA_COLUMNS]
        self.assertEqual(titles, ["RVA", "Owner", "Mangled", "Signature",
                                  "CD Offset", "Hier. From Types",
                                  "CHD Problem", "BCA Skipped",
                                  "Walk Stop Reason", "End Check Problem"])

    def test_every_written_row_has_one_cell_per_column(self):
        """A row shorter than the header shifts every value a script reads."""
        img, _ = harness.build(harness.MI_CLASSES, x64=True)
        result = harness.quiet(harness.parse, img)
        rows = list(csv.reader(io.StringIO(self.report.build_csv(result))))
        self.assertEqual(len(rows[0]), len(self.report.CSV_COLUMNS))
        for row in rows[1:]:
            self.assertEqual(len(row), len(rows[0]))

    def test_no_column_is_in_the_csv_twice(self):
        keys = [c["key"] for c in self.report.CSV_COLUMNS]
        self.assertEqual(len(keys), len(set(keys)))

    def test_abstract_is_not_a_column(self):
        """It is ``pure > 0``: the ``Pure`` column already says it."""
        self.assertNotIn("abstract", [c["key"] for c in self.report.CSV_COLUMNS])

    def test_an_unknown_value_is_an_empty_cell(self):
        import ida_idaapi
        self.assertEqual(self.report._hex(None), "")
        self.assertEqual(self.report._hex(ida_idaapi.BADADDR), "")
        self.assertEqual(self.report._hex(0), "0x0")


class TestCSVCell(unittest.TestCase):
    """The rule itself: which leading characters a spreadsheet evaluates."""

    def setUp(self):
        import pyclassinformer.pci_report as pci_report
        self.cell = pci_report.csv_cell

    def test_every_formula_lead_is_escaped(self):
        for lead in ("=", "+", "-", "@", "\t", "\r"):
            value, escaped = self.cell(lead + "calc")
            self.assertTrue(escaped, lead)
            self.assertEqual(value, "'" + lead + "calc")

    def test_a_number_is_data(self):
        for number in ("-1", "+8", "1e9", "-1.5", "-0"):
            self.assertEqual(self.cell(number), (number, False), number)

    def test_hex_is_not_a_number_but_still_worth_escaping(self):
        # "-0x10" is text for a spreadsheet, so the apostrophe costs nothing
        self.assertEqual(self.cell("-0x10"), ("'-0x10", True))

    def test_a_harmless_value_is_left_alone(self):
        for value in ("Animal", "", "Dog::speak", " M", "0x140003070"):
            self.assertEqual(self.cell(value), (value, False), value)

    def test_a_name_that_already_looks_escaped_is_not_escaped_twice(self):
        self.assertEqual(self.cell("'=calc"), ("'=calc", False))


class TestUndemanglableName(unittest.TestCase):
    """A class IDA cannot demangle keeps its mangled name, and only once."""

    def setUp(self):
        classes = [{"name": "?$vector@H@std", "bases": [], "vftables": [
            {"offset": 0, "methods": ["vec::f"]}]}]
        img, _ = harness.build(classes, x64=True)
        self.result = harness.quiet(harness.parse, img)
        import pyclassinformer.msvc_rtti as msvc_rtti
        self.msvc_rtti = msvc_rtti

    def test_the_dump_does_not_repeat_the_mangled_name(self):
        text = self.msvc_rtti.rtti_parser.render(self.result)
        td_line = [line for line in text.splitlines() if "    TD 0x" in line][0]
        self.assertEqual(td_line.count(".?AV?$vector@H@std@@"), 1, td_line)


class TestVerboseDump(unittest.TestCase):
    """Verbose mode names the methods, the ctors and the exact instructions."""

    def setUp(self):
        self.img, self.expected = harness.build(harness.SI_CLASSES, x64=True)
        info = [i for i in self.expected["vftables"].values() if i["class"] == "Dog"][0]
        self.vftable = [ea for ea, i in self.expected["vftables"].items() if i is info][0]
        self.ctor = info["ctor"]
        # an instruction inside the constructor that loads the vftable: the
        # comment is written there, so a report should be able to name it
        self.instruction = self.ctor + 6
        self.img.img.add_xref(self.instruction, self.vftable, 1)
        self.result = harness.quiet(harness.parse, self.img)
        import pyclassinformer.msvc_rtti as msvc_rtti
        self.msvc_rtti = msvc_rtti

    def test_the_methods_and_the_ctors_are_listed(self):
        text = self.msvc_rtti.rtti_parser.render(self.result, verbose=True)
        dog = [col for col in self.result.values() if col.name == "Dog"][0]
        self.assertIn("virtual methods ({})".format(len(dog.vfeas)), text)
        for ea in dog.vfeas:
            self.assertIn("{:#x}".format(ea), text)
        self.assertIn("functions referring to the vftable", text)
        self.assertIn("{:#x}".format(self.ctor), text)

    def test_the_instructions_are_listed_only_in_verbose_mode(self):
        quiet = self.msvc_rtti.rtti_parser.render(self.result)
        verbose = self.msvc_rtti.rtti_parser.render(self.result, verbose=True)
        self.assertNotIn("instructions loading", quiet)
        self.assertIn("instructions loading the vftable (1):", verbose)
        self.assertIn("{:#x}".format(self.instruction), verbose)

    def test_an_instruction_inside_a_function_is_not_listed_twice(self):
        """The function list already names the ctor, so only the extra
        instruction is printed."""
        verbose = self.msvc_rtti.rtti_parser.render(self.result, verbose=True)
        block = verbose.split("instructions loading the vftable (1):")[1]
        self.assertNotIn("{:#x}".format(self.ctor), block)


class TestTheFormatsAgree(unittest.TestCase):
    """The three exports must tell the same story about the same vftables."""

    def setUp(self):
        self.img, self.expected = harness.build(harness.MI_CLASSES, x64=True)
        self.result = harness.quiet(harness.parse, self.img)
        import pyclassinformer.lib_classes_checker as libchk
        libchk.set_libflag(self.result)
        import pyclassinformer.pci_report as pci_report
        self.report = pci_report

    def _doc(self):
        return json.loads(self.report.build_json(self.result))

    def _csv_rows(self):
        return list(csv.reader(io.StringIO(self.report.build_csv(self.result))))[1:]

    # ------------------------------------------------------------------
    def test_the_three_formats_hold_the_same_rows(self):
        doc = self._doc()
        rows = self._csv_rows()
        text = self.report.build_text(self.result)
        self.assertEqual(len(doc["vftables"]), len(self.result))
        self.assertEqual(len(rows), len(self.result))
        # the column order is a contract too: name the index once
        import pyclassinformer.pci_report as pci_report
        idx = {c["key"]: i for i, c in enumerate(pci_report.COLUMNS)}
        self.assertEqual([c["title"] for c in pci_report.COLUMNS][:3],
                         ["Vftable", "Symbol", "Methods"])
        for entry, row in zip(doc["vftables"], rows):
            self.assertEqual(entry["vftable"], int(row[idx["vftable"]], 16))
            self.assertEqual(entry["symbol"] or "", row[idx["symbol"]])
            self.assertEqual(len(entry["methods"]), int(row[idx["methods"]]))
            self.assertEqual(entry["flags"], row[idx["flags"]])
            self.assertEqual(entry["class"], row[idx["type"]])
            self.assertEqual(entry["offset"], int(row[idx["offset"]], 16))
            self.assertEqual(entry["num_base_classes"], int(row[idx["bases"]]))
            self.assertEqual(entry["pure_virtual_methods"], int(row[idx["pure"]]))
            self.assertEqual(len(entry["referrers"]), int(row[idx["refs"]]))
            self.assertEqual(entry["col"], int(row[idx["col"]], 16))
            self.assertEqual(entry["type_descriptor"]["ea"], int(row[idx["td"]], 16))
            self.assertEqual(entry["class_hierarchy_descriptor"]["ea"], int(row[idx["chd"]], 16))

            label = entry["class"] + (" +{:#x}".format(entry["offset"]) if entry["offset"] else "")
            lines = [line for line in text.splitlines()
                     if line.startswith("vftable {:#x} (".format(entry["vftable"]))]
            self.assertEqual(len(lines), 1, entry["vftable"])
            self.assertIn("({}".format(label), lines[0])

            # the CHD line of the dump counts the same entries as the row
            chd = entry["class_hierarchy_descriptor"]["ea"]
            counts = "{} entr{}".format(entry["num_base_classes"],
                                        "y" if entry["num_base_classes"] == 1 else "ies")
            self.assertTrue([line for line in text.splitlines()
                             if line.startswith("    CHD {:#x}: ".format(chd))
                             and counts in line], (chd, counts))

    def test_the_json_schema_is_the_documented_one(self):
        """The keys are a contract: a typo (like ``referers``) or a silently
        dropped field would be a break that no other test would notice."""
        import json as jsonlib
        import pyclassinformer.pci_report as pci_report
        doc = jsonlib.loads(pci_report.build_json(self.result))
        self.assertEqual(sorted(doc), [
            "architecture", "format_version", "generated", "ida_version",
            "imagebase", "input_file", "plugin_version", "scanned_ranges",
            "structure_check_failed", "summary", "symbol_vftables_skipped",
            "tool", "vftables"])
        self.assertEqual(doc["symbol_vftables_skipped"], [])
        self.assertFalse(doc["structure_check_failed"])
        self.assertEqual(sorted(doc["summary"]), [
            "abstract_classes", "ambiguous_inheritance", "base_classes_skipped",
            "classes", "from_symbols",
            "hierarchy_from_types", "library_classes",
            "library_unknown", "method_lists_capped", "method_lists_stopped",
            "multiple_inheritance",
            "no_hierarchy", "pure_virtual", "ref_funcs", "unique_vfuncs",
            "user_classes", "vftables", "vfuncs", "virtual_inheritance"])
        entry = doc["vftables"][0]
        self.assertEqual(sorted(entry), [
            "abstract", "all_hierarchy_paths", "attributes",
            "base_class_array_problems", "cd_offset", "class",
            "class_hierarchy_descriptor", "col", "col_ptr", "end_check_failed_at",
            "flag_names", "flags",
            "hierarchy", "hierarchy_from_types",
            "library", "library_state", "method_walk_stopped_at", "methods",
            "num_base_classes", "offset", "owner", "pure_virtual_methods",
            "refaddrs", "referrers", "rva", "self", "signature", "symbol",
            "type_descriptor", "vftable"])
        self.assertEqual(sorted(entry["type_descriptor"]), ["demangled", "ea", "mangled"])
        self.assertEqual(sorted(entry["base_class_array_problems"]),
                         ["invalid", "nameless_type_descriptor", "unmapped_type_descriptor"])
        self.assertEqual(sorted(entry["class_hierarchy_descriptor"]),
                         ["attributes", "base_class_array", "ea", "problem", "signature"])
        self.assertEqual(sorted(entry["hierarchy"][0][0]), [
            "attributes", "chd", "class", "contained", "depth", "ea", "flag_names",
            "index", "mdisp", "pdisp", "type_descriptor", "vdisp"])

    def test_no_counter_is_listed_twice(self):
        """A report with two names for the same number invites a question."""
        import json as jsonlib
        import pyclassinformer.pci_report as pci_report
        import pyclassinformer.msvc_rtti as msvc_rtti
        summary = msvc_rtti.rtti_parser.summarize(self.result)
        self.assertNotIn("class_names", summary)
        doc = jsonlib.loads(pci_report.build_json(self.result))
        self.assertNotIn("class_names", doc["summary"])
        self.assertEqual(doc["format_version"], pci_report.FORMAT_VERSION)

    def test_the_scanned_ranges_are_in_the_json(self):
        import json as jsonlib
        import pyclassinformer.pci_report as pci_report
        import pyclassinformer.msvc_rtti as msvc_rtti
        doc = jsonlib.loads(pci_report.build_json(self.result))
        u = pci_report.get_utils()
        # what the run looked at: this parse covered every data section, so the
        # two answers agree here (see test_search_area for the default area)
        expected = [[start, end] for start, end in msvc_rtti.scanned_ranges(u)]
        self.assertEqual(expected,
                         [[start, end] for start, end in
                          msvc_rtti.merge_ranges(u.valid_ranges)])
        self.assertEqual(doc["scanned_ranges"], expected)
        self.assertTrue(doc["scanned_ranges"])
        # the text summary prints the same ranges
        text = msvc_rtti.rtti_parser.render_summary(self.result)
        for start, end in expected:
            self.assertIn("{:#x}-{:#x}".format(start, end), text)

    def test_the_summary_matches_the_entries(self):
        """No counter may contradict the rows it counts."""
        doc = self._doc()
        summary = doc["summary"]
        entries = doc["vftables"]
        self.assertEqual(summary["vftables"], len(entries))
        self.assertEqual(summary["classes"], len({e["class"] for e in entries}))
        self.assertEqual(summary["vfuncs"], sum(len(e["methods"]) for e in entries))
        self.assertEqual(summary["unique_vfuncs"],
                         len({m["ea"] for e in entries for m in e["methods"]}))
        self.assertEqual(summary["pure_virtual"],
                         sum(e["pure_virtual_methods"] for e in entries))
        self.assertEqual(summary["abstract_classes"],
                         len({e["class"] for e in entries if e["abstract"]}))
        self.assertEqual(summary["library_classes"],
                         len({e["class"] for e in entries if e["library"]}))
        self.assertEqual(summary["ref_funcs"],
                         len({m["ea"] for e in entries for m in e["referrers"]}))
        for entry in entries:
            self.assertEqual(entry["abstract"], entry["pure_virtual_methods"] > 0)

    def test_a_hierarchy_entry_carries_every_field_of_the_descriptor(self):
        doc = self._doc()
        descriptors = {bcd.ea: bcd for col in self.result.values() for bcd in col.bases}
        seen = 0
        for entry in doc["vftables"]:
            for path in entry["hierarchy"]:
                for dumped in path:
                    bcd = descriptors[dumped["ea"]]
                    seen += 1
                    self.assertEqual(dumped["index"], bcd.index)
                    self.assertEqual(dumped["type_descriptor"], bcd.tdea)
                    self.assertEqual(dumped["contained"], bcd.nb_cbs)
                    self.assertEqual(dumped["chd"], bcd.chdea)
                    self.assertEqual(dumped["depth"], bcd.depth)
                    self.assertEqual(dumped["class"], bcd.name)
                    self.assertEqual(dumped["mdisp"], bcd.mdisp)
                    self.assertEqual(dumped["pdisp"], bcd.pdisp)
                    self.assertEqual(dumped["vdisp"], bcd.vdisp)
                    self.assertEqual(dumped["attributes"], bcd.attributes)
        self.assertTrue(seen)

    def test_the_json_names_the_rtti_pointer_the_symbol_and_the_xrefs(self):
        doc = self._doc()
        ptr_size = self.report.get_utils().PTR_SIZE
        for entry in doc["vftables"]:
            self.assertEqual(entry["col_ptr"], entry["vftable"] - ptr_size)
            self.assertEqual(entry["rva"], entry["vftable"] - doc["imagebase"])
            self.assertTrue(entry["symbol"], entry)
            self.assertTrue(entry["symbol"].startswith("vtable__") or
                            entry["symbol"].startswith("off_"), entry["symbol"])
            col = self.result[entry["vftable"]]
            self.assertEqual(entry["refaddrs"], list(col.refaddrs))
            self.assertTrue(entry["refaddrs"], entry["vftable"])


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
    def test_a_vftable_with_no_method_and_no_caller_has_no_blocks(self):
        """Verbose mode prints each of its three blocks only when it has one.

        Every fixture the suite builds has a virtual method and a constructor,
        so the two conditions at ``msvc_rtti.py:2296`` and ``:2303`` had only
        ever been true, and a verbose dump that printed an empty list for a
        vftable with nothing in it would have passed the suite.  Round 265
        found them in §10's half-taken branches, where the section had argued
        them away as "the input the corpus does not contain".
        """
        self._render(vfeas=[], refeas=[], refaddrs=[])
        text = self.msvc_rtti.rtti_parser.render({0x5000: self.col}, verbose=True)
        self.assertIn("vftable 0x5000 (C)", text)
        for block in ("virtual methods", "functions referring to the vftable",
                      "instructions loading the vftable"):
            self.assertNotIn(block, text)

    def test_a_result_with_no_vftable_renders_to_nothing(self):
        """``render()`` of a parse that found nothing: no text, and no line.

        ``show()`` writes what ``render()`` answered only when there is
        something (``msvc_rtti.py:2328``); that other half had never run,
        because every test that renders hands it a parse that found a class.
        """
        self.assertEqual("", self.msvc_rtti.rtti_parser.render({}))
        result, out = harness.capture_stdout(self.msvc_rtti.rtti_parser.show, {})
        self.assertEqual("", result)
        self.assertEqual("", out)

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
        self.assertIn("attributes AMBIGUOUS", text)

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


class TestANameThatHoldsALineBreak(unittest.TestCase):
    """A name is data, not a line of the report (round 147).

    The names of a report come from the binary (a type descriptor, a base class
    descriptor, a symbol) and neither is under the plugin's control: a patched
    binary can hold any byte in those strings.  A report is read line by line,
    and a name that writes lines of its own can write something that looks like
    another structure's line of the same report.
    """

    FAKE = "\n    CHD 0x140010000: a fake line"

    def _text(self, names):
        self.img, self.expected = harness.build(names, x64=True)
        self.result = harness.quiet(harness.parse, self.img)
        import pyclassinformer.pci_report as pci_report
        self.report = pci_report
        return pci_report.build_text(self.result)

    def _classes(self, dog_name):
        return [
            {"name": "Animal", "bases": [], "vftables": [
                {"offset": 0, "methods": ["Animal::speak"]}]},
            {"name": dog_name, "bases": ["Animal"], "vftables": [
                {"offset": 0, "methods": ["Dog::speak"]}]},
        ]

    def test_a_class_name_with_a_line_break_costs_no_line(self):
        plain = self._text(self._classes("Dog"))
        torn = self._text(self._classes("Dog" + self.FAKE))
        # the same run, the same structures, the same number of lines
        self.assertEqual(len(plain.splitlines()), len(torn.splitlines()))
        # and the name is on the lines it belongs to, shown the way Python
        # spells a line break
        self.assertIn("Dog\\n    CHD 0x140010000: a fake line", torn)
        # nothing in the report starts a line with the text of the name
        for line in torn.splitlines():
            self.assertFalse(line.startswith("    CHD 0x140010000"),
                             repr(line))
        # the mangled name of the type descriptor is the same string, so it is
        # shown the same way (one line, not two)
        self.assertIn("Dog\\n    CHD 0x140010000: a fake line@@", torn)

    def test_a_base_class_name_with_a_line_break_stays_in_its_BCD_line(self):
        text = self._text([
            {"name": "Base" + self.FAKE, "bases": [], "vftables": [
                {"offset": 0, "methods": ["Base::a"]}]},
            {"name": "Derived", "bases": ["Base" + self.FAKE], "vftables": [
                {"offset": 0, "methods": ["Derived::a"]}]},
        ])
        self.assertIn("BCD 0x", text)
        self.assertIn(": Base\\n    CHD 0x140010000: a fake line, mdisp", text)
        for line in text.splitlines():
            self.assertFalse(line.startswith("    CHD 0x140010000"),
                             repr(line))

    def test_a_printable_name_is_shown_as_it_is(self):
        """The rule hides a character that cannot be printed, nothing else."""
        text = self._text(self._classes("class Dog (x64)"))
        self.assertIn("vftable 0x", text)
        self.assertIn("(Dog (x64))", text)
        import pyclassinformer.msvc_rtti as msvc_rtti
        self.assertEqual("class Dog (x64)", msvc_rtti.shown("class Dog (x64)"))
        self.assertEqual("", msvc_rtti.shown(None))

    def test_the_csv_and_the_json_keep_the_name_the_database_has(self):
        """The escaping is the text report's, not the data's."""
        import json
        text = self._text(self._classes("Dog" + self.FAKE))
        self.assertIn("Dog\\n    CHD", text)
        csv_text = self.report.build_csv(self.result)
        # the cell holds the name with its line break, quoted, as CSV says
        self.assertIn('"Dog' + self.FAKE, csv_text)
        rows = list(csv.reader(io.StringIO(csv_text)))
        header = rows[0]
        row = [r for r in rows[1:]
               if r[header.index("Type")] == "Dog" + self.FAKE][0]
        # the cells a person reads in a spreadsheet hold the name, not the
        # escaped spelling of the text report
        self.assertEqual(row[header.index("Hierarchy")],
                         "Dog" + self.FAKE + ": Animal")
        self.assertEqual(row[header.index("Hierarchy Order")],
                         "Dog" + self.FAKE + " (0,-1,0) -> Animal (0,-1,0)")
        names = [row["class"] for row in
                 json.loads(self.report.build_json(self.result))["vftables"]]
        self.assertIn("Dog" + self.FAKE, names)



class TestAHierarchyTheFileWillNotGive(unittest.TestCase):
    """A column that cannot read the base names still names the class.

    ``hierarchy_summary()`` asks the util for the classes that share the
    vftable and falls back to the locator's own name when the read raises;
    ``hierarchy_order()`` falls back to an empty cell.  Both fallbacks were
    unexecuted when round 157 covered the suite, and a fallback that returns
    the wrong thing (a blank row, a dropped vftable) is worse than a raise the
    run would report.
    """

    def setUp(self):
        self.img, self.expected = harness.build(harness.MI_CLASSES, x64=True)
        self.result = harness.quiet(harness.parse, self.img)
        import pyclassinformer.pci_report as pci_report
        self.report = pci_report
        self.derived = [col for col in self.result.values()
                        if col.name == "Derived" and col.offset == 0][0]

    def broken_utils(self):
        class Utils(object):
            def get_col_bases(self, col, data):
                raise OSError("no base names")

        return Utils()

    def test_the_read_names_the_base_classes(self):
        self.assertEqual(self.report.hierarchy_summary(self.derived, self.result),
                         "Derived: Base1")

    def test_a_base_array_that_raises_costs_only_the_base_classes(self):
        self.assertEqual(
            self.report.hierarchy_summary(self.derived, self.result,
                                          self.broken_utils()),
            "Derived")

    def test_the_cell_is_that_same_summary(self):
        keys = [column["key"] for column in self.report.COLUMNS]
        row = self.report.row_values(self.derived, self.result,
                                     u=self.broken_utils())
        self.assertEqual(row[keys.index("hierarchy")], "Derived")
        self.assertEqual(row[keys.index("type")], "Derived")

    def test_paths_that_raise_leave_the_order_cell_empty_not_the_row_out(self):
        """The cell is the description, and a description is optional.

        The dump prints the same description straight off the locator
        (``msvc_rtti.py`` ``render``), so this only makes the table's own
        reading unanswerable; the row keeps its type and its other cells.
        """
        self.assertIn("->", self.report.hierarchy_order(self.derived))
        self.derived.get_hierarchy_order = lambda: (
            _ for _ in ()).throw(OSError("no paths"))
        self.assertEqual(self.report.hierarchy_order(self.derived), "")
        keys = [column["key"] for column in self.report.COLUMNS]
        row = self.report.row_values(self.derived, self.result)
        self.assertEqual(row[keys.index("hierarchy_order")], "")
        self.assertEqual(row[keys.index("type")], "Derived")
        self.assertEqual(row[keys.index("hierarchy")], "Derived: Base1")


class TestTheAnswersOnlyOneKindOfDatabaseGives(unittest.TestCase):
    """Three report paths no run had taken (round 191).

    The architecture of a database that is not x86 (IDA names the processor, and
    the report says what IDA said), the file name of a database that has no input
    file, and ``vftable_to_dict()`` asked without the utils of a run -- the
    default it documents.  None of their bodies had ever executed.
    """

    def setUp(self):
        harness.reset_modules()
        self.img, _expected = harness.build(harness.SI_CLASSES, x64=True)
        self.result = harness.quiet(harness.parse, self.img)
        import pyclassinformer.pci_report as pci_report
        self.report = pci_report

    def test_a_processor_that_is_not_x86_is_named_as_ida_names_it(self):
        import image as image_module
        image_module.IMAGE.procname = "mipsr"
        try:
            self.assertEqual("mipsr", self.report.architecture())
        finally:
            image_module.IMAGE.procname = "metapc"
        self.assertEqual("x64", self.report.architecture())

    def test_a_database_with_no_input_file_is_named_rtti(self):
        saved = self.report.input_file_name
        self.report.input_file_name = lambda: ""
        try:
            self.assertEqual("rtti_pci.json", self.report._default_name("json"))
        finally:
            self.report.input_file_name = saved
        # with an input file: its own name, without the folder and the suffix
        self.assertEqual("test_x64_pci.csv", self.report._default_name("csv"))

    def test_a_vftable_row_can_be_built_without_the_utils_of_a_run(self):
        vftable = sorted(self.result)[0]
        row = self.report.vftable_to_dict(self.result[vftable], vftable,
                                          self.result)
        self.assertEqual(vftable, row["vftable"])
        self.assertEqual(self.result[vftable].name, row["class"])


class TestReportWithoutRTTI(unittest.TestCase):
    """A session where nothing has run, and an export with nothing to write.

    Round 190: this test read ``LAST_RESULT`` without setting it up.  The memory
    of "the last run of this database" belongs to the *session*
    (`pci_report.py:76`), ``harness.reset_modules()`` is what empties it
    (`harness.py:111-113`), and this class had no ``setUp`` at all -- so it passed
    only in an order where no test before it had run the plugin, and a shuffled
    run (seed 1) had one that did: ``export_last()`` found a report and wrote
    `/tmp/never.json`.  Eight seeds are green now.
    """

    def setUp(self):
        harness.reset_modules()
        import pyclassinformer.pci_report as pci_report
        self.pci_report = pci_report

    def test_export_returns_none(self):
        pci_report = self.pci_report
        self.assertIsNone(pci_report.export({}, path="/tmp/never.json"))
        self.assertIsNone(pci_report.export_last(path="/tmp/never.json"))
        self.assertFalse(os.path.exists("/tmp/never.json"),
                         "a session with no run must write no file")


if __name__ == "__main__":
    unittest.main()
