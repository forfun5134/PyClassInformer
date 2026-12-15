"""Tests of the RTTI parser (x86/x64, SI/MI, broken RTTI, ...)."""

import json
import unittest

import harness


class TestUnsupportedBinaries(unittest.TestCase):
    """A database the parser cannot read: one warning, no work, no changes."""

    def setUp(self):
        harness.reset_modules()

    @staticmethod
    def _image(procname="metapc", filetype=None, filetype_name=None):
        img, _ = harness.build(harness.SI_CLASSES, x64=True, procname=procname)
        if filetype is not None:
            img.filetype = filetype
            img.filetype_name = filetype_name
            img.use()                    # the database is built before it is used
        return img

    def test_a_platform_it_does_not_know(self):
        import ida_idp
        result, out = harness.capture_stdout(harness.parse, self._image("mipsr"))
        self.assertEqual(result, {})
        # the number in the warning is the processor id IDA itself reports
        self.assertEqual(ida_idp.PLFM_MIPS, 0xc)                 # idp.hpp:471
        self.assertEqual(out.strip(),
                         "[PyClassInformer] Warning: The platform is not supported (0xc). "
                         "This only supports x86/x64, ARM/ARM64.")

    def test_a_format_it_does_not_know(self):
        result, out = harness.capture_stdout(
            harness.parse, self._image(filetype=0x12,
                                       filetype_name="Executable file for x86-64 (ELF)"))
        self.assertEqual(result, {})
        self.assertEqual(out.strip(),
                         "[PyClassInformer] Warning: The binary format is not supported "
                         "(Executable file for x86-64 (ELF)). This only supports PE.")

    def test_nothing_is_written_to_an_unsupported_database(self):
        """The structures are not registered for a database nothing is read from."""
        import pyclassinformer.ida_compat as ida_compat
        harness.quiet(harness.parse, self._image("mipsr"))
        self.assertIsNone(ida_compat.get_named_tinfo("RTTICompleteObjectLocator"))
        # ... while a supported database gets them
        harness.quiet(harness.parse, self._image())
        self.assertIsNotNone(ida_compat.get_named_tinfo("RTTICompleteObjectLocator"))

    def test_arm_and_arm64_are_supported(self):
        for procname in ("ARM", "arm64", "ARMv7"):
            result = harness.quiet(harness.parse, self._image(procname))
            self.assertTrue(result, procname)

    def test_the_sentence_lists_what_the_lists_hold(self):
        import pyclassinformer.msvc_rtti as msvc_rtti
        parser = msvc_rtti.rtti_parser
        for platform in parser.platforms:
            self.assertIn(platform, parser.PLATFORM_NAMES, hex(platform))
        for form in parser.formats:
            self.assertIn(form, parser.FORMAT_NAMES, hex(form))
        self.assertEqual(parser.supported_names(parser.PLATFORM_NAMES, parser.platforms),
                         "x86/x64, ARM/ARM64")
        self.assertEqual(parser.supported_names(parser.FORMAT_NAMES, parser.formats), "PE")

    def test_the_sentence_comes_from_the_lists(self):
        """Changing what is supported changes the warning (no stale sentence)."""
        import ida_idp
        import pyclassinformer.msvc_rtti as msvc_rtti
        parser = msvc_rtti.rtti_parser
        original = (list(parser.platforms), dict(parser.PLATFORM_NAMES))
        try:
            parser.platforms = [ida_idp.PLFM_MIPS]
            parser.PLATFORM_NAMES = {ida_idp.PLFM_MIPS: "MIPS"}
            result, out = harness.capture_stdout(harness.parse, self._image())
            self.assertEqual(result, {})
            self.assertEqual(out.strip(),
                             "[PyClassInformer] Warning: The platform is not supported "
                             "(0x0). This only supports MIPS.")
        finally:
            parser.platforms, parser.PLATFORM_NAMES = original


class TestSingleInheritance(unittest.TestCase):

    def setUp(self):
        self.img, self.expected = harness.build(harness.SI_CLASSES, x64=True)
        self.result = harness.quiet(harness.parse, self.img)

    def test_all_vftables_found(self):
        self.assertEqual(set(self.result), set(self.expected["vftables"]))
        self.assertEqual(len(self.result), 2)

    def test_class_names(self):
        names = {self.result[ea].name for ea in self.result}
        self.assertEqual(names, {"Animal", "Dog"})

    def test_virtual_methods(self):
        for ea, info in self.expected["vftables"].items():
            self.assertEqual(self.result[ea].vfeas, info["methods"],
                             "methods of %s" % info["class"])

    def test_hierarchy(self):
        animal = [c for c in self.result.values() if c.name == "Animal"][0]
        dog = [c for c in self.result.values() if c.name == "Dog"][0]
        self.assertEqual(animal.get_hierarchy_order(), "Animal (0,-1,0)")
        self.assertEqual(dog.get_hierarchy_order(), "Dog (0,-1,0) -> Animal (0,-1,0)")
        self.assertEqual([b.name for b in dog.bases], ["Dog", "Animal"])
        self.assertEqual(dog.nb_bases, 2)
        self.assertEqual(animal.nb_bases, 1)

    def test_offsets_and_flags(self):
        for col in self.result.values():
            self.assertEqual(col.offset, 0)
            self.assertEqual(col.flags, "")
            self.assertEqual(col.sig, 1)          # x64 locator signature

    def test_rtti_addresses(self):
        for ea, info in self.expected["vftables"].items():
            col = self.result[ea]
            self.assertEqual(col.ea, info["col"])
            self.assertEqual(col.tdea, info["td"])
            self.assertEqual(col.chdea, info["chd"])
            self.assertEqual(col.bcaea, info["bca"])
            self.assertEqual(col.col_ptr_ea, info["col_ptr"])

    def test_possible_ctors_reference_the_rtti_pointer(self):
        # the compiler generated code references the *start* of the vftable
        # (the slot that holds the RTTI pointer), not the first method
        for ea, info in self.expected["vftables"].items():
            self.assertIn(info["ctor"], self.result[ea].refeas)

    def test_vftable_is_named(self):
        import ida_name
        for ea, info in self.expected["vftables"].items():
            self.assertEqual(ida_name.get_name(info["col_ptr"]), "vtable__" + info["class"])

    def test_the_second_address_is_named_when_the_first_is_refused(self):
        """``set_name()`` is "retval 0 failure" (name.hpp:49).

        The loop used to break on the *attempt*: a name the model refuses -- a
        duplicate, a tail byte, a name too long for the database -- left both
        addresses unnamed, and the second one was never tried (round 91).
        """
        import ida_name
        wanted = dict((info["col_ptr"], "vtable__" + info["class"])
                      for info in self.expected["vftables"].values())
        saved = ida_name.set_name

        def refuse_the_first(ea, name, flags=0):
            if ea in wanted:
                return False                  # IDA would not name the col_ptr
            return saved(ea, name, flags)

        ida_name.set_name = refuse_the_first
        try:
            image, _expected = harness.build(harness.SI_CLASSES, x64=True)
            result = harness.quiet(harness.parse, image)
        finally:
            ida_name.set_name = saved
        for col_ptr, name in wanted.items():
            # the slot after the col_ptr is the vftable symbol IDA uses when the
            # other convention is in force
            self.assertEqual(ida_name.get_name(col_ptr + 8), name)
            self.assertEqual(result[col_ptr + 8].name, name[len("vtable__"):])

    def test_parse_on_a_subrange(self):
        """The scan must find a vftable anywhere in the scanned range."""
        import pyclassinformer.msvc_rtti as msvc_rtti
        ptr = 8
        for ea, info in self.expected["vftables"].items():
            sub = harness.quiet(msvc_rtti.rtti_parser.parse, ea, ea + ptr * 3)
            self.assertIn(ea, sub)
            self.assertEqual(sub[ea].name, info["class"])

    def test_col_group_cache(self):
        """The COL grouping cache must follow the result dictionary."""
        import pyclassinformer.pci_utils as pci_utils
        u = pci_utils.utils.get()
        ea = sorted(self.result)[0]
        col = self.result[ea]
        self.assertEqual(u.get_col_offs(col, self.result), [0])
        # a copy of the dictionary is a different cache key and must work too
        copy = dict(self.result)
        self.assertEqual(u.get_col_offs(copy[ea], copy), [0])
        # ... and the cached result must not leak into the next dictionary
        self.assertEqual(u.get_col_offs(col, self.result), [0])

    def test_existing_names_are_preserved(self):
        """Applying the RTTI structures must not delete IDA's names."""
        import ida_name
        import image
        self.assertEqual(image.IMAGE.deleted_names, [])
        for info in self.expected["vftables"].values():
            # IDA names type descriptors "??_R0" + the type mangling
            self.assertTrue(ida_name.get_name(info["td"]).startswith("??_R0"))
            self.assertEqual(ida_name.get_name(info["col_ptr"]), "vtable__" + info["class"])

    def test_summary(self):
        import pyclassinformer.msvc_rtti as msvc_rtti
        summary = msvc_rtti.rtti_parser.summarize(self.result)
        self.assertEqual(summary["vftables"], 2)
        self.assertEqual(summary["classes"], 2)
        self.assertEqual(summary["vfuncs"], 4)
        self.assertEqual(summary["unique_vfuncs"], 4)
        self.assertEqual(summary["pure_virtual"], 0)
        self.assertEqual(summary["multiple_inheritance"], 0)

    def test_idempotent(self):
        # parsing the same database twice must return the same result
        result2 = harness.quiet(harness.parse, self.img)
        self.assertEqual({ea: c.name for ea, c in result2.items()},
                         {ea: c.name for ea, c in self.result.items()})


class TestAnAnalysisThatDidNotFinish(unittest.TestCase):
    """``auto_wait()``: "return false if the user clicked cancel" (auto.hpp:238).

    The parser calls it five times per run -- before typing, and around each
    re-apply of the RTTI structures -- and dropped every answer until round
    101: a Ctrl-Break left the queues unemptied, the parser read bytes IDA had
    not typed yet, and nothing said the result could be short.
    """

    def parse(self):
        img, _expected = harness.build(harness.SI_CLASSES, x64=True)
        return harness.capture_stdout(harness.parse, img)

    def test_a_cancelled_analysis_is_one_line(self):
        import ida_auto
        saved = ida_auto.auto_wait
        waits = []
        def refuse():
            waits.append(True)
            return False
        ida_auto.auto_wait = refuse
        try:
            result, out = self.parse()
        finally:
            ida_auto.auto_wait = saved
        # the parse still answers what it can ...
        self.assertEqual(2, len(result))
        # ... every wait is made and its answer read (five per scanned range,
        # and this image has two) ...
        self.assertEqual(0, len(waits) % 5)
        self.assertGreaterEqual(len(waits), 5)
        # ... and the line is one per run, not one per wait or per range
        self.assertEqual(1, out.count("the analysis was not completed"))
        self.assertIn("[PyClassInformer] Warning: the analysis was not completed "
                      "(auto_wait() answered False: the analysis was cancelled), "
                      "so the RTTI found in this database may be incomplete.", out)

    def test_an_analysis_that_raises_says_which_call(self):
        import ida_auto
        saved = ida_auto.auto_wait
        def boom():
            raise RuntimeError("the kernel is busy")
        ida_auto.auto_wait = boom
        try:
            result, out = self.parse()
        finally:
            ida_auto.auto_wait = saved
        self.assertEqual(2, len(result))
        self.assertIn("the analysis was not completed (auto_wait() raised "
                      "RuntimeError: the kernel is busy)", out)

    def test_a_finished_analysis_says_nothing(self):
        _result, out = self.parse()
        self.assertNotIn("the analysis was not completed", out)

    def test_the_line_comes_back_in_the_next_run(self):
        """One per *run*, not one per session: a second parse says it again."""
        import ida_auto
        saved = ida_auto.auto_wait
        ida_auto.auto_wait = lambda: False
        try:
            _first, out_one = self.parse()
            _second, out_two = self.parse()
        finally:
            ida_auto.auto_wait = saved
        self.assertEqual(1, out_one.count("the analysis was not completed"))
        self.assertEqual(1, out_two.count("the analysis was not completed"))


class TestTheStructuresTheDatabaseRefused(unittest.TestCase):
    """One line per run when the RTTI structures could not be typed in.

    ``del_items()`` is "``\\return`` true on successful operation, otherwise
    false" (bytes.hpp:811), ``create_struct()``/``create_data()`` is
    "``\\return`` success" (:1612), ``apply_tinfo()`` is "``\\return``
    success" too (typeinf.hpp:2793) -- and every ``apply_struct()`` answer was
    thrown away at every one of its seven call sites (round 102).  The parse
    does not need the types; the *listing* does, and a database that refused
    them showed raw bytes with nothing said.
    """

    def parse(self):
        img, _expected = harness.build(harness.SI_CLASSES, x64=True)
        return harness.capture_stdout(harness.parse, img)

    def refuse(self):
        import ida_bytes
        import ida_typeinf
        saved = (ida_bytes.create_struct, ida_typeinf.apply_tinfo)
        ida_bytes.create_struct = lambda ea, size, tid, force=False: False
        ida_typeinf.apply_tinfo = lambda ea, tif, flags=0: False
        return saved

    def restore(self, saved):
        import ida_bytes
        import ida_typeinf
        ida_bytes.create_struct, ida_typeinf.apply_tinfo = saved

    def test_a_refused_structure_is_one_line_per_run(self):
        saved = self.refuse()
        try:
            result, out = self.parse()
        finally:
            self.restore(saved)
        # the parse itself is unaffected ...
        self.assertEqual(2, len(result))
        # ... and the line is one, whatever the number of structures
        self.assertEqual(1, out.count("could not be typed in the database"))
        self.assertIn("[PyClassInformer] Warning: ", out)
        self.assertIn("RTTI structures could not be typed in the database "
                      "(the first is RTTITypeDescriptor at 0x140003000: "
                      "create_struct() answered False; apply_tinfo() answered "
                      "False); the listing shows those bytes untyped, and the "
                      "parse itself is unaffected.", out)

    def test_a_clean_run_says_nothing(self):
        _result, out = self.parse()
        self.assertNotIn("could not be typed in the database", out)

    def test_the_count_is_the_number_of_structures(self):
        saved = self.refuse()
        try:
            _result, out = self.parse()
        finally:
            self.restore(saved)
        import re
        match = re.search(r"Warning: (\d+) RTTI structures could not be typed",
                          out)
        self.assertIsNotNone(match)
        self.assertGreaterEqual(int(match.group(1)), 5)

    def test_one_structure_is_named_in_the_singular(self):
        """The sentence is written for one, not "1 structures"."""
        from pyclassinformer import ida_compat, msvc_rtti
        untyped_saved = dict(ida_compat._UNTYPED)
        ida_compat.reset_cache()
        ida_compat._UNTYPED[0x1234] = ("RTTITypeDescriptor",
                                       "create_struct() answered False")
        try:
            said, out = harness.capture_stdout(msvc_rtti._say_untyped_structures)
        finally:
            ida_compat._UNTYPED.clear()
            ida_compat._UNTYPED.update(untyped_saved)
        self.assertTrue(said)
        self.assertIn("Warning: 1 RTTI structure could not be typed in the "
                      "database (RTTITypeDescriptor at 0x1234: create_struct() "
                      "answered False); the listing shows its bytes untyped, and "
                      "the parse itself is unaffected.", out)


class TestTheStructuresThatRaise(unittest.TestCase):
    """A structure IDA cannot make is a warning and a layout, not a lost parse.

    ``create_struct()`` is called through :mod:`pyclassinformer.ida_compat`, and
    an *exception* there is not the ``False`` of the rows above: the parser falls
    back to a layout computed from the member list and keeps going
    (``msvc_rtti.py:1035-1042``).  Nothing tested that sentence, so nothing would
    have noticed it going away.
    """

    def parse_with(self, patch):
        """Build the image *first*: ``harness.build()`` reloads the modules."""
        img, _expected = harness.build(harness.SI_CLASSES, x64=True)
        saved = patch()
        try:
            return harness.capture_stdout(harness.parse, img)
        finally:
            saved()

    def test_a_structure_that_raises_becomes_a_layout(self):
        import pyclassinformer.ida_compat as ida_compat

        def refuse():
            saved = ida_compat.create_struct

            def boom(name, members, x64, *args, **kwargs):
                raise ValueError("boom")

            ida_compat.create_struct = boom
            return lambda: setattr(ida_compat, "create_struct", saved)

        result, out = self.parse_with(refuse)
        # the parse does not depend on the type being in the database ...
        self.assertEqual(2, len(result))
        # ... and the sentence names the structure and the reason
        self.assertIn("[PyClassInformer] Warning: could not create "
                      "RTTITypeDescriptor (boom).", out)

    def test_a_hierarchy_that_raises_is_one_line_per_vftable(self):
        import pyclassinformer.msvc_rtti as msvc_rtti

        def refuse():
            saved = msvc_rtti.RTTIBaseClassArray.parse_bca

            def boom(self, *args, **kwargs):
                raise ValueError("boom")

            msvc_rtti.RTTIBaseClassArray.parse_bca = boom
            return lambda: setattr(msvc_rtti.RTTIBaseClassArray, "parse_bca",
                                   saved)

        result, out = self.parse_with(refuse)
        self.assertEqual(2, len(result))
        self.assertIn("[PyClassInformer] Warning: parsing the class hierarchy "
                      "of Animal at ", out)
        self.assertIn("failed (boom).", out)


class TestX86(unittest.TestCase):

    def setUp(self):
        self.img, self.expected = harness.build(harness.SI_CLASSES, x64=False)
        self.result = harness.quiet(harness.parse, self.img)

    def test_found(self):
        self.assertEqual(set(self.result), set(self.expected["vftables"]))

    def test_signature_is_zero_on_x86(self):
        for col in self.result.values():
            self.assertEqual(col.sig, 0)

    def test_methods(self):
        for ea, info in self.expected["vftables"].items():
            self.assertEqual(self.result[ea].vfeas, info["methods"])


class TestARM(unittest.TestCase):
    """32 bit ARM stores the Thumb state in bit 0 of the vftable entries."""

    def test_thumb_entries_are_normalized(self):
        img, expected = harness.build(harness.SI_CLASSES, x64=False,
                                      thumb=True, procname="ARM")
        result = harness.quiet(harness.parse, img)
        self.assertEqual(set(result), set(expected["vftables"]))
        import pyclassinformer.pci_utils as pci_utils
        self.assertTrue(pci_utils.utils.get().is_arm32)
        for ea, info in expected["vftables"].items():
            self.assertEqual(result[ea].vfeas, info["methods"])
            for vfea in result[ea].vfeas:
                self.assertEqual(vfea & 1, 0)

    def test_report_architecture(self):
        img, expected = harness.build(harness.SI_CLASSES, x64=False,
                                      thumb=True, procname="ARM")
        result = harness.quiet(harness.parse, img)
        import json
        import pyclassinformer.pci_report as pci_report
        self.assertEqual(json.loads(pci_report.build_json(result))["architecture"], "arm")

        img, expected = harness.build(harness.SI_CLASSES, x64=True, procname="ARM")
        result = harness.quiet(harness.parse, img)
        doc = json.loads(pci_report.build_json(result))
        self.assertEqual(doc["architecture"], "arm64")
        self.assertFalse(pci_utils_is_arm32())

    def test_arm64_has_no_thumb_bit(self):
        img, expected = harness.build(harness.SI_CLASSES, x64=True, procname="ARM")
        result = harness.quiet(harness.parse, img)
        self.assertFalse(pci_utils_is_arm32())
        for ea, info in expected["vftables"].items():
            self.assertEqual(result[ea].vfeas, info["methods"])


def pci_utils_is_arm32():
    import pyclassinformer.pci_utils as pci_utils
    return pci_utils.utils.get().is_arm32


class TestMultipleInheritance(unittest.TestCase):

    def setUp(self):
        self.img, self.expected = harness.build(harness.MI_CLASSES, x64=True)
        self.result = harness.quiet(harness.parse, self.img)

    def test_all_vftables_found(self):
        self.assertEqual(set(self.result), set(self.expected["vftables"]))
        derived = [c for c in self.result.values() if c.name == "Derived"]
        self.assertEqual(len(derived), 2)

    def test_offsets(self):
        offsets = sorted(c.offset for c in self.result.values() if c.name == "Derived")
        self.assertEqual(offsets, [0, 8])

    def test_multiple_inheritance_flag(self):
        for col in self.result.values():
            if col.name == "Derived":
                self.assertEqual(col.flags, "M")
                self.assertEqual(col.flag_names, "MULTINH")
            else:
                self.assertEqual(col.flags, "")

    def test_hierarchy_paths(self):
        derived = [c for c in self.result.values() if c.name == "Derived" and c.offset == 0][0]
        self.assertEqual(sorted(derived.paths), [0, 8])
        self.assertEqual([[b.name for b in p] for p in derived.paths[0]], [["Derived", "Base1"]])
        self.assertEqual([[b.name for b in p] for p in derived.paths[8]], [["Derived", "Base2"]])

    def test_summary_counts_classes_not_vftables(self):
        import pyclassinformer.lib_classes_checker as libchk
        import pyclassinformer.msvc_rtti as msvc_rtti
        libchk.set_libflag(self.result)
        summary = msvc_rtti.rtti_parser.summarize(self.result)
        self.assertEqual(summary["vftables"], 4)
        self.assertEqual(summary["classes"], 3)
        # Derived has two vftables but is a single class
        self.assertEqual(summary["multiple_inheritance"], 1)
        self.assertEqual(summary["library_classes"], 0)
        self.assertEqual(summary["user_classes"], 3)

    def test_cols_of_the_same_class(self):
        import pyclassinformer.pci_utils as pci_utils
        u = pci_utils.utils.get()
        derived = [c for c in self.result.values() if c.name == "Derived" and c.offset == 0][0]
        self.assertEqual(u.get_col_offs(derived, self.result), [0, 8])
        self.assertEqual([b.name for b in u.get_col_bases(derived, self.result)],
                         ["Derived", "Base1"])
        derived8 = [c for c in self.result.values() if c.name == "Derived" and c.offset == 8][0]
        self.assertEqual([b.name for b in u.get_col_bases(derived8, self.result)], ["Base2"])


class TestDamagedHierarchy(unittest.TestCase):
    """A vftable whose hierarchy descriptor is damaged is still a vftable."""

    def _parse(self, **kwargs):
        classes = [{"name": "Animal", "bases": [], "vftables": [
            {"offset": 0, "methods": ["Animal::speak", "Animal::eat"]}]}]
        cls = dict(classes[0])
        cls.update(kwargs)
        img, expected = harness.build([cls], x64=True)
        return harness.capture_stdout(harness.parse, img)

    def _only(self, result):
        self.assertEqual(len(result), 1)
        return list(result.values())[0]

    def test_a_wrong_signature_is_reported(self):
        result, output = self._parse(bad_chd_signature=True)
        col = self._only(result)
        self.assertEqual(col.name, "Animal")
        self.assertEqual(len(col.vfeas), 2)
        # the hierarchy is gone, and no number of entries is invented
        self.assertEqual(col.nb_bases, 0)
        self.assertEqual(col.bases, [])
        self.assertIn("the class hierarchy of Animal at 0x", output)
        self.assertIn("is ignored (signature 0x1)", output)

    def test_an_impossible_count_is_reported(self):
        result, output = self._parse(bad_chd_count=0)
        col = self._only(result)
        self.assertEqual(col.nb_bases, 0)
        self.assertIn("is ignored (0 entries)", output)

    def test_a_count_from_nowhere_is_reported(self):
        result, output = self._parse(bad_chd_count=0x7FFFFFFF)
        col = self._only(result)
        self.assertEqual(col.nb_bases, 0)
        self.assertIn("2147483647 entries", output)
        # it must not try to read (or apply a structure type to) the array
        self.assertIsNone(col.chd.bca)

    def test_an_unmapped_base_class_array_is_reported(self):
        result, output = self._parse(bad_bca_ptr=True)
        col = self._only(result)
        self.assertEqual(col.nb_bases, 0)
        self.assertIn("base class array 0x140000000 is not mapped", output)

    def test_the_class_is_still_reported_everywhere(self):
        """The report, the row and the tree must still work for such a class."""
        result, output = self._parse(bad_chd_signature=True)
        col = self._only(result)
        import pyclassinformer.pci_report as pci_report
        import pyclassinformer.msvc_rtti as msvc_rtti
        text = pci_report.build_text(result)
        self.assertIn("CHD {:#x}: ignored, signature 0x1".format(col.chdea), text)
        self.assertIn("vftable {:#x}".format(col.vftable), text)
        document = json.loads(pci_report.build_json(result))
        entry = document["vftables"][0]
        self.assertEqual(entry["num_base_classes"], 0)
        self.assertEqual(entry["hierarchy"], [])
        self.assertEqual(entry["all_hierarchy_paths"], [])
        rows = [pci_report.row_values(c, result, pci_report.get_utils(), vftable=ea)
                for ea, c in result.items()]
        self.assertTrue(rows)
        self.assertEqual(msvc_rtti.rtti_parser.summarize(result)["vftables"], 1)

    def test_the_base_classes_helper_survives_it(self):
        result, output = self._parse(bad_chd_signature=True)
        col = self._only(result)
        import pyclassinformer.method_classifier as mc
        import pyclassinformer.pci_utils as pci_utils
        u = pci_utils.utils.get()
        self.assertEqual(u.get_col_bases(col, result), [])
        self.assertEqual({ea: [] for ea in result}, mc.get_base_classes(result))

    def test_the_tree_says_the_hierarchy_was_ignored(self):
        result, output = self._parse(bad_chd_signature=True)
        import pyclassinformer.method_classifier as mc
        tree = harness.quiet(mc.method_classifier, result)
        names = [tree.OnGetLine(i)[1] for i in range(tree.OnGetSize())]
        self.assertIn("CHD at {:#x} (ignored, signature 0x1)".format(
            list(result.values())[0].chdea), names)
        # ... and the vftable, the locator and the methods are all there
        self.assertTrue([n for n in names if n.startswith("vtable__")], names)
        self.assertTrue([n for n in names if n.startswith("COL at")], names)
        self.assertIn("Animal::speak", names)

    def test_a_class_without_a_hierarchy_is_still_usable(self):
        """The comments, the tree and the list must not need the base classes."""
        result, output = self._parse(bad_chd_signature=True)
        import pyclassinformer.method_classifier as mc
        import pyclassinformer.pci_annotate as pci_annotate
        import pyclassinformer.pci_config as pci_config
        tree = harness.quiet(mc.method_classifier, result,
                             config=pci_config.pci_config())
        self.assertIsNotNone(tree)
        self.assertTrue(tree.OnGetSize() > 0)
        counters = harness.quiet(pci_annotate.annotate, result)
        self.assertTrue(counters)


class TestBrokenRTTI(unittest.TestCase):

    def test_the_invalid_base_class_descriptors_are_counted_once(self):
        """A damaged array is reported in one line, not one line per entry."""
        classes = [{"name": "Animal", "bases": [], "vftables": [
            {"offset": 0, "methods": ["Animal::speak"]}]}]
        classes[0]["bca_holes"] = 8
        img, expected = harness.build(classes, x64=True)
        result, output = harness.capture_stdout(harness.parse, img)
        self.assertEqual(len(result), 1)
        lines = [line for line in output.splitlines()
                 if "RTTIBaseClassArray" in line]
        self.assertEqual(len(lines), 1, output)
        self.assertIn("8 of the 9 entries", lines[0])
        self.assertIn("are invalid and were skipped (first: 0x140000000)", lines[0])
        # the valid entry is still there
        col = list(result.values())[0]
        self.assertEqual([b.name for b in col.bases], ["Animal"])

    def test_a_single_invalid_descriptor_reads_as_one(self):
        classes = [{"name": "Animal", "bases": [], "vftables": [
            {"offset": 0, "methods": ["Animal::speak"]}]}]
        classes[0]["bca_holes"] = 1
        img, expected = harness.build(classes, x64=True)
        result, output = harness.capture_stdout(harness.parse, img)
        lines = [line for line in output.splitlines() if "RTTIBaseClassArray" in line]
        self.assertEqual(len(lines), 1, output)
        self.assertIn("1 of the 2 entries in the RTTIBaseClassArray", lines[0])
        self.assertIn("is invalid and was skipped", lines[0])

    def test_invalid_signature_is_ignored(self):
        img, expected = harness.build(harness.SI_CLASSES, x64=True,
                                      extra_setup=lambda i: i.add_bogus_rtti())
        result = harness.quiet(harness.parse, img)
        self.assertEqual(set(result), set(expected["vftables"]))
        for ea in result:
            self.assertNotEqual(result[ea].name, "bogus_method")

        # a rejected candidate must not leave a structure behind: every
        # structure that was applied belongs to the RTTI data that was parsed
        import image
        applied = {ea for eas in image.IMAGE.struct_applied.values() for ea in eas}
        valid = set()
        for col in result.values():
            valid |= {col.ea, col.td.ea, col.chd.ea, col.chd.bca.ea}
            valid |= {bcd.ea for bcd in col.bases}
            for bcd in col.bases:
                if bcd.chdea != image.BADADDR:
                    valid.add(bcd.chdea)
        self.assertEqual(applied - valid, set(),
                         "structures applied outside of the RTTI data")

    def test_no_rtti(self):
        img = harness.build([], x64=True)[0]
        result = harness.quiet(harness.parse, img)
        self.assertEqual(result, {})
        # the report writer and the summary must cope with an empty result
        import pyclassinformer.pci_report as pci_report
        import pyclassinformer.msvc_rtti as msvc_rtti
        self.assertEqual(msvc_rtti.rtti_parser.summarize({})["vftables"], 0)
        self.assertIn("\"vftables\": []", pci_report.build_json({}))
        self.assertIsNone(pci_report.export({}, path="/tmp/should_not_exist.json"))

    def test_base_class_without_pchd(self):
        """A BCD whose pClassDescriptor is 0 must not be applied to the image base."""
        import image

        def setup(img):
            # the BCD of "Animal" (second entry of Dog's BCA) gets a NULL pCHD
            cls = "Dog"
            info = img.expected["classes"][cls]
            bcd_ea = info["bca"]  # first entry = Dog's own BCD... set the base's
            img.img.write_uint(bcd_ea + 24, 0, 4)  # pClassDescriptor = 0

        img, expected = harness.build(harness.SI_CLASSES, x64=True, extra_setup=setup)
        harness.quiet(harness.parse, img)
        # nothing must have been applied to the image base or outside a section
        applied = [ea for eas in image.IMAGE.struct_applied.values() for ea in eas]
        self.assertNotIn(img.imagebase, applied)
        for ea in applied:
            self.assertIsNotNone(image.IMAGE.get_segment(ea),
                                 "structure applied outside of the image: %#x" % ea)


class TestNames(unittest.TestCase):

    def test_long_class_name(self):
        long_name = "C" + "x" * 700
        classes = [{"name": long_name, "bases": [], "vftables": [
            {"offset": 0, "methods": ["long::f"]}]}]
        img, expected = harness.build(classes, x64=True)
        result = harness.quiet(harness.parse, img)
        self.assertEqual(len(result), 1)
        self.assertEqual(list(result.values())[0].name, long_name)

    def test_template_name_without_demangler(self):
        # the mini demangler of the mock refuses templates; the parser must
        # fall back to the raw mangled name instead of dropping the class
        import pyclassinformer.msvc_rtti as msvc_rtti
        self.assertEqual(
            msvc_rtti.fallback_type_name(".?AVFoo@Bar@@"), "Bar::Foo")
        self.assertEqual(msvc_rtti.fallback_type_name(".?AVAnimal@@"), "Animal")

    def test_a_mangling_that_ends_with_one_at_sign(self):
        """`?AVDog@` -- a nested or partially written name (round 191).

        The two-at-sign spelling is the whole-name case and was tested; the one
        at sign is what a name written by hand or cut by a database occasionally
        has, and the branch that drops it (`msvc_rtti.py:956-957`) had never run.
        """
        import pyclassinformer.msvc_rtti as msvc_rtti
        self.assertEqual(msvc_rtti.fallback_type_name("?AVDog@"), "Dog")
        self.assertEqual(msvc_rtti.fallback_type_name(".?AUDog@"), "Dog")
        self.assertEqual(msvc_rtti.fallback_type_name("?AV"), "?AV")

    def test_strip(self):
        import pyclassinformer.msvc_rtti as msvc_rtti
        self.assertEqual(msvc_rtti.strip("class Foo `RTTI Type Descriptor'"), "Foo")
        self.assertEqual(msvc_rtti.strip("struct ns::Bar `RTTI Type Descriptor'"), "ns::Bar")
        self.assertEqual(msvc_rtti.strip("int `RTTI Type Descriptor'"), "int")
        self.assertEqual(msvc_rtti.strip("Foo"), "Foo")
        self.assertEqual(msvc_rtti.strip(None), None)


class TestTheBaseStructure(unittest.TestCase):
    """``RTTIStruc`` itself is a description, not a structure of a database.

    ``get_members()`` is the one member every subclass fills in, and the base
    answers `NotImplementedError` -- a line no run had executed (round 191).
    """

    def test_the_base_structure_refuses_to_describe_its_members(self):
        import pyclassinformer.msvc_rtti as msvc_rtti
        with self.assertRaises(NotImplementedError):
            msvc_rtti.RTTIStruc.get_members()


    def test_every_structure_says_what_its_members_are(self):
        """The base answers ``NotImplementedError``; every subclass must not.

        A subclass that forgot ``get_members()`` would look complete -- it has
        a name and a size -- and fail only when ``ensure_registered()`` reached
        the base, once per parse, in the field.  Five structures inherit from
        ``RTTIStruc``; each one has to describe its own members.
        """
        import pyclassinformer.msvc_rtti as msvc_rtti
        structures = [obj for obj in vars(msvc_rtti).values()
                      if isinstance(obj, type)
                      and issubclass(obj, msvc_rtti.RTTIStruc)
                      and obj is not msvc_rtti.RTTIStruc]
        self.assertEqual(
            sorted(cls.__name__ for cls in structures),
            ["RTTIBaseClassArray", "RTTIBaseClassDescriptor",
             "RTTIClassHierarchyDescriptor", "RTTICompleteObjectLocator",
             "RTTITypeDescriptor"])
        for cls in structures:
            self.assertIsInstance(cls.__dict__.get("get_members"), classmethod,
                                  "%s does not fill in get_members()"
                                  % cls.__name__)
            members = cls.get_members()
            self.assertTrue(members, cls.__name__)
            for member in members:
                self.assertIn("name", member, cls.__name__)
                self.assertIn("kind", member, cls.__name__)


class TestPureVirtual(unittest.TestCase):

    def test_purecall_detected(self):
        classes = [{"name": "Abstract", "bases": [], "vftables": [
            {"offset": 0, "methods": ["_purecall", "Abstract::ok"]}]}]
        img, expected = harness.build(classes, x64=True)
        result = harness.quiet(harness.parse, img)
        col = list(result.values())[0]
        self.assertEqual(col.pure_virtual_count, 1)
        self.assertTrue(col.is_abstract)

        import pyclassinformer.msvc_rtti as msvc_rtti
        summary = msvc_rtti.rtti_parser.summarize(result)
        self.assertEqual(summary["pure_virtual"], 1)
        self.assertEqual(summary["abstract_classes"], 1)


class TestStructureBackends(unittest.TestCase):

    def _parse_with(self, force_typeinf):
        img, expected = harness.build(harness.MI_CLASSES, x64=True)
        return harness.quiet(harness.parse, img, force_typeinf=force_typeinf), expected

    def test_typeinf_backend_matches_legacy(self):
        legacy, expected = self._parse_with(False)
        typeinf, _ = self._parse_with(True)
        self.assertEqual(set(legacy), set(typeinf))
        for ea in legacy:
            self.assertEqual(legacy[ea].name, typeinf[ea].name)
            self.assertEqual(legacy[ea].offset, typeinf[ea].offset)
            self.assertEqual(legacy[ea].vfeas, typeinf[ea].vfeas)
            self.assertEqual([b.name for b in legacy[ea].bases],
                             [b.name for b in typeinf[ea].bases])
            self.assertEqual({off: [[b.name for b in path] for path in paths]
                              for off, paths in legacy[ea].paths.items()},
                             {off: [[b.name for b in path] for path in paths]
                              for off, paths in typeinf[ea].paths.items()})
        self.assertEqual(set(legacy), set(expected["vftables"]))

    def test_layouts(self):
        import pyclassinformer.msvc_rtti as msvc_rtti
        import pyclassinformer.ida_compat as ida_compat

        td = ida_compat.compute_layout(msvc_rtti.TD_MEMBERS, True)
        self.assertEqual(td[1], 16)                     # header size on x64
        self.assertEqual(td[0]["name"], 16)
        self.assertEqual(ida_compat.compute_layout(msvc_rtti.TD_MEMBERS, False)[1], 8)

        col = ida_compat.compute_layout(msvc_rtti.COL_MEMBERS_X64, True)
        self.assertEqual(col[1], 24)
        self.assertEqual(col[0]["offset"], 4)
        self.assertEqual(col[0]["pTypeDescriptor"], 12)
        self.assertEqual(col[0]["pClassDescriptor"], 16)
        self.assertEqual(col[0]["pSelf"], 20)
        self.assertEqual(ida_compat.compute_layout(msvc_rtti.COL_MEMBERS, False)[1], 20)

        self.assertEqual(ida_compat.compute_layout(msvc_rtti.BCD_MEMBERS, True)[1], 28)
        self.assertEqual(ida_compat.compute_layout(msvc_rtti.CHD_MEMBERS, True)[1], 16)


class TestDatabaseSwitch(unittest.TestCase):

    def test_structs_are_recreated_for_a_new_database(self):
        img1, expected1 = harness.build(harness.SI_CLASSES, x64=True)
        result1 = harness.quiet(harness.parse, img1)

        # a second database with a different layout
        img2, expected2 = harness.build(harness.MI_CLASSES, x64=False,
                                        input_file="C:/samples/other.exe")
        result2 = harness.quiet(harness.parse, img2)

        self.assertEqual(set(result1), set(expected1["vftables"]))
        self.assertEqual(set(result2), set(expected2["vftables"]))
        self.assertEqual({c.name for c in result2.values()}, {"Base1", "Base2", "Derived"})


class TestSkippedBaseClasses(unittest.TestCase):
    """An entry the array cannot use is counted and named, never dropped silently.

    A damaged base class array can hold a pointer that names no descriptor, a
    descriptor whose type descriptor is not mapped, and a type descriptor that
    names no class.  The first two were already reported; the third vanished
    without a word and the row listed fewer base classes than the descriptor
    claims.
    """

    ONE_BASE = [{"name": "Dog", "bases": ["Animal"], "vftables": [
        {"offset": 0, "methods": ["Dog::speak"]}]}]

    def _build(self, classes=None):
        img, _ = harness.build(classes or self.ONE_BASE, x64=True)
        return img

    def test_a_type_descriptor_that_names_no_class_is_counted_and_named(self):
        """The type descriptor is mapped but empty: the base class has no name."""
        img = self._build()
        img.img.write_string(img.td_eas["Animal"] + 16, "")
        result, out = harness.capture_stdout(harness.parse, img)
        col = list(result.values())[0]
        self.assertIn("1 entry in the RTTIBaseClassArray at {:#x} points at a type "
                      "descriptor that names no class and was skipped (first: {:#x})"
                      .format(col.chd.bcaea, img.td_eas["Animal"]), out)
        self.assertEqual(col.bca_skipped, {"invalid": 0,
                                           "unmapped_type_descriptor": 0,
                                           "nameless_type_descriptor": 1})
        # the descriptor still claims both entries, the list has one
        self.assertEqual(col.nb_bases, 2)
        self.assertEqual([b.name for b in col.bases], ["Dog"])

    def test_an_invalid_pointer_is_counted(self):
        classes = [{"name": "Dog", "bases": ["Animal"], "vftables": [
            {"offset": 0, "methods": ["Dog::speak"]}], "bca_holes": 1}]
        result, out = harness.capture_stdout(harness.parse, self._build(classes))
        col = list(result.values())[0]
        self.assertIn("is invalid and was skipped", out)
        self.assertEqual(col.bca_skipped["invalid"], 1)
        self.assertEqual(col.bca_skipped["nameless_type_descriptor"], 0)

    def test_an_unmapped_type_descriptor_is_counted(self):
        img = self._build()
        result = harness.quiet(harness.parse, img)
        bcd = list(result.values())[0].bases[1]
        # the descriptor is fine, the type descriptor it points at is not mapped
        img.img.write_uint(bcd.ea, 0, 4)
        result, out = harness.capture_stdout(harness.parse, img)
        col = list(result.values())[0]
        self.assertIn("1 entry in the RTTIBaseClassArray at {:#x} points at a type "
                      "descriptor that is not mapped".format(col.chd.bcaea), out)
        self.assertEqual(col.bca_skipped["unmapped_type_descriptor"], 1)
        self.assertEqual([b.name for b in col.bases], ["Dog"])

    def test_a_shared_array_is_reported_once(self):
        """The two vftables of a class share one array: one warning, not two.

        Two identical warnings would read like two damaged arrays.  The counts
        are still stored on both rows, because both read the same array.
        """
        classes = [{"name": "Derived", "bases": ["Base1", "Base2"], "chd_flags": 1,
                    "bca_holes": 1,
                    "vftables": [{"offset": 0, "methods": ["Derived::a"]},
                                 {"offset": 8, "methods": ["Derived::b"]}]}]
        result, out = harness.capture_stdout(harness.parse, self._build(classes))
        self.assertEqual(len([l for l in out.splitlines() if "invalid and was skipped" in l]), 1)
        self.assertEqual(len(result), 2)
        for col in result.values():
            self.assertEqual(col.bca_skipped["invalid"], 1)

    def test_a_clean_array_counts_nothing_and_says_nothing(self):
        result, out = harness.capture_stdout(harness.parse, self._build())
        col = list(result.values())[0]
        self.assertEqual(sum(col.bca_skipped.values()), 0)
        self.assertNotIn("skipped", out)
        self.assertEqual([b.name for b in col.bases], ["Dog", "Animal"])

    def test_a_row_without_a_hierarchy_has_nothing_to_skip(self):
        """A symbol-only row has no array at all: no counter, no warning."""
        img, _ = harness.build([], x64=True)
        img.add_symbol_vftable("Dog", ["Dog::speak"])
        import pyclassinformer.msvc_rtti as msvc_rtti
        result, out = harness.capture_stdout(harness.parse, img)
        col = list(result.values())[0]
        self.assertEqual(col.bca_skipped, {})
        self.assertEqual(msvc_rtti.skipped_base_classes(col),
                         {"invalid": 0, "unmapped_type_descriptor": 0,
                          "nameless_type_descriptor": 0})
        self.assertEqual(msvc_rtti.bca_skipped_text(col), "")
        self.assertNotIn("skipped", out)


class TestTheTwoOtherKindsOfInheritance(unittest.TestCase):
    """Virtual and ambiguous inheritance, in the flag and in the summary (round 193).

    `CHD_MULTINH` is the one the fixtures had: a class with two vftables.  The
    other two bits of the hierarchy descriptor -- ``CHD_VIRTINH`` (0x02) and
    ``CHD_AMBIGUOUS`` (0x04) -- are read at `msvc_rtti.py:2187-2190` and counted
    into the summary's ``virtual_inheritance``/``ambiguous_inheritance``, and no
    run had ever set either: the body of both ``if``s was the half of the branch
    the coverage never took.  A class whose hierarchy says so now builds, and the
    three bits together are one flag string.
    """

    def build(self, flags):
        import fakepe
        classes = [{"name": "Dog", "bases": ["Animal"], "chd_flags": flags,
                    "vftables": [{"offset": 0, "methods": ["Dog::speak"]}]},
                   {"name": "Animal", "vftables": [{"offset": 0,
                                                    "methods": ["Animal::eat"]}]}]
        img = fakepe.RTTIImage(x64=True)
        img.build(classes)
        return harness.quiet(harness.parse, img)

    def test_a_virtual_base_is_flagged_and_counted(self):
        import pyclassinformer.lib_classes_checker as libchk
        import pyclassinformer.msvc_rtti as msvc_rtti
        result = self.build(0x02)
        libchk.set_libflag(result)
        row = [c for c in result.values() if c.name == "Dog"][0]
        self.assertEqual("V", row.flags)
        self.assertEqual("VIRTINH", row.flag_names)
        summary = msvc_rtti.rtti_parser.summarize(result)
        self.assertEqual(1, summary["virtual_inheritance"])
        self.assertEqual(0, summary["multiple_inheritance"])
        self.assertEqual(0, summary["ambiguous_inheritance"])

    def test_an_ambiguous_base_is_flagged_and_counted(self):
        import pyclassinformer.lib_classes_checker as libchk
        import pyclassinformer.msvc_rtti as msvc_rtti
        result = self.build(0x04)
        libchk.set_libflag(result)
        row = [c for c in result.values() if c.name == "Dog"][0]
        self.assertEqual("A", row.flags)
        self.assertEqual("AMBIGUOUS", row.flag_names)
        summary = msvc_rtti.rtti_parser.summarize(result)
        self.assertEqual(1, summary["ambiguous_inheritance"])
        self.assertEqual(0, summary["virtual_inheritance"])

    def test_all_three_bits_are_one_flag_string(self):
        result = self.build(0x07)
        row = [c for c in result.values() if c.name == "Dog"][0]
        self.assertEqual("MVA", row.flags)
        self.assertEqual("MULTINH|VIRTINH|AMBIGUOUS", row.flag_names)


class TestHierarchyFromTypes(unittest.TestCase):
    """A hierarchy the binary cannot give is taken from the types (a PDB).

    IDA keeps the base classes of a class type as members of the UDT, so a type
    a PDB brought in still names the inheritance of a class whose RTTI class
    hierarchy descriptor had to be rejected.
    """

    DAMAGED = [{"name": "Dog", "bases": [], "vftables": [
        {"offset": 0, "methods": ["Dog::speak", "Dog::eat"]}],
        "bad_chd_signature": True}]

    def _parse(self, bases=None, classes=None, type_name="Dog"):
        def setup(img):
            if bases is not None:
                harness.define_class_type(type_name, bases)

        img, expected = harness.build(classes or self.DAMAGED, x64=True, extra_setup=setup)
        return harness.capture_stdout(harness.parse, img)

    def _only(self, result):
        self.assertEqual(len(result), 1)
        return list(result.values())[0]

    def test_the_base_classes_come_from_the_types(self):
        result, output = self._parse(["Animal"])
        col = self._only(result)
        self.assertEqual(col.type_bases, ["Animal"])
        # the binary still says why it could not tell, and the note says where
        # the base classes came from
        self.assertIn("is ignored (signature 0x1)", output)
        self.assertIn("the base classes of Dog are taken from the type information "
                      "instead: Dog -> Animal", output)

    def test_the_dump_names_them(self):
        result, _ = self._parse(["Animal"])
        text = self.report_dump(result)
        self.assertIn("CHD {:#x}: ignored, signature 0x1".format(self._only(result).chdea), text)
        self.assertIn("hierarchy from types: Dog -> Animal", text)

    def test_the_json_names_them(self):
        import json as jsonlib
        import pyclassinformer.pci_report as pci_report

        result, _ = self._parse(["Animal"])
        doc = jsonlib.loads(pci_report.build_json(result))
        self.assertEqual(doc["vftables"][0]["hierarchy_from_types"], ["Animal"])
        # the binary's own hierarchy stays empty: the two are never mixed
        self.assertEqual(doc["vftables"][0]["hierarchy"], [])
        self.assertEqual(doc["vftables"][0]["all_hierarchy_paths"], [])
        self.assertEqual(doc["vftables"][0]["num_base_classes"], 0)

    def test_without_a_type_nothing_is_invented(self):
        result, output = self._parse(None)
        col = self._only(result)
        self.assertEqual(col.type_bases, [])
        self.assertNotIn("type information", output)
        self.assertNotIn("hierarchy from types", self.report_dump(result))

    def test_a_type_without_base_classes_says_nothing(self):
        result, output = self._parse([])
        self.assertEqual(self._only(result).type_bases, [])
        self.assertNotIn("type information", output)

    def test_the_order_is_the_subobject_offset(self):
        result, output = self._parse([("Base2", 8), ("Animal", 0)])
        self.assertEqual(self._only(result).type_bases, ["Animal", "Base2"])
        self.assertIn("Dog -> Animal -> Base2", output)

    def test_the_class_prefix_of_a_base_name_is_stripped(self):
        result, _ = self._parse(["class Animal"])
        self.assertEqual(self._only(result).type_bases, ["Animal"])

    def test_a_readable_hierarchy_is_never_replaced(self):
        """The binary wins: the types are only a fallback."""
        def setup(img):
            harness.define_class_type("Dog", ["Something"])

        img, expected = harness.build(harness.SI_CLASSES, x64=True, extra_setup=setup)
        result, output = harness.capture_stdout(harness.parse, img)
        self.assertEqual(sorted(col.name for col in result.values()), ["Animal", "Dog"])
        for col in result.values():
            self.assertEqual(col.type_bases, [], col.name)
        self.assertNotIn("type information", output)
        dog = [col for col in result.values() if col.name == "Dog"][0]
        self.assertEqual([b.name for b in dog.bases], ["Dog", "Animal"])
        self.assertEqual(self.report_dump(result).count("hierarchy from types"), 0)

    def report_dump(self, result):
        import pyclassinformer.pci_report as pci_report
        return pci_report.build_text(result, summary=False)


class TestBaseClassNames(unittest.TestCase):
    """The helper that reads the base classes out of a type."""

    def test_an_api_that_raises_is_not_fatal(self):
        import pyclassinformer.ida_compat as ida_compat

        class BrokenTif(object):
            def is_struct(self):
                return True

            def get_udt_details(self, udt):
                raise RuntimeError("no type details today")

        self.assertEqual(ida_compat.base_class_names(BrokenTif()), [])

    def test_a_type_without_the_api_is_not_a_base_class_list(self):
        import pyclassinformer.ida_compat as ida_compat

        class OldTif(object):
            def is_struct(self):
                return True

            def get_udt_details(self, udt):
                udt.append(type("Udm", (object,), {"name": "x", "offset": 0})())
                return True

        # a member without is_baseclass() is a plain member, not a base class
        self.assertEqual(ida_compat.base_class_names(OldTif()), [])

    def test_a_base_without_a_name_is_skipped(self):
        import pyclassinformer.ida_compat as ida_compat

        class Anonymous(object):
            def get_type_name(self):
                return None

        class Udm(object):
            name = ""
            offset = 0
            type = Anonymous()

            def is_baseclass(self):
                return True

        class Tif(object):
            def is_struct(self):
                return True

            def get_udt_details(self, udt):
                udt.append(Udm())
                return True

        self.assertEqual(ida_compat.base_class_names(Tif()), [])

    def test_a_member_that_raises_is_skipped_and_the_others_are_read(self):
        """One unreadable member must not cost the whole list."""
        import pyclassinformer.ida_compat as ida_compat

        class Broken(object):
            offset = 0

            def is_baseclass(self):
                raise RuntimeError("no flags today")

        class Good(object):
            name = "Animal"
            offset = 16
            type = None

            def is_baseclass(self):
                return True

        class Tif(object):
            def is_struct(self):
                return True

            def get_udt_details(self, udt):
                udt.append(Broken())
                udt.append(Good())
                return True

        self.assertEqual(ida_compat.base_class_names(Tif()), [(2, "Animal")])

    def test_the_member_name_is_the_fallback(self):
        import pyclassinformer.ida_compat as ida_compat

        class Udm(object):
            name = "Animal"
            offset = 16
            type = None

            def is_baseclass(self):
                return True

        class Tif(object):
            def is_struct(self):
                return True

            def get_udt_details(self, udt):
                udt.append(Udm())
                return True

        self.assertEqual(ida_compat.base_class_names(Tif()), [(2, "Animal")])



class TestNamesTheDatabaseWillNotGive(unittest.TestCase):
    """``rva()``, ``demangle_rtti_name()`` and ``func_name()`` when an API raises.

    All three are name or number helpers that a report and an annotation print,
    and each has a second chance: the image base has none (the CSV cell is then
    empty), the demangler has the mangled name itself, and the function name has
    ``get_short_name()``.  None of those second chances was taken by a test
    before round 158.
    """

    def setUp(self):
        harness.reset_modules()
        import pyclassinformer.msvc_rtti as msvc_rtti
        self.rtti = msvc_rtti

    def test_an_image_base_that_cannot_be_read_is_no_rva(self):
        import ida_nalt
        saved = ida_nalt.get_imagebase
        ida_nalt.get_imagebase = lambda: (_ for _ in ()).throw(RuntimeError("no image"))
        try:
            self.assertIsNone(self.rtti.rva(0x140001000))
        finally:
            ida_nalt.get_imagebase = saved
        # ... and the normal answers still hold
        ida_nalt.get_imagebase = lambda: 0x140000000
        try:
            self.assertEqual(self.rtti.rva(0x140001000), 0x1000)
            self.assertIsNone(self.rtti.rva(0x1000))
        finally:
            ida_nalt.get_imagebase = saved

    def test_a_demangler_that_raises_still_names_the_class(self):
        """IDA refuses or raises: the type mangling itself names the class."""
        import ida_name
        saved = ida_name.demangle_name
        ida_name.demangle_name = lambda name, options: (
            _ for _ in ()).throw(RuntimeError("no demangler"))
        try:
            self.assertEqual(self.rtti.demangle_rtti_name(".?AVAnimal@@"), ".?AVAnimal@@")
            self.assertIsNone(self.rtti.demangle_rtti_name("not a mangling"))
        finally:
            ida_name.demangle_name = saved

    def test_a_function_name_comes_from_the_second_api_when_the_first_raises(self):
        import ida_funcs
        import ida_name
        saved = ida_funcs.get_func_name, ida_name.get_short_name
        ida_funcs.get_func_name = lambda ea: (
            _ for _ in ()).throw(RuntimeError("no functions"))
        ida_name.get_short_name = lambda ea: "sub_140001000"
        try:
            self.assertEqual(self.rtti.func_name(0x140001000), "sub_140001000")
        finally:
            ida_funcs.get_func_name, ida_name.get_short_name = saved

    def test_no_name_at_all_is_none(self):
        import ida_funcs
        import ida_name
        saved = ida_funcs.get_func_name, ida_name.get_short_name
        ida_funcs.get_func_name = lambda ea: (
            _ for _ in ()).throw(RuntimeError("no functions"))
        ida_name.get_short_name = lambda ea: (
            _ for _ in ()).throw(RuntimeError("no names"))
        try:
            self.assertIsNone(self.rtti.func_name(0x140001000))
        finally:
            ida_funcs.get_func_name, ida_name.get_short_name = saved




class TestAStructureThatCouldNotBeRead(unittest.TestCase):
    """The two RTTI structures whose bytes are not there at all.

    ``ida_bytes.get_32bit()`` answers a value or raises.  A descriptor whose
    reads raise keeps the "not there" defaults it was built with (round 159
    checked that all four of them do), so the parser has to reject it exactly
    the way it rejects a zeroed pointer: without losing the class, and without
    telling the user a reason it knows.  Before this round the hierarchy
    descriptor was reported as "ignored (unknown reason)".
    """

    def setUp(self):
        harness.reset_modules()
        self.img, self.expected = harness.build(harness.MI_CLASSES, x64=True)
        self.result = harness.quiet(harness.parse, self.img)
        self.derived = [c for c in self.result.values()
                        if c.name == "Derived" and not c.offset][0]

    def parse_raising_at(self, ea):
        """Parse a fresh image whose ``get_32bit()`` raises at one address."""
        import ida_bytes
        real = ida_bytes.get_32bit

        def get(addr):
            if addr == ea:
                raise OSError("no bytes at {:#x}".format(addr))
            return real(addr)

        ida_bytes.get_32bit = get
        try:
            img, _expected = harness.build(harness.MI_CLASSES, x64=True)
            return harness.capture_stdout(harness.parse, img)
        finally:
            ida_bytes.get_32bit = real

    def test_a_locator_that_cannot_be_read_is_not_reported_and_says_nothing(self):
        """The last handler no test entered, and why its silence is the answer.

        A vftable's locator is read before anything is decided about it, and
        every one of the six reads is inside one ``except`` that returns: a
        locator whose bytes are not there is not RTTI, and the scan asks about
        many candidates, so a warning per candidate would be noise rather than
        news (item 122 of the API check, row 9.91 of the checklist).  The
        inventory said no test could enter it because "the mock's
        ``get_32bit()`` never raises" -- but the test above has been raising it
        since round 159, and the one class it costs is the whole point (round
        184).
        """
        import ida_bytes
        col = [c for c in self.result.values() if getattr(c, "has_rtti", False)][0]
        target = col.ea + type(col).moff("signature")
        real = ida_bytes.get_32bit

        def get(addr):
            if addr == target:
                raise OSError("no bytes at {:#x}".format(addr))
            return real(addr)

        ida_bytes.get_32bit = get
        try:
            img, _expected = harness.build(harness.MI_CLASSES, x64=True)
            result, out = harness.capture_stdout(harness.parse, img)
        finally:
            ida_bytes.get_32bit = real
        # the class it named is gone from the report -- nothing is invented for it
        self.assertEqual(
            len([c for c in self.result.values() if getattr(c, "has_rtti", False)]) - 1,
            len([c for c in result.values() if getattr(c, "has_rtti", False)]))
        # ... and nothing is printed about it: a candidate that is not RTTI is
        # the normal answer of this scan, not a failure to report
        self.assertNotIn("could not be read", out)
        self.assertNotIn("ignored", out)

    def test_a_hierarchy_descriptor_that_cannot_be_read_says_why(self):
        """The reason is known: the sentence must not say "unknown"."""
        result, out = self.parse_raising_at(self.derived.chdea)
        self.assertIn("is ignored (could not be read (OSError: no bytes", out)
        self.assertNotIn("unknown reason", out)
        # the class is still reported, and the report still renders
        self.assertEqual(sorted(col.name for col in result.values()),
                         ["Base1", "Base2", "Derived", "Derived"])
        import pyclassinformer.pci_report as pci_report
        self.assertIn("Derived", pci_report.build_text(result, summary=False))

    def test_an_entry_whose_bytes_cannot_be_read_is_counted_not_fatal(self):
        """One base class entry is lost; the class and the other entry stay."""
        entry = self.derived.bases[1]
        result, out = self.parse_raising_at(entry.ea)
        self.assertIn("1 entry in the RTTIBaseClassArray at {:#x}"
                      .format(self.derived.chd.bca.ea), out)
        self.assertIn("is not mapped", out)
        self.assertNotIn("parsing the class hierarchy", out)
        kept = [col for col in result.values()
                if col.name == "Derived" and not col.offset][0]
        self.assertEqual([bcd.name for bcd in kept.bases], ["Derived", "Base2"])




class TestTheHierarchyCount(unittest.TestCase):
    """Both ends of ``msvc_rtti.MAX_BASE_CLASSES``, the one bound with no test.

    A hierarchy descriptor names how many base classes its array holds, and the
    parser reads exactly that many entries.  A count that is not ``1 ..
    MAX_BASE_CLASSES`` is refused with the count in the warning, because a
    corrupt type or a pointer read as a hierarchy would otherwise make the walk
    read a list whose end nobody knows.  No real binary reaches either end (the
    count is the length of its own array), so round 163 is the first test of
    the bound; the constant had no test and no mention in the docs before it.
    """

    def setUp(self):
        harness.reset_modules()
        self.img, self.expected = harness.build(harness.MI_CLASSES, x64=True)
        self.result = harness.quiet(harness.parse, self.img)
        self.derived = [c for c in self.result.values()
                        if c.name == "Derived" and not c.offset][0]

    def parse_with_count(self, count):
        """Parse a fresh image whose ``Derived`` hierarchy names ``count``."""
        import ida_bytes
        import pyclassinformer.msvc_rtti as msvc_rtti
        offset = msvc_rtti.RTTIClassHierarchyDescriptor.moff("numBaseClasses")
        where = self.derived.chdea + offset
        real = ida_bytes.get_32bit

        def get(addr):
            if addr == where:
                return count
            return real(addr)

        ida_bytes.get_32bit = get
        try:
            img, _expected = harness.build(harness.MI_CLASSES, x64=True)
            return harness.capture_stdout(harness.parse, img)
        finally:
            ida_bytes.get_32bit = real

    def test_a_hierarchy_with_no_base_class_is_refused(self):
        """Zero is a count a valid object hierarchy cannot have."""
        result, out = self.parse_with_count(0)
        self.assertIn("is ignored (0 entries)", out)
        # the class itself is still reported, without the bases it cannot name
        kept = [col for col in result.values()
                if col.name == "Derived" and not col.offset][0]
        self.assertEqual([], kept.bases)
        self.assertEqual(0, kept.chd.nb_classes)

    def test_a_hierarchy_past_the_bound_is_refused(self):
        """The bound keeps the walk on an array somebody wrote down a size for."""
        import pyclassinformer.msvc_rtti as msvc_rtti
        result, out = self.parse_with_count(msvc_rtti.MAX_BASE_CLASSES + 1)
        self.assertIn("is ignored (16385 entries)", out)
        kept = [col for col in result.values()
                if col.name == "Derived" and not col.offset][0]
        self.assertEqual([], kept.bases)

    def test_the_base_class_array_is_four_bytes_a_base_class(self):
        """The array's size is `4 * nb_classes`, and IDA is handed that size.

        One 4-byte RVA per base class: the size is what ``apply_struct()``
        un-defines and creates the structure over, and what
        ``collect_struct_eas()`` hands to the re-apply pass.  Moving the 4 to 8
        left every test green -- the map was never compared with a number, so a
        structure twice as long could be applied to the database and nothing said
        so (round 227, found by moving each site of §5's row on its own).
        """
        import pyclassinformer.msvc_rtti as msvc_rtti
        eas = msvc_rtti.rtti_parser.collect_struct_eas(self.result)
        seen = 0
        for col in self.result.values():
            bca = col.chd.bca if col.chd is not None else None
            if bca is None:
                continue
            seen += 1
            self.assertEqual(4 * col.chd.nb_classes,
                             eas[msvc_rtti.BCA_NAME][bca.ea],
                             "the array of %s" % (col.name,))
        self.assertGreater(seen, 0, "no hierarchy in the image")

    def test_the_count_at_the_bound_is_accepted(self):
        """Exactly ``0x4000`` base classes is a hierarchy; one more is not.

        The check is ``1 <= count <= MAX_BASE_CLASSES``.  Its upper end is the
        interesting one: ``<`` instead of ``<=`` refuses the largest hierarchy a
        descriptor can name, and the tests only ever drove 0, 1 and 0x4001.
        """
        import pyclassinformer.msvc_rtti as msvc_rtti
        result, out = self.parse_with_count(msvc_rtti.MAX_BASE_CLASSES)
        self.assertNotIn("is ignored", out)
        kept = [col for col in result.values()
                if col.name == "Derived" and not col.offset][0]
        self.assertEqual("", kept.chd.problem)
        self.assertEqual(msvc_rtti.MAX_BASE_CLASSES, kept.chd.nb_classes)

    def test_the_smallest_count_is_accepted_and_the_bound_is_pinned(self):
        """One entry is a hierarchy a corrupt descriptor can still claim."""
        import pyclassinformer.msvc_rtti as msvc_rtti
        self.assertEqual(0x4000, msvc_rtti.MAX_BASE_CLASSES)
        result, out = self.parse_with_count(1)
        self.assertNotIn("is ignored", out)
        kept = [col for col in result.values()
                if col.name == "Derived" and not col.offset][0]
        self.assertEqual("", kept.chd.problem)
        self.assertEqual(1, len(kept.bases))


class TestTheParsersOwnFallbacks(unittest.TestCase):
    """The three places where the parser carries on when the database raises.

    ``prepare()`` applies the member types in a second pass; ``parse()`` asks
    the locator for the offsets of its subobjects; ``reapply_structs()`` asks
    which of the typed addresses the database already knows.  Each call can
    raise, and each has an answer that keeps the parse going (round 161: none of
    the three had ever been taken).
    """

    def test_a_member_type_pass_that_raises_does_not_stop_the_prepare(self):
        import ida_idaapi
        import pyclassinformer.ida_compat as ida_compat
        import pyclassinformer.msvc_rtti as msvc_rtti
        #: The pass that raises is the *second* one, the one that fixes the
        #: member types up (``msvc_rtti.py:1857-1861``); the first pass
        #: registers the structures with ``create_struct()``, which applies the
        #: member types itself and therefore raises too -- leaving the
        #: "layout only" fallback whose ``tid`` is ``BADADDR``.  Registering
        #: them once here is what the file order used to leave behind, so the
        #: test says what it means in any order (round 188, found by running
        #: the suite shuffled).
        harness.build(harness.SI_CLASSES, x64=True)
        msvc_rtti.rtti_parser.prepare()
        saved = ida_compat.apply_member_types

        def boom(*args, **kwargs):
            raise RuntimeError("no member types today")

        ida_compat.apply_member_types = boom
        try:
            u = msvc_rtti.rtti_parser.prepare()
        finally:
            ida_compat.apply_member_types = saved
        self.assertIsNotNone(u)
        # the structures are registered anyway: the layout is Python's
        for struc in (msvc_rtti.RTTITypeDescriptor,
                      msvc_rtti.RTTIClassHierarchyDescriptor,
                      msvc_rtti.RTTIBaseClassDescriptor,
                      msvc_rtti.RTTIBaseClassArray,
                      msvc_rtti.RTTICompleteObjectLocator):
            self.assertIsNotNone(struc.info, struc.name)
            self.assertNotEqual(struc.info.tid, ida_idaapi.BADADDR, struc.name)

    def test_a_locator_whose_offsets_raise_is_its_own_first_subobject(self):
        """The fallback is ``[col.offset]``, and the array is asked with it.

        The image has no virtual inheritance, so the base list comes out the
        same either way; what is checked is the offset the parser hands to the
        array, which is the locator's own.
        """
        harness.reset_modules()
        import pyclassinformer.pci_utils as pci_utils
        import pyclassinformer.msvc_rtti as msvc_rtti
        saved_get = pci_utils.utils.get_col_offs
        saved_parse = msvc_rtti.RTTIBaseClassArray.parse_bca
        seen = []

        def boom(*args, **kwargs):
            raise OSError("no offsets today")

        def parse_bca(self, col, col_offs, *args, **kwargs):
            seen.append((col.name, col.offset, list(col_offs)))
            return saved_parse(self, col, col_offs, *args, **kwargs)

        pci_utils.utils.get_col_offs = boom
        msvc_rtti.RTTIBaseClassArray.parse_bca = parse_bca
        try:
            img, expected = harness.build(harness.MI_CLASSES, x64=True)
            result, out = harness.capture_stdout(harness.parse, img)
        finally:
            pci_utils.utils.get_col_offs = saved_get
            msvc_rtti.RTTIBaseClassArray.parse_bca = saved_parse
        self.assertEqual(sorted(col.name for col in result.values()),
                         ["Base1", "Base2", "Derived", "Derived"])
        for col in result.values():
            if col.name == "Derived":
                self.assertEqual([bcd.name for bcd in col.bases],
                                 ["Derived", "Base1", "Base2"])
        # every array was parsed against the locator's own offset
        self.assertTrue(seen)
        for name, offset, col_offs in seen:
            self.assertEqual(col_offs, [offset], name)

    def test_a_database_that_cannot_list_typed_addresses_types_them_again(self):
        """No xrefs reads as "nothing applied", and the parse types them again.

        Both parses are counted here: the one whose ``get_refs_to()`` answers
        (the parser applies the structures once) and the one whose call raises
        (``reapply_structs()`` cannot tell which addresses are done, so every
        entry is applied a second time).  A re-apply is harmless -- the parse is
        the same.
        """
        harness.reset_modules()
        import pyclassinformer.ida_compat as ida_compat
        import pyclassinformer.pci_utils as pci_utils
        saved_refs = pci_utils.utils.get_refs_to
        saved_apply = ida_compat.apply_struct
        counts = {}

        def counting(key):
            def apply_struct(*args, **kwargs):
                counts[key] = counts.get(key, 0) + 1
                return saved_apply(*args, **kwargs)
            return apply_struct

        def boom(*args, **kwargs):
            raise OSError("no xrefs today")

        ida_compat.apply_struct = counting("answer")
        try:
            img, expected = harness.build(harness.MI_CLASSES, x64=True)
            result = harness.quiet(harness.parse, img)
        finally:
            ida_compat.apply_struct = saved_apply
        pci_utils.utils.get_refs_to = boom
        ida_compat.apply_struct = counting("raise")
        try:
            img2, expected2 = harness.build(harness.MI_CLASSES, x64=True)
            again = harness.quiet(harness.parse, img2)
        finally:
            pci_utils.utils.get_refs_to = saved_refs
            ida_compat.apply_struct = saved_apply
        self.assertEqual(len(result), 4)
        self.assertEqual(len(again), 4)
        self.assertEqual(sorted(col.name for col in again.values()),
                         sorted(col.name for col in result.values()))
        self.assertGreater(counts.get("raise", 0), counts.get("answer", 0))



class TestTheBlocksTheScanReads(unittest.TestCase):
    """The scan reads the pointer slots a 64 KB block at a time (round 232).

    ``parse()`` used to ask the database for one pointer per slot, which is
    1,052,160 calls for an 8 MB section.  It now asks for a block
    (``pci_utils.SCAN_BLOCK``) and unpacks it in Python, falls back to the slot
    read where the database will not hand a block back, and must find exactly
    the same vftables as before -- including a locator pointer that sits in the
    block in front of the slot that points at it.
    """

    def _result(self, classes=None):
        img, expected = harness.build(classes or harness.MI_CLASSES, x64=True)
        result = harness.quiet(harness.parse, img)
        return {ea: (col.name, list(col.refaddrs), list(col.refeas))
                for ea, col in result.items()}

    def test_a_block_is_the_pointer_of_every_slot_in_it(self):
        """``read_block()`` and ``block_pointers()`` are the slot read, whole."""
        import pyclassinformer.pci_utils as pci_utils
        img, expected = harness.build(harness.MI_CLASSES, x64=True)
        u = pci_utils.utils.get()
        vtable = sorted(expected["vftables"])[0]
        data = u.read_block(vtable, 3 * u.PTR_SIZE)
        self.assertEqual(len(data), 3 * u.PTR_SIZE)
        self.assertEqual(u.block_pointers(data),
                         [u.get_ptr(vtable + i * u.PTR_SIZE) for i in range(3)])
        self.assertEqual(u.block_pointers(b""), [])
        # a range the database cannot give whole is None, not a short read:
        # that is what sends the scan back to one slot at a time
        self.assertIsNone(u.read_block(u.rdata.end_ea - u.PTR_SIZE, 2 * u.PTR_SIZE))
        self.assertIsNone(u.read_block(vtable, 0))

    def test_the_block_is_whole_pointers_wide(self):
        """Both bitnesses divide the block evenly, so no block splits a slot."""
        import pyclassinformer.pci_utils as pci_utils
        self.assertEqual(pci_utils.SCAN_BLOCK % 8, 0)
        self.assertEqual(pci_utils.SCAN_BLOCK % 4, 0)

    def test_a_block_of_one_slot_finds_the_same_vftables(self):
        """Every slot its own block: no locator pointer may be lost at a seam."""
        import pyclassinformer.pci_utils as pci_utils
        wanted = self._result()
        saved = pci_utils.SCAN_BLOCK
        pci_utils.SCAN_BLOCK = pci_utils.utils.get().PTR_SIZE
        try:
            got = self._result()
        finally:
            pci_utils.SCAN_BLOCK = saved
        self.assertEqual(len(got), 4)
        self.assertEqual(got, wanted)

    def test_an_odd_block_size_finds_the_same_vftables(self):
        """A block that is not a power of two, and a last block that is short."""
        import pyclassinformer.pci_utils as pci_utils
        wanted = self._result()
        for slots in (3, 7, 1000):
            saved = pci_utils.SCAN_BLOCK
            pci_utils.SCAN_BLOCK = slots * pci_utils.utils.get().PTR_SIZE
            try:
                self.assertEqual(self._result(), wanted, slots)
            finally:
                pci_utils.SCAN_BLOCK = saved

    def test_a_block_the_database_refuses_is_read_slot_by_slot(self):
        import pyclassinformer.pci_utils as pci_utils
        wanted = self._result()
        # the class, not one instance: ``get()`` hands out an instance per
        # database and the parser keeps the one of the module it runs in
        saved = pci_utils.utils.read_block
        pci_utils.utils.read_block = lambda self, ea, size: None
        try:
            self.assertEqual(self._result(), wanted)
        finally:
            pci_utils.utils.read_block = saved

    def test_the_scan_asks_the_database_for_blocks_not_slots(self):
        """The measured property: the calls follow the blocks, not the slots."""
        import pyclassinformer.pci_utils as pci_utils
        img, expected = harness.build(harness.MI_CLASSES, x64=True)
        u = pci_utils.utils.get()
        reads = []
        saved_block = pci_utils.utils.read_block

        def read_block(self, ea, size):
            reads.append((ea, size))
            return saved_block(self, ea, size)

        pci_utils.utils.read_block = read_block
        try:
            result = harness.quiet(harness.parse, img)
        finally:
            pci_utils.utils.read_block = saved_block
        self.assertEqual(len(result), 4)
        slots = (u.rdata.end_ea - u.rdata.start_ea) // u.PTR_SIZE
        self.assertGreater(slots, 1000)
        # one block per SCAN_BLOCK of the section, and no slot read for them
        self.assertLessEqual(len(reads), slots // 100)
        self.assertEqual(reads[0][0], u.rdata.start_ea)
        self.assertLessEqual(reads[0][1], pci_utils.SCAN_BLOCK)


class TestTheAnswersNobodyAsked(unittest.TestCase):
    """The refusals and the words of the dump that the corpus never reached.

    §12 of the inventory listed these as lines no run executes: a row's ``1
    pure``, a signature that is not the value MSVC writes, the end-of-vftable
    check that failed with no record, a mangling that is only dots.  None of
    them needs a database -- each is a function of the objects around it -- so
    each is a line a test can reach (round 220).
    """

    def _col(self, methods, name="Abstract"):
        img, _expected = harness.build(
            [{"name": name, "bases": [], "vftables": [{"offset": 0, "methods": methods}]}],
            x64=True)
        result = harness.quiet(harness.parse, img)
        vtable = list(result)[0]
        return img, vtable, result[vtable]

    def test_a_row_says_how_many_slots_are_pure(self):
        """``1 pure`` was in the docstring and had never been printed."""
        import pyclassinformer.msvc_rtti as msvc_rtti
        img, vtable, col = self._col(["_purecall", "Abstract::ok"])
        self.assertEqual(1, col.pure_virtual_count)
        self.assertIn("1 pure", msvc_rtti._vftable_facts(col, vtable))

    def test_a_chd_with_a_signature_prints_it(self):
        """The signature is only printed when it is not the value MSVC writes."""
        import pyclassinformer.msvc_rtti as msvc_rtti

        class Chd(object):
            problem = ""
            sig = 0x1
            attribute = 0
            nb_classes = 2
            bcaea = 0x1400030c8

        text = msvc_rtti._chd_facts(Chd())
        self.assertIn("signature 0x1", text)
        self.assertIn("2 entries", text)

    def test_a_failed_end_check_with_no_record_says_that(self):
        """A flag per run, a record per vftable: the flag alone is a sentence."""
        import pyclassinformer.msvc_rtti as msvc_rtti

        class U(object):
            unchecked_ends = {}
            structure_check_failed = True

        self.assertEqual("failed (" + msvc_rtti.STRUCTURE_CHECK_FAILED_TEXT + ")",
                         msvc_rtti._end_check_text(U()))
        U.structure_check_failed = False
        self.assertEqual("ok", msvc_rtti._end_check_text(U()))

    def test_a_skipped_vftable_whose_build_raised_is_counted(self):
        import pyclassinformer.msvc_rtti as msvc_rtti

        class U(object):
            symbol_vftables_skipped = [
                {"ea": 0x1000, "class": "Dog", "symbol": "?x", "reason": "read_failed",
                 "error": "boom"},
                {"ea": 0x2000, "class": "Cat", "symbol": "?y",
                 "reason": "no_readable_method"}]

        text = msvc_rtti._skipped_symbols_text(U())
        self.assertIn("1 whose build raised", text)
        self.assertIn("1 with no readable virtual method", text)

    def test_a_run_that_only_raised_has_one_reason_to_name(self):
        """A dropped list with one kind in it names that kind only.

        The test above hands the sentence both reasons at once, so the two
        conditions at ``msvc_rtti.py:662`` and ``:665`` had only ever been true
        together: a summary that named the reason no dropped vftable has would
        have passed the suite (round 265 measured it).
        """
        import pyclassinformer.msvc_rtti as msvc_rtti

        class U(object):
            symbol_vftables_skipped = [
                {"ea": 0x1000, "class": "Dog", "symbol": "?x",
                 "reason": "read_failed", "error": "boom"}]

        text = msvc_rtti._skipped_symbols_text(U())
        self.assertEqual("1 (1 whose build raised)", text)
        self.assertNotIn("no readable virtual method", text)

    def test_no_class_name_has_no_base_classes(self):
        import pyclassinformer.msvc_rtti as msvc_rtti
        self.assertEqual([], msvc_rtti.base_names_from_types(""))
        self.assertEqual([], msvc_rtti.base_names_from_types(None))

    def test_no_mangling_demangles_to_nothing(self):
        import pyclassinformer.msvc_rtti as msvc_rtti
        self.assertIsNone(msvc_rtti.demangle_rtti_name(""))
        self.assertIsNone(msvc_rtti.demangle_rtti_name(None))
        self.assertEqual("", msvc_rtti.fallback_type_name(""))
        self.assertEqual(None, msvc_rtti.fallback_type_name(None))
        # nothing is left once the decorations are taken off
        self.assertEqual(".", msvc_rtti.fallback_type_name("."))

    def test_a_symbol_the_demangler_refuses_is_read_from_its_mangling(self):
        """``??_7Dog@@6B@``: two spellings name the class, and one is fallback.

        The double's mini demangler refuses the vftable form -- it reads type
        descriptors only -- so every test takes the *mangled* path, and the line
        that takes IDA's demangled answer is one of §12's refusals.  What a
        test can hold is that the fallback is right, which is what the corpus
        depends on with the real IDA too: a symbol IDA does not demangle must
        still name its class.
        """
        import pyclassinformer.msvc_rtti as msvc_rtti
        harness.build(harness.SI_CLASSES, x64=True)
        self.assertEqual("Dog", msvc_rtti.class_name_from_vftable_symbol("??_7Dog@@6B@"))
        self.assertIsNone(msvc_rtti.class_name_from_vftable_symbol(""))

    def test_a_column_asked_for_its_referrers_asks_the_database(self):
        """``get_refeas()`` computes the references when it is given none."""
        import pyclassinformer.msvc_rtti as msvc_rtti
        img, _expected = harness.build(harness.SI_CLASSES, x64=True)
        result = harness.quiet(harness.parse, img)
        col = result[sorted(result)[0]]
        vtable = sorted(result)[0]
        self.assertEqual(col.refeas, msvc_rtti.rtti_parser.get_refeas(vtable))
        self.assertEqual([],
                         msvc_rtti.rtti_parser.get_refeas(0xDEAD0000, refaddrs=[]))

    def test_the_doubles_refusals_are_reachable_after_all(self):
        """The five lines §12 called refusals are refusals the double can make.

        Round 220 wrote ``refusal`` beside them: IDA will not answer and the
        double cannot make it not answer.  Asking the question the other way --
        replace the answer with the refusal IDA would give -- reaches every one
        of them, which is what this class is (round 221).
        """
        import ida_funcs
        import ida_name
        import pyclassinformer.msvc_rtti as msvc_rtti

        img, _expected = harness.build(harness.SI_CLASSES, x64=True)
        result = harness.quiet(harness.parse, img)
        vtable = sorted(result)[0]
        col = result[vtable]

        # 1. IDA's demangler answers for a vftable symbol
        saved = ida_name.demangle_name
        ida_name.demangle_name = lambda name, mask, *rest: (
            "const Dog::vftable" if name.startswith("??_7") else saved(name, mask, *rest))
        try:
            self.assertEqual("Dog",
                             msvc_rtti.class_name_from_vftable_symbol("??_7Dog@@6B@"))
        finally:
            ida_name.demangle_name = saved

        # 2. an address IDA cannot name at all
        saved = (ida_funcs.get_func_name, ida_name.get_short_name)
        ida_funcs.get_func_name = lambda ea: None
        ida_name.get_short_name = lambda ea: None
        try:
            self.assertEqual(None, msvc_rtti.func_name(0x401000))
            self.assertFalse(msvc_rtti.is_pure_virtual(0x401000))
        finally:
            ida_funcs.get_func_name, ida_name.get_short_name = saved

        # 3. an address with no name, which is not the same as an empty one
        saved = ida_name.get_name
        ida_name.get_name = lambda ea: None
        try:
            col.name_vftable(vtable)
        finally:
            ida_name.get_name = saved
        # the name goes on the slot in front of the first method (the RTTI
        # pointer), which is where IDA puts a vftable symbol
        self.assertTrue(ida_name.get_name(vtable - 8).startswith("vtable__"))

    def test_a_type_descriptor_whose_name_cannot_be_read(self):
        """The three ``return``s of ``RTTITypeDescriptor.__init__``.

        §12 called them inputs the corpus does not contain -- no sample has a
        type descriptor with no name, an empty one or a name that is not a
        mangling, nor a database whose structure layout is not known.  Each is a
        database thing, and a database can be written: the bytes of a name, or
        the layout of the structure (round 222).
        """
        import pyclassinformer.msvc_rtti as msvc_rtti
        img, _expected = harness.build(harness.SI_CLASSES, x64=True)
        result = harness.quiet(harness.parse, img)
        vtable = sorted(result)[0]
        td = img.expected["vftables"][vtable]["td"]
        self.assertEqual("Animal", msvc_rtti.RTTITypeDescriptor(td).class_name)
        name_off = msvc_rtti.RTTITypeDescriptor.moff("name")
        self.assertGreater(name_off, 0)

        # 1. an empty name: the string is the NULL byte and nothing else, and
        #    the reader answers "no string" rather than ""
        import pyclassinformer.pci_utils as pci_utils
        img.img.write(td + name_off, b"\x00")
        self.assertIsNone(pci_utils.utils.get().get_strlit(td + name_off))
        self.assertIsNone(msvc_rtti.RTTITypeDescriptor(td).class_name)

        # 2. a name that is not a type mangling at all
        img.img.write(td + name_off, b"hello\x00")
        self.assertIsNone(msvc_rtti.RTTITypeDescriptor(td).class_name)

        # 3. a database whose structure layout was never read: no offsets, so
        #    the name member has none either
        saved = msvc_rtti.RTTITypeDescriptor.offsets
        msvc_rtti.RTTITypeDescriptor.offsets = {}
        try:
            column = msvc_rtti.RTTITypeDescriptor(td)
        finally:
            msvc_rtti.RTTITypeDescriptor.offsets = saved
        self.assertIsNone(column.class_name)
        self.assertIsNone(column.mangled)

    def test_a_locator_over_a_type_descriptor_with_no_name(self):
        """``RTTICompleteObjectLocator.__init__``: not a locator after all.

        A locator points at a type descriptor, and one that points at bytes which
        do not describe a class is not a locator: the constructor returns before
        it applies the structure, and the parse then reports the *other*
        vftable of the image and not this one.  The bytes are written before the
        database is opened, which is the only moment they are read (round 222).
        """
        import pyclassinformer.msvc_rtti as msvc_rtti
        first, _expected = harness.build(harness.SI_CLASSES, x64=True)
        self.assertEqual(2, len(harness.quiet(harness.parse, first)))
        name_off = msvc_rtti.RTTITypeDescriptor.moff("name")

        img, _expected = harness.build(harness.SI_CLASSES, x64=True, use=False)
        msvc_rtti._TD_CACHE.clear()
        vtable = min(img.expected["vftables"])
        img.img.write(img.expected["vftables"][vtable]["td"] + name_off, b"\x00")
        img.use()
        result = harness.quiet(harness.parse, img)
        self.assertEqual([max(img.expected["vftables"])], sorted(result))

    def test_a_section_no_longer_than_a_pointer_holds_no_rtti(self):
        """``parse()``'s ``data_size <= u.PTR_SIZE``, asked of a real range."""
        import pyclassinformer.msvc_rtti as msvc_rtti
        img, _expected = harness.build(harness.SI_CLASSES, x64=True)
        result = harness.quiet(harness.parse, img)
        vtable = sorted(result)[0]
        self.assertEqual({}, msvc_rtti.rtti_parser.parse(vtable, vtable + 8))
        self.assertTrue(msvc_rtti.rtti_parser.parse(vtable, vtable + 64))

    def test_a_path_recorded_for_another_vftable(self):
        """``fix_offset_final()``'s ``pass``: the path is not the recorded one.

        A virtual base appears in several vftables, and the path of one is not
        the path of another; the loop compares them by name and does nothing
        when they differ (the path is new, so it belongs to this vftable).  §12
        called it an input the corpus lacks -- it is a structure of the
        database's own objects, which a test can hand in (round 222).
        """
        import pyclassinformer.msvc_rtti as msvc_rtti

        class Bcd(object):
            def __init__(self, name, pdisp):
                self.name = name
                self.pdisp = pdisp

        class Col(object):
            offset = 0

        array = msvc_rtti.RTTIBaseClassArray(0, 1)
        recorded = {8: [Bcd("another class", 0)]}
        self.assertEqual(0, array.fix_offset_final(
            [0, 8], [Bcd("this class", 0)], 0, recorded, Col()))
        self.assertEqual(["this class"], [bcd.name for bcd in recorded[0]])

    def test_an_address_with_no_name_is_not_a_pure_stub(self):
        import pyclassinformer.msvc_rtti as msvc_rtti
        harness.build(harness.SI_CLASSES, x64=True)
        self.assertFalse(msvc_rtti.is_pure_virtual(0xDEAD0000))

if __name__ == "__main__":
    unittest.main()
