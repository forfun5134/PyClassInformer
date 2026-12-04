"""Tests of the area the parser searches.

The parser only reports a vftable inside the area it looked at, and the summary
and the JSON say which area that was.  For a normal PE the area is ``.rdata``
plus ``.data``; a packed or protected sample can rename them, and then the area
has to be derived from the segment *classes* instead.  Nothing of that fallback
had ever been executed by the suite.
"""

import json
import unittest

import harness


class ScanTestCase(unittest.TestCase):

    def setUp(self):
        harness.reset_modules()

    def build(self, classes=None, x64=True):
        img, _ = harness.build(harness.SI_CLASSES if classes is None else classes,
                               x64=x64)
        return img

    @staticmethod
    def ranges(segments):
        return [(seg.start_ea, seg.end_ea) for seg in segments]


class TestTheDefaultArea(ScanTestCase):

    def test_the_area_is_rdata_then_data(self):
        import pyclassinformer.pci_utils as pci_utils
        img = self.build()
        u = pci_utils.utils.get(refresh=True)
        self.assertEqual(u.valid_ranges, [(img.rdata.start_ea, img.rdata.end_ea),
                                          (img.data.start_ea, img.data.end_ea)])

    def test_text_is_the_code_segment(self):
        import pyclassinformer.pci_utils as pci_utils
        img = self.build()
        u = pci_utils.utils.get(refresh=True)
        self.assertEqual(u.text.start_ea, img.text.start_ea)
        self.assertTrue(u.in_text(img.text.start_ea))
        self.assertFalse(u.in_text(img.rdata.start_ea))

    def test_the_two_ranges_merge_into_one_line(self):
        """``.rdata`` and ``.data`` touch, so a reader sees one area."""
        import pyclassinformer.msvc_rtti as msvc_rtti
        import pyclassinformer.pci_utils as pci_utils
        img = self.build()
        u = pci_utils.utils.get(refresh=True)
        self.assertEqual(msvc_rtti.merge_ranges(u.valid_ranges),
                         [(img.rdata.start_ea, img.data.end_ea)])


class TestRenamedSections(ScanTestCase):
    """A packed or protected sample: the names are gone, the classes are not."""

    def rename(self, img, **names):
        for attribute, name in names.items():
            getattr(img, attribute).name = name

    def test_renamed_data_sections_are_still_searched(self):
        import pyclassinformer.pci_utils as pci_utils
        img = self.build()
        self.rename(img, rdata=".RDATA1", data=".DATA1")
        u = pci_utils.utils.get(refresh=True)
        self.assertIsNone(ida_segment_by_name(".rdata"))
        self.assertEqual(u.valid_ranges,
                         [(img.rdata.start_ea, img.rdata.end_ea),
                          (img.data.start_ea, img.data.end_ea)])

    def test_renamed_text_is_still_the_code_segment(self):
        import pyclassinformer.pci_utils as pci_utils
        img = self.build()
        self.rename(img, text=".CODE1")
        u = pci_utils.utils.get(refresh=True)
        self.assertIsNotNone(u.text)
        self.assertEqual(u.text.start_ea, img.text.start_ea)
        self.assertTrue(u.in_text(img.text.start_ea))
        self.assertFalse(u.in_text(img.rdata.start_ea))

    def test_a_renamed_section_is_still_a_valid_pointer_target(self):
        """The RTTI structures live in .rdata: renaming it must not look "invalid"."""
        import pyclassinformer.pci_utils as pci_utils
        img = self.build()
        self.rename(img, rdata=".RDATA1", data=".DATA1")
        u = pci_utils.utils.get(refresh=True)
        self.assertTrue(u.valid_ptr(img.rdata.start_ea))
        self.assertTrue(u.valid_ptr(img.rdata.start_ea + 0x1000))
        self.assertTrue(u.valid_ptr(img.data.start_ea))
        self.assertFalse(u.valid_ptr(img.text.start_ea))     # code is not a data range
        self.assertFalse(u.valid_ptr(0xdead0000))

    def test_a_renamed_binary_is_parsed_and_the_report_says_where(self):
        """The parser finds the RTTI, and the summary and the JSON agree on the area."""
        import pyclassinformer.msvc_rtti as msvc_rtti
        import pyclassinformer.pci_report as pci_report
        img = self.build()
        self.rename(img, rdata=".RDATA1", data=".DATA1", text=".CODE1")
        result = harness.quiet(msvc_rtti.rtti_parser.run)
        self.assertTrue(result)                       # the vftables were found
        doc = json.loads(pci_report.build_json(result))
        self.assertEqual([tuple(pair) for pair in doc["scanned_ranges"]],
                         [(img.rdata.start_ea, img.data.end_ea)])
        text = msvc_rtti.rtti_parser.render_summary(result)
        self.assertIn("{:#x}-{:#x}".format(img.rdata.start_ea, img.data.end_ea), text)


class TestWhatTheReportSaysWasScanned(ScanTestCase):
    """``scanned_ranges`` is what the run read, not every data range (round 45).

    The default run parses ``.rdata`` only, while ``valid_ranges`` (which answers
    "is this address inside the database") covers ``.rdata`` and ``.data``.  The
    report used to print the wider range, i.e. it claimed to have read a segment
    it never read.
    """

    def test_the_default_area_is_rdata_only(self):
        import json
        import pyclassinformer.msvc_rtti as msvc_rtti
        import pyclassinformer.pci_report as pci_report
        img = self.build()
        result = harness.quiet(msvc_rtti.rtti_parser.run)          # alldata=False
        self.assertTrue(result)
        doc = json.loads(pci_report.build_json(result))
        self.assertEqual([tuple(pair) for pair in doc["scanned_ranges"]],
                         [(img.rdata.start_ea, img.rdata.end_ea)])
        text = msvc_rtti.rtti_parser.render_summary(result)
        line = [l for l in text.splitlines() if "scanned ranges" in l][0]
        # exactly one range, and it ends where .rdata ends (.data starts there)
        self.assertEqual(line.split()[-1],
                         "{:#x}-{:#x}".format(img.rdata.start_ea, img.rdata.end_ea))

    def test_the_two_answers_differ_for_the_default_area(self):
        """``.data`` is a valid pointer target, but the default run did not read it."""
        import pyclassinformer.msvc_rtti as msvc_rtti
        import pyclassinformer.pci_utils as pci_utils
        img = self.build()
        harness.quiet(msvc_rtti.rtti_parser.run)
        u = pci_utils.utils.get()
        self.assertEqual(msvc_rtti.scanned_ranges(u),
                         [(img.rdata.start_ea, img.rdata.end_ea)])
        self.assertEqual(msvc_rtti.merge_ranges(u.valid_ranges),
                         [(img.rdata.start_ea, img.data.end_ea)])
        self.assertTrue(u.valid_ptr(img.data.start_ea + 0x10))

    def test_a_full_parse_scans_every_data_section(self):
        import json
        import pyclassinformer.msvc_rtti as msvc_rtti
        import pyclassinformer.pci_report as pci_report
        img = self.build()
        result = harness.quiet(msvc_rtti.rtti_parser.run, alldata=True)
        doc = json.loads(pci_report.build_json(result))
        self.assertEqual([tuple(pair) for pair in doc["scanned_ranges"]],
                         [(img.rdata.start_ea, img.data.end_ea)])

    def test_nothing_is_claimed_before_a_run(self):
        """A fresh database has not run the parser: no area may be claimed."""
        import pyclassinformer.msvc_rtti as msvc_rtti
        import pyclassinformer.pci_utils as pci_utils
        self.build()
        u = pci_utils.utils.get(refresh=True)
        self.assertEqual(msvc_rtti.scanned_ranges(u), [])


class TestTheSearchAreaOfASegment(ScanTestCase):

    def test_a_header_segment_is_not_searched(self):
        import pyclassinformer.pci_utils as pci_utils
        img = self.build()
        header = img.img.add_segment(img.imagebase, 0x400, "HEADER", "DATA")
        header.header = True
        searched = self.ranges(pci_utils.utils.get_data_segments())
        self.assertNotIn((header.start_ea, header.end_ea), searched)
        self.assertIn((img.rdata.start_ea, img.rdata.end_ea), searched)

    def test_update_valid_ranges_takes_every_data_segment(self):
        import pyclassinformer.pci_utils as pci_utils
        img = self.build()
        u = pci_utils.utils.get(refresh=True)
        self.rename_all(img)
        u.update_valid_ranges()
        self.assertEqual(u.valid_ranges,
                         [(img.rdata.start_ea, img.rdata.end_ea),
                          (img.data.start_ea, img.data.end_ea)])
        # ... and back to the default area
        img.rdata.name = ".rdata"
        img.data.name = ".data"
        u.update_valid_ranges()
        self.assertEqual(u.valid_ranges,
                         [(img.rdata.start_ea, img.rdata.end_ea),
                          (img.data.start_ea, img.data.end_ea)])

    def rename_all(self, img):
        img.rdata.name = ".RDATA1"
        img.data.name = ".DATA1"

    def test_a_second_area_is_reported_separately(self):
        """Two non adjacent data segments stay two ranges in the report."""
        import json
        import pyclassinformer.msvc_rtti as msvc_rtti
        import pyclassinformer.pci_report as pci_report
        img = self.build()
        extra = img.img.add_segment(img.data.end_ea + 0x10000, 0x1000, ".data2", "DATA")
        # only the class based fallback takes every data segment
        img.rdata.name = ".RDATA1"
        result = harness.quiet(msvc_rtti.rtti_parser.run)
        doc = json.loads(pci_report.build_json(result))
        self.assertEqual([tuple(pair) for pair in doc["scanned_ranges"]],
                         [(img.rdata.start_ea, img.data.end_ea),
                          (extra.start_ea, extra.end_ea)])
        text = msvc_rtti.rtti_parser.render_summary(result)
        self.assertIn("{:#x}-{:#x}, {:#x}-{:#x}".format(
            img.rdata.start_ea, img.data.end_ea, extra.start_ea, extra.end_ea), text)

    def test_a_database_without_a_data_segment_has_no_area(self):
        import pyclassinformer.pci_utils as pci_utils
        img = self.build()
        segments = list(img.img.segments)
        for seg in list(segments):
            if seg.sclass == "DATA":
                img.img.segments.remove(seg)
        u = pci_utils.utils.get(refresh=True)
        self.assertEqual(u.valid_ranges, [])
        self.assertFalse(u.valid_ptr(img.text.start_ea))

    def test_all_data_sections_is_the_same_area_here(self):
        """``alldata`` only widens the area when ``.rdata`` is not the whole story."""
        import pyclassinformer.msvc_rtti as msvc_rtti
        import pyclassinformer.pci_utils as pci_utils
        img = self.build()
        default = harness.quiet(msvc_rtti.rtti_parser.run)
        u = pci_utils.utils.get(refresh=True)
        u.update_valid_ranges()
        everything = harness.quiet(msvc_rtti.rtti_parser.run, alldata=True)
        # two vftables in both cases, and the wider area also covers .data
        self.assertEqual(len(default), 2)
        self.assertEqual(len(everything), 2)
        self.assertEqual(u.valid_ranges[1], (img.data.start_ea, img.data.end_ea))


def ida_segment_by_name(name):
    import ida_segment
    return ida_segment.get_segm_by_name(name)


if __name__ == "__main__":
    unittest.main()


class TestTheSlotSize(ScanTestCase):
    """How many bytes a vftable slot is.

    A slot IDA has typed as a qword/dword is read as one; an untyped slot takes
    its size from the bitness of the segment it is in.  The RTTI of MSVC is 32
    or 64 bit, but the code has to follow the segment it is told about - and
    nothing of that had ever run.
    """

    def slot(self, bitness, pointer):
        """A segment of the given bitness with ``pointer`` written at its start."""
        img = self.build()
        size = 8 if bitness == 2 else 4
        seg = img.img.add_segment(0x20000000, 0x1000, ".odd", "DATA", bitness=bitness)
        seg.data[0:size] = pointer.to_bytes(size, "little")
        return seg.start_ea

    def test_a_missing_address_has_no_pointer(self):
        import ida_idaapi
        import pyclassinformer.pci_utils as pci_utils
        self.build()
        self.assertEqual(pci_utils.get_offset_ptr(ida_idaapi.BADADDR), ida_idaapi.BADADDR)

    def test_an_address_outside_the_database_has_no_pointer(self):
        import ida_idaapi
        import pyclassinformer.pci_utils as pci_utils
        self.build()
        self.assertEqual(pci_utils.get_offset_ptr(0xdead0000), ida_idaapi.BADADDR)

    def test_an_untyped_slot_follows_the_segment(self):
        import pyclassinformer.pci_utils as pci_utils
        for bitness, pointer in ((2, 0x140001234), (1, 0x401234)):
            self.build()
            ea = self.slot(bitness, pointer)
            self.assertEqual(pci_utils.get_offset_ptr(ea), pointer, bitness)
            self.assertEqual(pci_utils.get_offset_ptr(ea, force_bitness=True), pointer)

    def test_a_word_and_a_byte_slot(self):
        """A 16 bit and an 8 bit segment read two and one bytes.

        The same four bytes are written; what comes back is the low word and the
        low byte, so the width really follows the segment.
        """
        import pyclassinformer.pci_utils as pci_utils
        for bitness, expected in ((0, 0x5678), (-1, 0x78)):
            self.build()
            ea = self.slot(bitness, 0x12345678)
            self.assertEqual(pci_utils.get_offset_ptr(ea), expected, bitness)

    def test_only_a_pointer_to_code_is_a_method(self):
        import ida_idaapi
        import pyclassinformer.pci_utils as pci_utils
        img = self.build()
        method = img.func_eas["Animal::speak"]
        slot = self.slot(2, method)
        self.assertEqual(pci_utils.get_offset_fptr(slot), method)
        # a slot that points at data is not a method: the vftable ends there
        data_slot = self.slot(2, img.rdata.start_ea)
        self.assertEqual(pci_utils.get_offset_fptr(data_slot), ida_idaapi.BADADDR)


class TestTheDocumentedSegmentApi(ScanTestCase):
    """IDA 9.5 deprecates every segment call the plugin used to make.

    ``getseg()``, ``getnseg()``, ``get_segm_by_name()`` and ``get_segm_class()``
    are ``IDA_DEPRECATED`` in 9.5 (``segment.hpp:989``, ``:1038``, ``:1115``,
    ``:1160``); the replacements are ``get_segment_info()`` (``:1010``),
    ``get_segment_info_by_num()`` (``:1052``), ``get_segment_ea_by_name()``
    (``:1121``) and ``segment_info_t::get_sclass()`` (``:206``).  Older IDAs
    only have the deprecated four, so both paths stay alive -- and they have to
    answer the same thing.
    """

    DEPRECATED_API = ("get_segment_info", "get_segment_info_by_num",
                      "get_segment_ea_by_name", "segment_info_t")

    def without_the_documented_api(self):
        """Make the running mock look like an IDA that predates the 9.5 calls."""
        import ida_segment
        saved = {}
        for name in self.DEPRECATED_API:
            if hasattr(ida_segment, name):
                saved[name] = getattr(ida_segment, name)
                delattr(ida_segment, name)
        return saved

    @staticmethod
    def restore(saved):
        import ida_segment
        for name, value in saved.items():
            setattr(ida_segment, name, value)

    def answers(self):
        """Every segment question the plugin asks, answered through pci_utils."""
        import image
        import pyclassinformer.pci_utils as pci_utils
        rows = []
        segments = image.IMAGE.segments
        for n in range(len(segments)):
            rows.append(pci_utils.get_segment_by_num(n).as_tuple())
        for seg in segments:
            for ea in (seg.start_ea, seg.end_ea - 1):
                rows.append(pci_utils.get_segment_at(ea).as_tuple())
            rows.append(pci_utils.get_segment_by_name(seg.name).as_tuple())
        # nothing there: no segment, a name no segment has, a number past the end
        rows.append(pci_utils.get_segment_at(0x10))
        rows.append(pci_utils.get_segment_by_name(".no_such_section"))
        rows.append(pci_utils.get_segment_by_num(len(segments)))
        return rows

    def test_the_mock_has_the_documented_calls(self):
        import pyclassinformer.pci_utils as pci_utils
        self.img = self.build()
        self.assertTrue(pci_utils._has_segment_info())

    def test_both_paths_answer_the_same(self):
        import pyclassinformer.pci_utils as pci_utils
        self.img = self.build()
        documented = self.answers()
        saved = self.without_the_documented_api()
        try:
            self.assertFalse(pci_utils._has_segment_info())
            deprecated = self.answers()
        finally:
            self.restore(saved)
        self.assertEqual(documented, deprecated)

    def test_the_strings_and_the_bitness_survive_both_paths(self):
        """The view has to carry name, class, bitness and the header flag."""
        import pyclassinformer.pci_utils as pci_utils
        self.img = self.build()
        text = pci_utils.get_segment_by_name(".text")
        self.assertEqual((text.name, text.sclass, text.bitness), (".text", "CODE", 2))
        saved = self.without_the_documented_api()
        try:
            old = pci_utils.get_segment_by_name(".text")
        finally:
            self.restore(saved)
        self.assertEqual(old.as_tuple(), text.as_tuple())

    def test_the_name_and_the_class_have_to_be_asked_for(self):
        """``GSI_NAME``/``GSI_SCLASS`` (``segment.hpp:996-999``) fill the strings.

        Without them ``get_segment_info()`` only fills what ``segment_t`` has,
        and '' is not the class of the segment: the code-segment fallback and
        the "is this a data segment" test both compare that string.
        """
        import ida_segment
        import pyclassinformer.pci_utils as pci_utils
        self.img = self.build()
        self.assertEqual(pci_utils._gsi_flags(), ida_segment.GSI_NAME | ida_segment.GSI_SCLASS)
        seen = []
        real = ida_segment.get_segment_info

        def spy(si, ea, flags=0):
            seen.append(flags)
            return real(si, ea, flags)

        ida_segment.get_segment_info = spy
        try:
            pci_utils.get_segment_at(self.img.rdata.start_ea)
        finally:
            ida_segment.get_segment_info = real
        self.assertEqual(seen, [ida_segment.GSI_NAME | ida_segment.GSI_SCLASS])

        # what the flags buy: the same call without them has no strings at all
        si = ida_segment.segment_info_t()
        self.assertTrue(ida_segment.get_segment_info(si, self.img.rdata.start_ea, 0))
        self.assertEqual((si.get_name(), si.get_sclass()), ("", ""))
        self.assertEqual(si.get_bitness(), 2)

    def test_the_view_says_what_it_is(self):
        import pyclassinformer.pci_utils as pci_utils
        view = pci_utils.segment_view(0x1000, 0x2000, 2, ".text", "CODE")
        self.assertEqual(repr(view), "<segment .text 0x1000-0x2000 bitness=2>")
        self.assertFalse(view.is_header_segm())
        self.assertEqual(view.as_tuple(), (0x1000, 0x2000, 2, ".text", "CODE", False))

    def test_a_header_segment_stays_recognizable(self):
        """``SFL_HEADER`` is ``0x40`` (``segment.hpp:87``); the class-based data
        segment search skips those (``utils.get_data_segments``)."""
        import pyclassinformer.pci_utils as pci_utils
        self.img = self.build()
        seg = self.img.rdata
        seg.header = True
        try:
            view = pci_utils.get_segment_at(seg.start_ea)
            self.assertTrue(view.is_header_segm())
            saved = self.without_the_documented_api()
            try:
                old = pci_utils.get_segment_at(seg.start_ea)
            finally:
                self.restore(saved)
            self.assertTrue(old.is_header_segm())
        finally:
            seg.header = False


class TestTheDeprecatedFunctionEnumeration(ScanTestCase):
    """``getn_func()`` is ``IDA_DEPRECATED`` too (``funcs.hpp:343``).

    The colors of the library rows are read from the Functions chooser, and to
    find a library function the plugin used ``getn_func()``, which returns a
    ``func_t *``.  The documented replacement is ``get_func_ea_by_num()``
    (``funcs.hpp:865``) plus ``get_func_flags()`` (``funcs.hpp:884``).
    """

    def setUp(self):
        harness.reset_modules()
        import pyclassinformer.get_func_colors as colors
        self.colors = colors

    def test_the_documented_call_is_preferred(self):
        import ida_funcs
        self.build()
        self.assertTrue(ida_funcs.get_func_qty() > 0)
        seen = []
        real = ida_funcs.get_func_ea_by_num

        def spy(n):
            seen.append(n)
            return real(n)

        ida_funcs.get_func_ea_by_num = spy
        try:
            for n in range(ida_funcs.get_func_qty()):
                self.colors.get_func_ea(n)
        finally:
            ida_funcs.get_func_ea_by_num = real
        self.assertEqual(seen, list(range(ida_funcs.get_func_qty())))

    def test_the_fallback_is_the_same_list_in_the_same_order(self):
        import ida_funcs
        self.build()
        documented = [self.colors.get_func_ea(n) for n in range(ida_funcs.get_func_qty())]
        saved = ida_funcs.get_func_ea_by_num
        del ida_funcs.get_func_ea_by_num
        try:
            deprecated = [self.colors.get_func_ea(n) for n in range(ida_funcs.get_func_qty())]
        finally:
            ida_funcs.get_func_ea_by_num = saved
        self.assertEqual(documented, deprecated)
        self.assertTrue(documented)

    def test_a_number_past_the_end_is_no_address(self):
        import ida_funcs
        import ida_idaapi
        self.build()
        n = ida_funcs.get_func_qty()
        self.assertEqual(self.colors.get_func_ea(n), ida_idaapi.BADADDR)
        saved = ida_funcs.get_func_ea_by_num
        del ida_funcs.get_func_ea_by_num
        try:
            self.assertEqual(self.colors.get_func_ea(n), ida_idaapi.BADADDR)
        finally:
            ida_funcs.get_func_ea_by_num = saved

    def test_a_database_without_a_library_function(self):
        """No function carries ``FUNC_LIB``: there is no colour to compare with."""
        self.build()
        self.assertIsNone(self.colors.get_libfunc())

    def test_a_database_of_nothing_but_library_functions(self):
        import ida_funcs
        import image
        self.build()
        for f in image.IMAGE.funcs.values():
            f.flags |= ida_funcs.FUNC_LIB
        self.assertIsNone(self.colors.get_genfunc())

    def test_library_and_user_functions_are_told_apart_by_their_address(self):
        import ida_funcs
        import image
        self.build()
        keys = sorted(image.IMAGE.funcs)
        lib = image.IMAGE.funcs[keys[1]]
        lib.flags |= ida_funcs.FUNC_LIB
        self.assertEqual(self.colors.get_libfunc(), lib.start_ea)
        gen = self.colors.get_genfunc()
        self.assertEqual(gen, keys[0])
        self.assertFalse(ida_funcs.get_func_flags(gen) & ida_funcs.FUNC_LIB)

    def test_the_name_lookup_goes_through_the_documented_call(self):
        """``get_segment_ea_by_name()`` (``segment.hpp:1121``) answers the name."""
        import ida_segment
        import pyclassinformer.pci_utils as pci_utils
        self.img = self.build()
        seen = []
        real = ida_segment.get_segment_ea_by_name

        def spy(name):
            seen.append(name)
            return real(name)

        ida_segment.get_segment_ea_by_name = spy
        try:
            view = pci_utils.get_segment_by_name(".rdata")
        finally:
            ida_segment.get_segment_ea_by_name = real
        self.assertEqual(seen, [".rdata"])
        self.assertEqual(view.name, ".rdata")
