"""Tests of the vftables that only a symbol names (a PDB, no RTTI for them).

A binary compiled without RTTI still has vftables, and a PDB still names them
(``??_7Dog@@6B@``): the class of such a vftable is known, but there is no
locator, no type descriptor and no hierarchy in front of it.  The parser reports
these vftables and every surface has to skip what is not there instead of
inventing it.
"""

import json
import unittest

import harness


class _raising(object):
    """Replace an attribute by something that raises, for one test."""

    def __init__(self, obj, name, error):
        self.obj = obj
        self.name = name
        self.error = error

    def __enter__(self):
        self.saved = getattr(self.obj, self.name)
        setattr(self.obj, self.name, self._raise)
        return self

    def _raise(self, *args, **kwargs):
        raise self.error

    def __exit__(self, *exc):
        setattr(self.obj, self.name, self.saved)
        return False



class TestASymbolTheDatabaseWillNotRead(unittest.TestCase):
    """The name of a vftable when an API raises instead of answering.

    ``class_name_from_vftable_symbol()`` asks IDA's demangler, and a database
    whose demangler refuses or raises still carries the mangled name -- which
    this parser reads itself.  ``symbol_vftables()`` walks *every* name in the
    database, so a raise in that walk must cost the walk and not the run.
    Neither handler was entered before round 158.
    """

    def setUp(self):
        harness.reset_modules()
        import pyclassinformer.msvc_rtti as msvc_rtti
        self.rtti = msvc_rtti

    def test_a_raising_demangler_still_gives_the_class(self):
        import ida_name
        with _raising(ida_name, "demangle_name", RuntimeError("no demangler")):
            self.assertEqual(self.rtti.class_name_from_vftable_symbol("??_7Dog@@6B@"),
                             "Dog")

    def test_a_demangler_that_answers_nothing_gives_the_class_too(self):
        import ida_name
        saved = ida_name.demangle_name
        ida_name.demangle_name = lambda name, options: ""
        try:
            self.assertEqual(self.rtti.class_name_from_vftable_symbol("??_7Dog@@6B@"),
                             "Dog")
        finally:
            ida_name.demangle_name = saved

    def test_a_walk_over_the_names_that_raises_is_no_vftable_at_all(self):
        import idautils
        with _raising(idautils, "Names", RuntimeError("no names")):
            found, unreadable = self.rtti.symbol_vftables()
        self.assertEqual((found, unreadable), ([], []))

    def test_ranges_that_cannot_be_read_answer_no(self):
        """``in_ranges()`` is a filter; a malformed range drops the address."""
        self.assertTrue(self.rtti.in_ranges(0x1000, None))
        self.assertTrue(self.rtti.in_ranges(0x1000, [(0x1000, 0x2000)]))
        self.assertFalse(self.rtti.in_ranges(0x3000, [(0x1000, 0x2000)]))
        self.assertFalse(self.rtti.in_ranges(0x1000, [(0x1000,)]))


class TestVftableSymbols(unittest.TestCase):
    """The symbol of a vftable, in both spellings MSVC and IDA use."""

    def setUp(self):
        harness.reset_modules()
        import pyclassinformer.msvc_rtti as msvc_rtti
        self.msvc_rtti = msvc_rtti

    def test_the_mangled_symbol_of_a_class(self):
        self.assertEqual(
            self.msvc_rtti.class_name_from_vftable_symbol("??_7Dog@@6B@"), "Dog")

    def test_the_mangled_symbol_of_a_nested_class(self):
        """MSVC writes the class components in reverse order."""
        self.assertEqual(
            self.msvc_rtti.class_name_from_vftable_symbol("??_7Dog@animal@@6B@"),
            "animal::Dog")

    def test_the_demangled_symbol_of_a_class(self):
        self.assertEqual(
            self.msvc_rtti.class_name_from_vftable_symbol("const Dog::vftable"), "Dog")
        self.assertEqual(
            self.msvc_rtti.class_name_from_vftable_symbol("const animal::Dog::vftable"),
            "animal::Dog")
        # IDA shows the name without "const" in some settings
        self.assertEqual(
            self.msvc_rtti.class_name_from_vftable_symbol("Dog::vftable"), "Dog")

    def test_a_symbol_that_names_something_else_is_not_a_class(self):
        for symbol in ("", None, "off_140003000", "sub_140001000", "??_R0?AVDog@@",
                       "vtable__Dog", "??_7", "??_7@@6B@", "const ", "::vftable"):
            self.assertIsNone(self.msvc_rtti.class_name_from_vftable_symbol(symbol),
                              symbol)

    def test_a_name_that_needs_a_demangler_is_not_guessed_at(self):
        """A template name cannot be split by hand: it is left alone.

        (With a real IDA the demangler answers first, so such a name is still
        read there; the mock demangler only knows RTTI type descriptors.)
        """
        self.assertIsNone(
            self.msvc_rtti.class_name_from_vftable_symbol("??_7?$Foo@H@@6B@"))

    def test_a_name_that_is_meant_to_be_a_vftable_name_is_told_apart(self):
        """Unreadable vftable names are reported, other names are not."""
        for symbol in ("??_7Dog@@6B@", "??_7?$Foo@H@@6B@", "const Dog::vftable",
                       "std::vector<int>::vftable"):
            self.assertTrue(self.msvc_rtti.looks_like_vftable_symbol(symbol), symbol)
        for symbol in ("", None, "sub_140001000", "off_140003000",
                       "??_R0?AVDog@@", "vtable__Dog", "::vftable"):
            self.assertFalse(self.msvc_rtti.looks_like_vftable_symbol(symbol), symbol)

    def test_a_demangled_template_name_is_read(self):
        """The demangled spelling carries the whole class name, templates too."""
        self.assertEqual(
            self.msvc_rtti.class_name_from_vftable_symbol(
                "const std::vector<int>::vftable"), "std::vector<int>")


class TestFindSymbolVftables(unittest.TestCase):
    """Looking for the named vftables of a database."""

    def setUp(self):
        harness.reset_modules()

    def _image(self):
        img, _ = harness.build([], x64=True)
        animal = img.add_symbol_vftable("Animal", ["Animal::v1"])
        dog = img.add_symbol_vftable("animal::Dog", ["animal::Dog::v2"], demangled=True)
        return img, animal, dog

    def test_the_named_vftables_are_found_in_address_order(self):
        import pyclassinformer.msvc_rtti as msvc_rtti
        img, animal, dog = self._image()
        found = msvc_rtti.find_symbol_vftables()
        self.assertEqual(found, [(animal, "Animal"), (dog, "animal::Dog")])

    def test_a_range_that_does_not_hold_them_finds_nothing(self):
        import pyclassinformer.msvc_rtti as msvc_rtti
        img, animal, dog = self._image()
        self.assertEqual(msvc_rtti.find_symbol_vftables([(0x1000, 0x2000)]), [])

    def test_a_range_that_holds_one_of_them_finds_one(self):
        import pyclassinformer.msvc_rtti as msvc_rtti
        img, animal, dog = self._image()
        self.assertEqual(msvc_rtti.find_symbol_vftables([(animal, animal + 1)]),
                         [(animal, "Animal")])

    def test_a_name_that_is_not_a_vftable_is_skipped(self):
        import pyclassinformer.msvc_rtti as msvc_rtti
        img, animal, dog = self._image()
        img.img.set_name(0x140004000, "??_R0?AVNotAVftable@@")
        self.assertEqual([ea for ea, _ in msvc_rtti.find_symbol_vftables()],
                         [animal, dog])


class TestSymbolVftables(unittest.TestCase):
    """What the parser makes of a vftable that only a symbol names."""

    def setUp(self):
        harness.reset_modules()
        self.img, _ = harness.build([], x64=True)
        self.vtable = self.img.add_symbol_vftable(
            "Dog", ["Dog::speak", "Dog::fetch"])

    def _parse(self, config=None, img=None):
        return harness.capture_stdout(harness.parse, img or self.img, config=config)

    def test_the_vftable_is_reported_with_the_class_of_the_symbol(self):
        result, out = self._parse()
        self.assertEqual(list(result), [self.vtable])
        col = result[self.vtable]
        self.assertEqual(col.name, "Dog")
        self.assertEqual(col.vfeas, self.img.expected["symbol_vftables"][self.vtable]["methods"])
        self.assertEqual(col.pure_virtual_count, 0)
        self.assertEqual(col.refeas, [self.img.expected["symbol_vftables"][self.vtable]["ctor"]])

    def test_one_note_names_the_vftables_and_their_source(self):
        result, out = self._parse()
        self.assertEqual(out.strip().splitlines(),
                         ["[PyClassInformer] Note: 1 vftable named by a symbol only "
                          "(no RTTI describes them); the class names are taken from "
                          "the symbols: Dog."])

    def test_without_the_option_nothing_is_added(self):
        import pyclassinformer.pci_config as pci_config
        result, out = self._parse(config=pci_config.pci_config(pdbsyms=False))
        self.assertEqual(result, {})
        self.assertEqual(out.strip(), "")

    def test_the_rtti_wins_over_a_symbol(self):
        """A vftable the RTTI describes keeps its structures, even when IDA also
        has a symbol for it (which it has, in a database with a PDB)."""
        import fakepe
        import pyclassinformer.msvc_rtti as msvc_rtti
        img, expected = harness.build(
            [{"name": "Dog", "bases": [], "vftables": [{"offset": 0,
                                                        "methods": ["Dog::speak"]}]}],
            x64=True)
        vtable = list(expected["vftables"])[0]
        img.img.set_name(vtable, fakepe.vftable_symbol("Dog"))
        result, out = harness.capture_stdout(harness.parse, img)
        self.assertEqual(list(result), [vtable])
        self.assertIsInstance(result[vtable], msvc_rtti.RTTICompleteObjectLocator)
        self.assertEqual(out.strip(), "")

    def test_a_symbol_on_something_that_is_not_a_vftable_is_named(self):
        """A name on a region with no code slot is dropped -- and named.

        Round 47: it used to be dropped quietly.  A name that looks like a
        vftable and is not reported has to be mentioned, exactly like a name
        outside the searched area: otherwise the reader cannot tell "the PDB
        had no such class" from "the parser could not use it".
        """
        img, _ = harness.build([], x64=True)
        img.img.set_name(0x140003000, "??_7NotAVftable@@6B@")
        result, out = harness.capture_stdout(harness.parse, img)
        self.assertEqual(result, {})
        self.assertEqual(
            out.strip(),
            "[PyClassInformer] Note: 1 vftable symbol has no readable virtual "
            "method and was not reported (no slot points to code): NotAVftable.")

    def test_a_reference_to_the_slot_in_front_is_not_a_referrer(self):
        """A vftable without RTTI has no RTTI pointer: the slot in front of it
        belongs to whatever comes before (the vftable of another class, a
        padding), and a function that loads it is not a constructor of *this*
        class."""
        img, _ = harness.build([], x64=True)
        vtable = img.add_symbol_vftable("Dog", ["Dog::speak"])
        neighbour = img.add_function("Neighbour::ctor")
        img.img.add_xref(neighbour, vtable - 8, 1)
        result = harness.quiet(harness.parse, img)
        self.assertEqual(result[vtable].refaddrs,
                         [img.expected["symbol_vftables"][vtable]["ctor"]])
        self.assertNotIn(neighbour, result[vtable].refeas)

    def test_a_vftable_with_rtti_still_checks_the_slot_in_front(self):
        """The rule above must not cost a constructor of a class that *has* an
        RTTI pointer: compiler generated code loads exactly that address."""
        img, expected = harness.build(
            [{"name": "Dog", "bases": [], "vftables": [{"offset": 0,
                                                        "methods": ["Dog::speak"]}]}],
            x64=True)
        vtable = list(expected["vftables"])[0]
        loader = img.add_function("loads_the_rtti_pointer")
        img.img.add_xref(loader, vtable - 8, 1)
        result = harness.quiet(harness.parse, img)
        self.assertIn(loader, result[vtable].refeas)

    def test_the_search_area_applies_to_the_symbol_pass(self):
        """The symbol pass looks where the RTTI scan looks (the same option)."""
        img, _ = harness.build([], x64=True)
        in_rdata = img.add_symbol_vftable("InRdata", ["InRdata::v1"])
        in_data = img.add_symbol_vftable("InData", ["InData::v1"], in_data=True)
        by_default, _ = harness.capture_stdout(harness.parse, img, alldata=False)
        self.assertEqual(list(by_default), [in_rdata])
        everything, _ = harness.capture_stdout(harness.parse, img, alldata=True)
        self.assertEqual(sorted(everything), sorted([in_rdata, in_data]))

    def test_a_symbol_outside_the_searched_area_is_named(self):
        """Not searched must not mean not mentioned: the reader can turn the
        search area on and get the vftable."""
        img, _ = harness.build([], x64=True)
        in_rdata = img.add_symbol_vftable("InRdata", ["InRdata::v1"])
        img.add_symbol_vftable("InData", ["InData::v1"], in_data=True)
        result, out = harness.capture_stdout(harness.parse, img, alldata=False)
        self.assertEqual(list(result), [in_rdata])
        self.assertIn("[PyClassInformer] Note: 1 vftable symbol outside the searched "
                      "area and was not reported (search \"All data sections\"): "
                      "InData.", out)
        # ... and with the whole data searched there is nothing outside
        result, out = harness.capture_stdout(harness.parse, img, alldata=True)
        self.assertNotIn("outside the searched area", out)
        self.assertEqual(len(result), 2)

    def test_a_symbol_this_parser_cannot_read_is_named(self):
        """A name only a demangler can split is not guessed at -- but it is not
        dropped quietly either (no silent cut-off)."""
        img, _ = harness.build([], x64=True)
        img.img.set_name(0x140005000, "??_7?$Foo@H@@6B@")
        result, out = harness.capture_stdout(harness.parse, img)
        self.assertEqual(result, {})
        self.assertEqual(out.strip(),
                         "[PyClassInformer] Note: 1 vftable symbol could not be read "
                         "and was not reported (a name only a demangler can split): "
                         "??_7?$Foo@H@@6B@.")

    def test_the_dropped_symbols_are_named_in_the_report(self):
        """The report has to say which symbol was left out, and where (round 47-48).

        `from_symbols` counts what was added; without the second number a
        reader of the JSON cannot tell a database with no such class from one
        whose class the parser could not use.
        """
        import pyclassinformer.pci_report as pci_report
        img, _ = harness.build([], x64=True)
        img.img.set_name(0x140003000, "??_7NotAVftable@@6B@")
        result = harness.quiet(harness.parse, img)
        doc = json.loads(pci_report.build_json(result))
        self.assertEqual(len(doc["symbol_vftables_skipped"]), 1)
        dropped = doc["symbol_vftables_skipped"][0]
        self.assertEqual(sorted(dropped),
                         ["class", "ea", "error", "reason", "symbol"])
        self.assertEqual(dropped["class"], "NotAVftable")
        self.assertEqual(dropped["ea"], 0x140003000)
        self.assertEqual(dropped["symbol"], "??_7NotAVftable@@6B@")
        self.assertEqual(dropped["reason"], "no_readable_method")
        self.assertEqual(dropped["error"], "")
        self.assertEqual(doc["summary"]["from_symbols"], 0)

    def test_a_clean_run_counts_nothing(self):
        import pyclassinformer.pci_report as pci_report
        img, _ = harness.build([], x64=True)
        vtable = img.add_symbol_vftable("Dog", ["Dog::speak"])
        result = harness.quiet(harness.parse, img)
        doc = json.loads(pci_report.build_json(result))
        self.assertEqual(doc["symbol_vftables_skipped"], [])
        self.assertEqual(doc["summary"]["from_symbols"], 1)
        self.assertEqual(list(result), [vtable])

    def test_a_vftable_that_cannot_be_built_is_named_and_in_the_report(self):
        """An exception while reading a named vftable must not vanish."""
        import pyclassinformer.msvc_rtti as msvc_rtti
        import pyclassinformer.pci_report as pci_report
        img, _ = harness.build([], x64=True)
        img.add_symbol_vftable("Dog", ["Dog::speak"])
        with _raising(msvc_rtti, "SymbolVftable", ValueError("cannot read it")):
            result, out = harness.capture_stdout(harness.parse, img)
        self.assertEqual(result, {})
        self.assertIn("[PyClassInformer] Note: 1 vftable symbol could not be read "
                      "and was not reported (building it raised): "
                      "Dog (ValueError: cannot read it).", out)
        doc = json.loads(pci_report.build_json(result))
        self.assertEqual(len(doc["symbol_vftables_skipped"]), 1)
        dropped = doc["symbol_vftables_skipped"][0]
        self.assertEqual(dropped["reason"], "read_failed")
        self.assertEqual(dropped["class"], "Dog")
        self.assertEqual(dropped["error"], "ValueError: cannot read it")
        self.assertEqual(dropped["ea"], 0x140003000)

    def test_a_name_that_is_not_a_vftable_name_is_not_mentioned(self):
        img, _ = harness.build([], x64=True)
        img.img.set_name(0x140005000, "sub_140005000")
        img.img.set_name(0x140005008, "??_R0?AVDog@@")
        result, out = harness.capture_stdout(harness.parse, img)
        self.assertEqual(result, {})
        self.assertEqual(out.strip(), "")

    def test_with_the_option_off_nothing_is_said(self):
        """No notes at all: the user asked for the RTTI only."""
        import pyclassinformer.pci_config as pci_config
        img, _ = harness.build([], x64=True)
        img.add_symbol_vftable("InData", ["InData::v1"], in_data=True)
        img.img.set_name(0x140005000, "??_7?$Foo@H@@6B@")
        result, out = harness.capture_stdout(harness.parse, img,
                                            config=pci_config.pci_config(pdbsyms=False))
        self.assertEqual(result, {})
        self.assertEqual(out.strip(), "")

    def test_a_library_class_is_recognized_by_its_symbol(self):
        """The library rules only need the class name, which the symbol has."""
        img, _ = harness.build([], x64=True)
        vtable = img.add_symbol_vftable("std::vector<int>", ["std::vector<int>::size"],
                                        demangled=True)
        result = harness.quiet(harness.parse, img)
        import pyclassinformer.lib_classes_checker as libchk
        import pyclassinformer.pci_report as pci_report
        libchk.set_libflag(result)
        self.assertEqual(result[vtable].libflag, result[vtable].LIBLIB)
        values = pci_report.row_values(result[vtable], result, vftable=vtable)
        row = dict(zip([c["key"] for c in pci_report.COLUMNS], values))
        self.assertEqual(row["lib"], "lib")
        self.assertEqual(row["type"], "std::vector<int>")
        # the same word in the JSON, and one source for it
        import json as jsonlib
        doc = jsonlib.loads(pci_report.build_json(result))
        self.assertEqual(doc["vftables"][0]["library_state"], "lib")
        self.assertTrue(doc["vftables"][0]["library"])

    def test_the_summary_calls_the_counter_a_binary_hierarchy(self):
        """A class whose hierarchy came from the types has one: the summary must
        not say it has no hierarchy info at all."""
        harness.define_class_type("Dog", ["Animal"])
        result, _ = self._parse()
        import pyclassinformer.msvc_rtti as msvc_rtti
        summary = msvc_rtti.rtti_parser.summarize(result)
        self.assertEqual(summary["no_hierarchy"], 1)
        text = msvc_rtti.rtti_parser.format_summary(summary)
        self.assertIn("classes without a binary hierarchy", text)
        self.assertNotIn("classes without hierarchy info", text)
        # ... and the type information is where the hierarchy came from
        self.assertEqual(result[self.vtable].type_bases, ["Animal"])

    def test_the_types_can_add_the_base_classes(self):
        """A PDB has the class type too: the hierarchy is then known as well."""
        harness.define_class_type("Dog", ["Animal"])
        result, out = self._parse()
        self.assertEqual(out.strip().splitlines(), [
            "[PyClassInformer] Note: the base classes of Dog are taken from the "
            "type information: Dog -> Animal.",
            "[PyClassInformer] Note: 1 vftable named by a symbol only (no RTTI "
            "describes them); the class names are taken from the symbols: Dog."])
        self.assertEqual(result[self.vtable].type_bases, ["Animal"])


class TestTheSymbolVftableModel(unittest.TestCase):
    """The vftable object stands in for a locator: what it says it does not have."""

    def setUp(self):
        harness.reset_modules()
        self.img, _ = harness.build([], x64=True)
        self.vtable = self.img.add_symbol_vftable("Dog", ["Dog::speak"])
        self.result = harness.quiet(harness.parse, self.img)
        self.col = self.result[self.vtable]

    def test_there_are_no_rtti_structures(self):
        import ida_idaapi
        for name in ("ea", "tdea", "chdea", "bcaea", "selfea"):
            self.assertEqual(getattr(self.col, name), ida_idaapi.BADADDR, name)
        self.assertIsNone(self.col.td)
        self.assertIsNone(self.col.chd)
        self.assertIsNone(self.col.sig)
        self.assertFalse(self.col.has_rtti)

    def test_there_is_no_hierarchy(self):
        self.assertEqual(self.col.offset, 0)
        self.assertEqual(self.col.bases, [])
        self.assertEqual(self.col.paths, {})
        self.assertEqual(self.col.get_paths_by_offset(), [])
        self.assertEqual(self.col.nb_bases, 0)
        self.assertEqual(self.col.get_hierarchy_order(), "")
        self.assertEqual(self.col.flags, "")
        self.assertEqual(self.col.flag_names, "")
        self.assertEqual(self.col.type_bases, [])

    def test_the_vftable_itself_is_real(self):
        import ida_idaapi
        self.assertEqual(self.col.get_owner_name(), "Dog")
        self.assertEqual(self.col.get_owner_name(self.result), "Dog")
        self.assertEqual(self.col.vftable, self.vtable)
        # nothing in front of the vftable points at a locator
        self.assertEqual(self.col.col_ptr_ea, ida_idaapi.BADADDR)
        self.assertEqual(len(self.col.vfeas), 1)

    def test_a_pure_slot_makes_the_class_abstract(self):
        img, _ = harness.build([], x64=True)
        vtable = img.add_symbol_vftable("Abstract", ["Abstract::v1", "_purecall"])
        result = harness.quiet(harness.parse, img)
        col = result[vtable]
        self.assertEqual(col.pure_virtual_count, 1)
        self.assertTrue(col.is_abstract)

    def test_the_one_answer_to_has_it_rtti_structures(self):
        """Every surface asks the same question; a row that keeps quiet about it
        is judged by its locator address."""
        import types
        import ida_idaapi
        import pyclassinformer.msvc_rtti as msvc_rtti
        self.assertTrue(msvc_rtti.has_rtti(self.col) is False)
        img, expected = harness.build(
            [{"name": "Dog", "bases": [], "vftables": [{"offset": 0,
                                                        "methods": ["Dog::speak"]}]}],
            x64=True)
        vtable = list(expected["vftables"])[0]
        with_locator = harness.quiet(harness.parse, img)[vtable]
        self.assertTrue(msvc_rtti.has_rtti(with_locator))
        # a row that says nothing (the report API also accepts plain objects)
        self.assertTrue(msvc_rtti.has_rtti(types.SimpleNamespace(ea=0x1000)))
        self.assertFalse(msvc_rtti.has_rtti(types.SimpleNamespace(ea=ida_idaapi.BADADDR)))

    def test_two_classes_are_not_mixed(self):
        import pyclassinformer.pci_utils as pci_utils
        img, _ = harness.build([], x64=True)
        one = img.add_symbol_vftable("One", ["One::v1"])
        two = img.add_symbol_vftable("Two", ["Two::v1"])
        result = harness.quiet(harness.parse, img)
        u = pci_utils.utils.get()
        for vtable, name in ((one, "One"), (two, "Two")):
            self.assertEqual([c.name for c in u.get_cols_by_col(result[vtable], result)],
                             [name])
            # there is no locator to read a class offset from
            self.assertEqual(u.get_col_offs(result[vtable], result), [])

    def test_a_class_with_rtti_is_not_grouped_with_a_symbol_one(self):
        """The class of a vftable without RTTI is its own: nothing to share."""
        import pyclassinformer.pci_utils as pci_utils
        img, expected = harness.build(
            [{"name": "Dog", "bases": [], "vftables": [{"offset": 0,
                                                        "methods": ["Dog::speak"]}]}],
            x64=True)
        vtable = list(expected["vftables"])[0]
        symbol = img.add_symbol_vftable("Cat", ["Cat::purr"])
        result = harness.quiet(harness.parse, img)
        u = pci_utils.utils.get()
        self.assertEqual([c.name for c in u.get_cols_by_col(result[vtable], result)],
                         ["Dog"])
        self.assertEqual([c.name for c in u.get_cols_by_col(result[symbol], result)],
                         ["Cat"])
        self.assertEqual(u.get_col_offs(result[symbol], result), [])
        # ... and the locator of the other class is still read
        self.assertEqual(u.get_col_offs(result[vtable], result), [0])


class TestTheReportOfASymbolVftable(unittest.TestCase):
    """The list, the CSV, the JSON and the dump skip what is not there."""

    def setUp(self):
        harness.reset_modules()
        self.img, _ = harness.build([], x64=True)
        self.vtable = self.img.add_symbol_vftable("Dog", ["Dog::speak", "Dog::fetch"])
        self.result = harness.quiet(harness.parse, self.img)

    def test_the_cells_of_the_structures_are_empty(self):
        import pyclassinformer.pci_report as pci_report
        col = self.result[self.vtable]
        values = pci_report.row_values(col, self.result, vftable=self.vtable)
        row = dict(zip([c["key"] for c in pci_report.COLUMNS], values))
        self.assertEqual(row["type"], "Dog")
        self.assertEqual(row["hierarchy"], "Dog")
        self.assertEqual(row["methods"], "2")
        for key in ("col", "td", "chd", "bca"):
            self.assertEqual(row[key], "", key)

    def test_the_json_has_no_addresses_but_the_vftable(self):
        import pyclassinformer.pci_report as pci_report
        doc = json.loads(pci_report.build_json(self.result))
        entry = doc["vftables"][0]
        self.assertEqual(entry["class"], "Dog")
        self.assertEqual(entry["vftable"], self.vtable)
        self.assertIsNone(entry["col"])
        self.assertIsNone(entry["col_ptr"])
        self.assertIsNone(entry["signature"])
        self.assertIsNone(entry["type_descriptor"]["ea"])
        self.assertIsNone(entry["class_hierarchy_descriptor"])
        self.assertEqual(entry["signature"], None)
        self.assertEqual(entry["hierarchy"], [])
        self.assertEqual(entry["all_hierarchy_paths"], [])
        self.assertEqual(entry["hierarchy_from_types"], [])
        self.assertEqual(len(entry["methods"]), 2)
        self.assertEqual(len(entry["referrers"]), 1)

    def test_the_json_format_is_version_thirteen(self):
        """13: the end check that failed can be looked up, not just counted."""
        import pyclassinformer.pci_report as pci_report
        doc = json.loads(pci_report.build_json(self.result))
        self.assertEqual(doc["format_version"], 13)
        self.assertEqual(pci_report.FORMAT_VERSION, 13)

    def test_the_summary_counts_the_rows_that_came_from_a_symbol(self):
        import pyclassinformer.msvc_rtti as msvc_rtti
        result = self.result
        summary = msvc_rtti.rtti_parser.summarize(result)
        self.assertEqual(summary["vftables"], 1)
        self.assertEqual(summary["from_symbols"], 1)
        self.assertIn("vftables named by a symbol only",
                      msvc_rtti.rtti_parser.format_summary(summary))

    def test_the_dump_has_the_vftable_and_says_why_there_are_no_structures(self):
        """Without the line the two missing blocks read like a truncated parse."""
        import pyclassinformer.pci_report as pci_report
        text = pci_report.build_text(self.result, summary=False)
        # no library classification ran for this result, and the dump says so
        # instead of leaving the word out (which would read as "a user class")
        self.assertEqual(text.strip().splitlines(), [
            "vftable {:#x} (Dog): RVA {:#x}, library state unknown, 2 slots, "
            "1 ctor".format(self.vtable, self.vtable - 0x140000000),
            "    no RTTI: the class is named by a symbol only (??_7Dog@@6B@)"])

    def test_a_class_that_was_never_classified_is_not_a_user_class(self):
        """The library state is a tri-state, and every surface says which.

        ``set_libflag`` did not run for this result, so "is this a library
        class?" has no answer -- it must not be reported as "no".
        """
        import pyclassinformer.msvc_rtti as msvc_rtti
        import pyclassinformer.pci_report as pci_report
        doc = json.loads(pci_report.build_json(self.result))
        entry = doc["vftables"][0]
        self.assertEqual(entry["library_state"], "unknown")
        self.assertFalse(entry["library"])       # library is library_state == lib
        self.assertEqual(doc["summary"]["library_unknown"], 1)
        self.assertEqual(doc["summary"]["user_classes"], 0)
        row = dict(zip([c["key"] for c in pci_report.CSV_COLUMNS],
                       pci_report.row_values(self.result[self.vtable], self.result,
                                             vftable=self.vtable,
                                             columns=pci_report.CSV_COLUMNS)))
        self.assertEqual(row["lib"], "unknown")
        self.assertEqual(pci_report.build_text(self.result, summary=False).count(
            "library state unknown"), 1)
        self.assertIn("classes without a library classification",
                      msvc_rtti.rtti_parser.format_summary(
                          msvc_rtti.rtti_parser.summarize(self.result)))

    def test_a_classified_class_says_lib_or_user(self):
        """After the classification the three numbers add up to the classes."""
        import pyclassinformer.lib_classes_checker as libchk
        import pyclassinformer.pci_report as pci_report
        libchk.set_libflag(self.result)
        doc = json.loads(pci_report.build_json(self.result))
        self.assertEqual(doc["vftables"][0]["library_state"], "user")
        summary = doc["summary"]
        self.assertEqual(summary["library_unknown"], 0)
        self.assertEqual(summary["user_classes"], 1)
        self.assertEqual(summary["library_classes"] + summary["user_classes"]
                         + summary["library_unknown"], summary["classes"])
        self.assertNotIn("library state unknown",
                         pci_report.build_text(self.result, summary=False))

    def test_the_dump_names_the_same_symbol_as_the_list(self):
        """One source for the name: whatever the database calls the vftable."""
        import pyclassinformer.pci_report as pci_report
        col = self.result[self.vtable]
        values = pci_report.row_values(col, self.result, vftable=self.vtable)
        symbol = dict(zip([c["key"] for c in pci_report.COLUMNS], values))["symbol"]
        self.assertEqual(symbol, "??_7Dog@@6B@")
        text = pci_report.build_text(self.result, summary=False)
        self.assertIn("({})".format(symbol), text)

    def test_a_renamed_vftable_is_named_by_its_current_name(self):
        import pyclassinformer.pci_report as pci_report
        self.img.img.set_name(self.vtable, "my_vftable")
        text = pci_report.build_text(self.result, summary=False)
        self.assertIn("(my_vftable)", text)
        self.assertNotIn("??_7Dog@@6B@", text)

    def test_the_dump_and_the_json_agree_on_which_rows_have_no_rtti(self):
        """The line marks exactly the rows the JSON reports with ``col: null``."""
        import json as jsonlib
        import pyclassinformer.pci_report as pci_report
        img, _ = harness.build(harness.SI_CLASSES, x64=True)
        img.add_symbol_vftable("Cat", ["Cat::meow"])
        result = harness.quiet(harness.parse, img)

        doc = jsonlib.loads(pci_report.build_json(result))
        from_json = set(entry["vftable"] for entry in doc["vftables"]
                        if entry["col"] is None)

        text = pci_report.build_text(result, summary=False)
        from_dump = set()
        current = None
        for line in text.splitlines():
            if line.startswith("vftable "):
                current = int(line.split()[1], 16)
            elif line.strip().startswith(pci_report.msvc_rtti.NO_RTTI_LABEL):
                from_dump.add(current)
        self.assertEqual(from_dump, from_json)
        self.assertEqual(len(from_dump), 1)      # the whole image has one

    def test_a_vftable_with_rtti_gets_no_such_line(self):
        """The line is about a missing locator, not about the dump in general."""
        import pyclassinformer.pci_report as pci_report
        img, _ = harness.build(harness.SI_CLASSES, x64=True)
        img.add_symbol_vftable("Cat", ["Cat::meow"])
        result = harness.quiet(harness.parse, img)
        text = pci_report.build_text(result, summary=False)
        self.assertEqual(text.count(pci_report.msvc_rtti.NO_RTTI_LABEL), 1)
        self.assertIn("no RTTI: the class is named by a symbol only", text)


class TestTheSummaryOfAMixedImage(unittest.TestCase):
    """One counter for "how many rows came from a symbol", on any image."""

    def setUp(self):
        harness.reset_modules()

    def test_a_mixed_image_counts_one_of_three(self):
        import pyclassinformer.msvc_rtti as msvc_rtti
        img, _ = harness.build(
            [{"name": "Dog", "bases": ["Animal"],
              "vftables": [{"offset": 0, "methods": ["Dog::speak"]}]},
             {"name": "Animal", "bases": [],
              "vftables": [{"offset": 0, "methods": ["Animal::v1"]}]}], x64=True)
        img.add_symbol_vftable("NoRtti", ["NoRtti::hi"])
        result = harness.quiet(harness.parse, img)
        summary = msvc_rtti.rtti_parser.summarize(result)
        self.assertEqual(summary["vftables"], 3)
        self.assertEqual(summary["classes"], 3)
        self.assertEqual(summary["from_symbols"], 1)
        # ... and an image without a single symbol row says zero
        img, _ = harness.build([{"name": "Dog", "bases": [],
                                 "vftables": [{"offset": 0, "methods": ["Dog::speak"]}]}],
                               x64=True)
        summary = msvc_rtti.rtti_parser.summarize(harness.quiet(harness.parse, img))
        self.assertEqual(summary["vftables"], 1)
        self.assertEqual(summary["from_symbols"], 0)


class TestWritingASymbolVftable(unittest.TestCase):
    """The files a user gets, for an image where nothing but symbols exist."""

    def setUp(self):
        harness.reset_modules()
        self.img, _ = harness.build([], x64=True)
        self.vtable = self.img.add_symbol_vftable("Dog", ["Dog::speak"])
        self.result = harness.quiet(harness.parse, self.img)

    def test_every_format_can_be_written(self):
        import os
        import tempfile
        import pyclassinformer.pci_report as pci_report
        tmpdir = tempfile.mkdtemp(prefix="pci_sym_")
        for fmt in ("json", "csv", "txt"):
            path = os.path.join(tmpdir, "report." + fmt)
            pci_report.write(path, self.result)
            self.assertTrue(os.path.isfile(path), fmt)
            with open(path, "r", encoding="utf-8-sig") as f:
                text = f.read()
            self.assertGreater(len(text), 10, fmt)
            self.assertIn("Dog", text, fmt)

    def test_run_pci_exports_the_report_of_a_symbol_only_image(self):
        import json as jsonlib
        import os
        import tempfile
        import pyclassinformer.pyclassinformer as pci
        import pyclassinformer.pci_config as pci_config
        path = os.path.join(tempfile.mkdtemp(prefix="pci_sym_"), "auto.json")
        harness.quiet(pci.run_pci, config=pci_config.pci_config(annotate=False),
                      export=path)
        self.assertTrue(os.path.isfile(path))
        with open(path, "r", encoding="utf-8-sig") as f:
            doc = jsonlib.load(f)
        self.assertEqual(doc["summary"]["from_symbols"], 1)
        self.assertEqual(doc["vftables"][0]["class"], "Dog")


class TestTheHierarchyFromTheTypesInTheSummary(unittest.TestCase):
    """The summary says how many classes got their base classes from the types."""

    def setUp(self):
        harness.reset_modules()

    def _summary(self, img):
        import pyclassinformer.msvc_rtti as msvc_rtti
        result = harness.quiet(harness.parse, img)
        return msvc_rtti.rtti_parser.summarize(result), result

    def test_a_vftable_without_rtti_and_a_type_with_bases(self):
        img, _ = harness.build([], x64=True)
        img.add_symbol_vftable("Dog", ["Dog::speak"])
        harness.define_class_type("Dog", ["Animal"])
        summary, result = self._summary(img)
        self.assertEqual(summary["hierarchy_from_types"], 1)
        self.assertIn("classes with a hierarchy from the types",
                      __import__("pyclassinformer.msvc_rtti", fromlist=["x"])
                      .rtti_parser.format_summary(summary))
        self.assertEqual(result[list(result)[0]].type_bases, ["Animal"])

    def test_a_damaged_hierarchy_counts_too(self):
        img, _ = harness.build([{"name": "Dog", "bases": [], "vftables": [
            {"offset": 0, "methods": ["Dog::speak"]}], "bad_chd_signature": True}],
            x64=True)
        harness.define_class_type("Dog", ["Animal"])
        summary, _ = self._summary(img)
        self.assertEqual(summary["hierarchy_from_types"], 1)
        self.assertEqual(summary["no_hierarchy"], 1)

    def test_a_readable_hierarchy_is_not_counted(self):
        """The binary told: the types are not used, so the counter stays zero."""
        img, _ = harness.build([{"name": "Dog", "bases": ["Animal"], "vftables": [
            {"offset": 0, "methods": ["Dog::speak"]}]}], x64=True)
        harness.define_class_type("Dog", ["Animal"])
        summary, result = self._summary(img)
        self.assertEqual(summary["hierarchy_from_types"], 0)
        self.assertEqual(result[list(result)[0]].type_bases, [])

    def test_an_image_without_types_says_zero(self):
        img, _ = harness.build([{"name": "Dog", "bases": [], "vftables": [
            {"offset": 0, "methods": ["Dog::speak"]}]}], x64=True)
        summary, _ = self._summary(img)
        self.assertEqual(summary["hierarchy_from_types"], 0)


class TestNothingFound(unittest.TestCase):
    """What the plugin says when a run finds nothing."""

    def setUp(self):
        harness.reset_modules()

    def test_with_the_symbol_pass_off_it_says_why_it_was_off(self):
        import pyclassinformer.pyclassinformer as pci
        import pyclassinformer.pci_config as pci_config
        img, _ = harness.build([], x64=True)
        img.add_symbol_vftable("Dog", ["Dog::speak"])
        img.use()
        _, out = harness.capture_stdout(
            pci.run_pci, config=pci_config.pci_config(pdbsyms=False, annotate=False))
        self.assertIn("[PyClassInformer] Nothing found", out)
        self.assertIn("that option is off", out)
        self.assertIn("Also add vftables that only a symbol names", out)

    def test_with_the_symbol_pass_on_the_hint_is_not_needed(self):
        import pyclassinformer.pyclassinformer as pci
        import pyclassinformer.pci_config as pci_config
        img, _ = harness.build([], x64=True)          # nothing at all in the image
        img.use()
        _, out = harness.capture_stdout(
            pci.run_pci, config=pci_config.pci_config(annotate=False))
        self.assertIn("[PyClassInformer] Nothing found", out)
        self.assertNotIn("that option is off", out)


class TestTheTreeOfASymbolVftable(unittest.TestCase):
    """The Method Classifier: the class and its methods, no invented RTTI rows."""

    def setUp(self):
        harness.reset_modules()
        self.img, _ = harness.build([], x64=True)
        self.vtable = self.img.add_symbol_vftable("Dog", ["Dog::speak"])
        self.result = harness.quiet(harness.parse, self.img)

    def _names(self, result=None):
        import pyclassinformer.mc_tree as mc_tree
        tree = harness.quiet(mc_tree.show_mc_tree_t, result or self.result, {})
        return [str(tree.items[i][1]) for i in range(tree.OnGetSize())]

    def test_no_col_and_no_type_descriptor_row(self):
        names = self._names()
        self.assertFalse([n for n in names if n.startswith(("COL at", "TD at", "CHD at"))],
                         names)
        # the RTTI folder is not empty and silent: it holds the sentence that
        # explains why there is no locator, no type descriptor and no hierarchy
        self.assertEqual(names, ["??_7Dog@@6B@",
                                 "no RTTI: the class is named by a symbol only",
                                 "Dog::speak", "Dog::ctor"])

    def test_the_types_can_add_the_base_class(self):
        harness.define_class_type("Dog", ["Animal"])
        result = harness.quiet(harness.parse, self.img)
        self.assertIn("base class from types: Animal", self._names(result))

    def test_a_refused_jump_of_the_tree_is_said_once(self):
        """The tree reads the answer too: ``jumpto()`` is "success" (:5335).

        A double-click whose jump IDA refuses moved the cursor nowhere, and the
        three choosers used to be silent about that (round 90).
        """
        import ida_idaapi
        import ida_kernwin
        import pyclassinformer.ida_compat as ida_compat
        import pyclassinformer.mc_tree as mc_tree
        tree = harness.quiet(mc_tree.show_mc_tree_t, self.result, {})
        index = [i for i in range(tree.OnGetSize())
                 if tree.OnGetEA(i) != ida_idaapi.BADADDR][0]
        ea = tree.OnGetEA(index)
        ida_kernwin.REFUSED_JUMPS.add(ea)
        ida_compat.JUMP_SAID.clear()
        try:
            _, first = harness.capture_stdout(tree.OnSelectLine, index)
            _, second = harness.capture_stdout(tree.OnSelectLine, index)
        finally:
            ida_kernwin.REFUSED_JUMPS.discard(ea)
            ida_compat.JUMP_SAID.clear()
        self.assertEqual(first.count("[PyClassInformer] Warning:"), 1)
        self.assertIn("could not jump to {:#x}".format(ea), first)
        self.assertIn("jumpto() answered False", first)
        self.assertEqual(second, "")

    def test_the_explaining_item_is_not_jumped_to(self):
        """The sentence has no address: double-clicking it must not jump."""
        import idc
        import pyclassinformer.mc_tree as mc_tree
        tree = harness.quiet(mc_tree.show_mc_tree_t, self.result, {})
        index = [i for i in range(tree.OnGetSize())
                 if tree.items[i][1].startswith("no RTTI")][0]
        self.assertEqual(tree.OnGetLine(index)[0], "")
        before = list(idc.JUMPED)
        tree.OnSelectLine(index)
        self.assertEqual(list(idc.JUMPED), before)


class TestTheCommentsOfASymbolVftable(unittest.TestCase):
    """The comments of a vftable without structures."""

    def setUp(self):
        harness.reset_modules()
        self.img, _ = harness.build([], x64=True)
        self.vtable = self.img.add_symbol_vftable("Dog", ["Dog::speak"])
        self.result = harness.quiet(harness.parse, self.img)

    def _comments(self):
        import image
        import pyclassinformer.pci_annotate as pci_annotate
        harness.quiet(pci_annotate.annotate, self.result)
        return image.IMAGE.cmts

    def test_no_structure_is_commented(self):
        cmts = self._comments()
        col = self.result[self.vtable]
        for ea in (col.ea, col.tdea, col.chdea, col.bcaea):
            self.assertNotIn((ea, False), cmts)

    def test_the_slots_name_the_class(self):
        """The vftable itself is not commented: there is no RTTI pointer in
        front of it, and the first slot has its own comment."""
        cmts = self._comments()
        self.assertEqual(cmts[(self.vtable, False)],
                         "[PyClassInformer] Dog vtable slot 0: Dog::speak")

    def test_the_ctor_says_which_class_and_its_hierarchy(self):
        harness.define_class_type("Dog", ["Animal"])
        result = harness.quiet(harness.parse, self.img)
        import image
        import pyclassinformer.pci_annotate as pci_annotate
        harness.quiet(pci_annotate.annotate, result)
        # the function that loads the vftable (the only referrer here)
        ctor = result[self.vtable].refeas[0]
        self.assertEqual(
            image.IMAGE.cmts[(ctor, False)],
            "[PyClassInformer] vftable of Dog (possible constructor/destructor; "
            "hierarchy from types: Dog -> Animal)")


if __name__ == "__main__":
    unittest.main()
