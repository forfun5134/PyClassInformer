"""The port tool: the names of one database, applied to another build.

The tool has two halves, and they are tested separately because they can fail
separately: the *port file* (what one database says about its own vftables) and
the *match* (which vftable of this database means the same thing).  Writing the
names is the third part, and the safety rules it promises are tested there: an
analyst's name is never replaced, a second run writes nothing, a class whose
method list is short is not matched at all.
"""

import json
import os
import shutil
import tempfile
import unittest

import harness


def port_of(classes=None, **kwargs):
    """Build a database, parse it, and return (image, result, document)."""
    import pyclassinformer.pci_port as pci_port
    img, expected = harness.build(classes or harness.SI_CLASSES, x64=True, **kwargs)
    result = harness.quiet(harness.parse, img)
    return img, result, pci_port.collect(result)


def target_of(classes, **kwargs):
    """Build another database with auto-generated function names."""
    img, expected = harness.build(classes, x64=True, name_functions=False, **kwargs)
    result = harness.quiet(harness.parse, img)
    return img, result


def stop_a_slot(img):
    """Point the second slot of the first vftable into code IDA did not analyse.

    That is the one way a method list can be short because of its *content*
    (not because of the 8192-slot cap): the walk stops there, and the count of
    slots is then not the count of the class.
    """
    vtable = min(img.expected["vftables"])
    slot = vtable + img.ptr_size
    img.img.write_uint(slot, img.text.start_ea + 0x800, img.ptr_size)
    img._define_offset(slot, img.text.start_ea + 0x800)


def share_a_slot(img):
    """Point the second slot of the first vftable at the first one's function.

    Two slots with one implementation is what a compiler emits (an inline method
    called twice, two names for one function, ICF in a release build), and a
    preview that counts it as two functions is a preview that lies (round 133).
    """
    vtable = min(img.expected["vftables"])
    first = img.read_uint(vtable, img.ptr_size)
    img.img.write_uint(vtable + img.ptr_size, first, img.ptr_size)
    img._define_offset(vtable + img.ptr_size, first)


def share_between_classes(img):
    """One function in two classes: ``Animal``'s first slot, ``Dog``'s first."""
    animal = min(img.expected["vftables"])
    dog = max(img.expected["vftables"])
    first = img.read_uint(animal, img.ptr_size)
    img.img.write_uint(dog, first, img.ptr_size)
    img._define_offset(dog, first)


class EndCheckRaises(object):
    """A run whose end checks all raise, around the ``parse`` that asks them.

    ``ida_bytes.is_struct`` is the question the end check asks about the slot
    after the last one; a build whose ``ida_bytes`` does not answer it (an older
    SDK, a damaged database) is a build where no list was checked.  The run
    records the slot and the exception per vftable, so the report, the tree and
    the note all say "may include slots that belong to the next structure".
    """

    def __enter__(self):
        import ida_bytes
        self.saved = ida_bytes.is_struct

        def boom(flags):
            raise ValueError("no structure information")
        ida_bytes.is_struct = boom
        return self

    def __exit__(self, *exception):
        import ida_bytes
        ida_bytes.is_struct = self.saved
        return False


def names_of(result):
    """``{class: [function name, ...]}`` of a parse result."""
    import ida_funcs
    return {col.name: [ida_funcs.get_func_name(ea) for ea in col.vfeas]
            for col in result.values()}


class TestTheNamesOfAFunction(unittest.TestCase):
    """``split_name()``: what part of a name is the class and what the method."""

    def setUp(self):
        import pyclassinformer.pci_port as pci_port
        self.port = pci_port

    def test_a_mangled_member(self):
        self.assertEqual(self.port.split_name("?speak@Dog@@UEAAXXZ"),
                         ("Dog", "speak", "member"))

    def test_a_nested_class(self):
        self.assertEqual(self.port.split_name("?speak@Inner@Outer@@UEAAXXZ"),
                         ("Outer::Inner", "speak", "member"))

    def test_a_constructor_and_a_destructor(self):
        self.assertEqual(self.port.split_name("??0Dog@@QEAA@XZ"), ("Dog", "Dog", "ctor"))
        self.assertEqual(self.port.split_name("??1Dog@@UEAA@XZ"), ("Dog", "Dog", "dtor"))

    def test_a_deleting_destructor(self):
        self.assertEqual(self.port.split_name("??_GDog@@UEAAPEAXI@Z"),
                         ("Dog", "Dog", "dtor"))

    def test_a_demangled_name(self):
        self.assertEqual(self.port.split_name("Dog::speak"), ("Dog", "speak", "member"))

    def test_a_demangled_prototype_is_still_read(self):
        """With "demangle in place" the name is a signature, not a name."""
        self.assertEqual(
            self.port.split_name("public: virtual void __cdecl Dog::speak(void)"),
            ("Dog", "speak", "member"))

    def test_a_demangled_class_with_a_space_in_its_arguments_is_whole(self):
        """The class is the last *word*, and a word may hold a space (r243).

        ``str.split()`` took the class of ``Box<std::pair<int, int> >::speak``
        for ``>``: the space the demangler writes after a comma is inside the
        template arguments, and the space in front of the class is a separator.
        Both are spaces and only the brackets tell them apart.
        """
        self.assertEqual(
            self.port.split_name("Box<std::pair<int, int> >::speak"),
            ("Box<std::pair<int, int> >", "speak", "member"))
        self.assertEqual(
            self.port.split_name("std::map<int, std::vector<char> >::speak"),
            ("std::map<int, std::vector<char> >", "speak", "member"))
        # ... and with a return type and a calling convention in front of it
        self.assertEqual(
            self.port.split_name("void __cdecl Box<std::pair<int, int> >::speak(void)"),
            ("Box<std::pair<int, int> >", "speak", "member"))

    def test_the_constructor_of_a_template_class_is_a_constructor(self):
        """The reason the port refuses it, not just the refusal (round 243).

        A space inside the arguments made the class ``>``, so the name was not
        its class's constructor and the port counted it as "not a name" -- two
        different facts: a constructor's name *is* the class name, and this tool
        composes no name of that shape.
        """
        klass = "Box<std::pair<int, int> >"
        self.assertEqual((klass, klass, "ctor"),
                         self.port.split_name("{}::{}".format(klass, klass)))
        self.assertEqual((klass, "~" + klass, "dtor"),
                         self.port.split_name("{}::~{}".format(klass, klass)))
        self.assertEqual(("", "ctor"), self.port.destination_name(
            klass, klass, "{}::{}".format(klass, klass)))

    def test_an_anonymous_namespace_is_a_name_with_a_space_in_it(self):
        """Itanium spells it ``(anonymous namespace)``, parentheses and all."""
        self.assertEqual(self.port.split_name("(anonymous namespace)::f"),
                         ("(anonymous namespace)", "f", "member"))

    def test_the_last_word_itself(self):
        last = self.port._last_word
        self.assertEqual("Dog", last("public: virtual void __cdecl Dog"))
        self.assertEqual("Box<int, int>", last("void __cdecl Box<int, int>"))
        self.assertEqual("(anonymous namespace)", last("(anonymous namespace)"))
        # a closer with nothing to close is not a bracket, and the space after
        # it still ends the word
        self.assertEqual("c", last("a < b > ) c"))

    def test_a_demangled_operator_keeps_its_own_name(self):
        """The name ends at the *parameter list*, not at the first ``(``.

        The short demangled form has no prototype and the long one has it --
        ``GN_SHORT``/``GN_LONG`` differ in that bit alone (name.hpp:360-361) --
        so the parameter list is at the end, and the call operator's own ``()``
        is part of its name (round 136).
        """
        self.assertEqual(self.port.split_name("Dog::operator()"),
                         ("Dog", "operator()", "member"))
        self.assertEqual(self.port.split_name("Dog::operator()(int)"),
                         ("Dog", "operator()", "member"))
        self.assertEqual(self.port.split_name("Dog::operator new(unsigned __int64)"),
                         ("Dog", "operator new", "member"))
        self.assertEqual(self.port.split_name("Dog::operator int(void)"),
                         ("Dog", "operator int", "member"))
        self.assertEqual(self.port.split_name("Dog::operator[](unsigned __int64)"),
                         ("Dog", "operator[]", "member"))
        self.assertEqual(self.port.split_name("Dog::operator=="),
                         ("Dog", "operator==", "member"))
        # the prototype and a postfix const go, the name stays
        self.assertEqual(self.port.split_name("Dog::speak(void) const"),
                         ("Dog", "speak", "member"))

    def test_an_auto_generated_name_has_no_class(self):
        for name in ("sub_140001000", "nullsub_3", "unknown_libname_7", "j_sub_401000"):
            self.assertEqual(self.port.split_name(name), ("", "", "other"), name)
            self.assertTrue(self.port.is_auto_name(name), name)

    def test_names_ida_set_are_not_auto_names(self):
        for name in ("?speak@Dog@@UEAAXXZ", "Dog::speak", "_purecall", "??_7Dog@@6B@"):
            self.assertFalse(self.port.is_auto_name(name), name)

    def test_a_vftable_symbol_is_not_a_method(self):
        self.assertEqual(self.port.split_name("??_7Dog@@6B@"), ("", "", "other"))

    def test_a_template_class_cannot_be_read_back(self):
        klass, _method, kind = self.port.split_name("?f@?$vector@H@@UEAAXXZ")
        self.assertEqual(klass, "")
        self.assertEqual(kind, "member")

    def test_a_function_that_is_not_a_member(self):
        """A plain function, a funclet thunk and an anonymous namespace.

        The class path of a mangled name is the part before ``@@``.  When there
        is none (``?f@@YAXXZ`` is a plain function) or it is a special name
        (``?0?`` in a funclet thunk, ``?A0x...`` in an anonymous namespace) the
        name is not a member of a class, and composing ``Cat::f`` from it would
        name a method the class does not have (round 143).
        """
        for name in ("?f@@YAXXZ", "?f@?A0x1234abcd@@YAXXZ",
                     "?dtor$0@?0???QEAAXZ@4HA", "?catch$0@?0???QEAAXZ@4HA"):
            self.assertEqual(self.port.split_name(name), ("", "", "other"), name)

    def test_a_special_class_path_is_not_rewritten(self):
        self.assertEqual(
            self.port.rewrite_mangled("?f@?A0x1234abcd@@YAXXZ", "?A0x1234abcd", "Cat"),
            "")

    def test_the_port_writes_no_name_for_such_a_slot(self):
        self.assertEqual(self.port.destination_name("", "Cat", "?f@@YAXXZ"),
                         ("", "not_a_name"))
        self.assertEqual(
            self.port.destination_name("?A0x1234abcd", "Cat",
                                       "?f@?A0x1234abcd@@YAXXZ"),
            ("", "not_a_name"))

    def test_a_template_method_is_still_a_method(self):
        """The class cannot be rebuilt; the method name is still a method."""
        self.assertEqual(self.port.split_name("?push_back@?$vector@H@@QEAAXAEBH@Z"),
                         ("", "push_back", "member"))
        self.assertEqual(
            self.port.destination_name("Dog", "Cat", "?push_back@?$vector@H@@QEAAXAEBH@Z"),
            ("Cat::push_back", ""))

    def test_empty_and_plain(self):
        self.assertEqual(self.port.split_name(""), ("", "", "other"))
        self.assertEqual(self.port.split_name("speak"), ("", "", "other"))

    def test_what_counts_as_a_name(self):
        self.assertTrue(self.port.looks_like_a_name("?speak@Dog@@UEAAXXZ"))
        self.assertTrue(self.port.looks_like_a_name("Dog::speak"))
        self.assertFalse(self.port.looks_like_a_name("Dog::speak(void)"))
        self.assertFalse(self.port.looks_like_a_name("public: void Dog::speak (int)"))
        self.assertFalse(self.port.looks_like_a_name(""))

    def test_a_character_that_cannot_be_printed_is_not_a_name(self):
        """A name pasted out of a list is not a name (round 145).

        ``looks_like_a_name()`` asked about a space, a tab and the parentheses
        of a demangled signature, and about nothing else.  A control character
        therefore passed as part of a name: ``"speak\\nsecond"`` was kept as it
        is -- without the ``Dog::`` this tool puts in front of a name it
        composes -- and was refused two steps later, by ``name_ida_can_keep()``,
        with the name printed raw across two lines of the Output window.
        Which characters a name may have is ``ida.cfg``'s list, asked through
        ``ida_name.is_ident()``; a character that cannot be printed is answered
        here, because it is not a character of a name at all.
        """
        for name in ("speak\nsecond", "speak\rsecond", "speak\x00second",
                     "speak\x0bsecond", "speak\x7fsecond", "speak\u00a0second"):
            self.assertFalse(self.port.looks_like_a_name(name), repr(name))
            self.assertEqual(self.port.destination_name("Dog", "Dog", name),
                             ("", "not_a_name"), repr(name))
        # a name a database can keep is still a name, and a *printable* one it
        # cannot keep still reaches the database's own answer
        self.assertTrue(self.port.looks_like_a_name("?speak@Dog@@UEAAXXZ"))
        self.assertTrue(self.port.looks_like_a_name("Dog::speak"))
        self.assertEqual(self.port.destination_name("Dog", "Dog", "speak#1"),
                         ("speak#1", ""))
        self.assertEqual(self.port.destination_name("Dog", "Dog", "speak second"),
                         ("", "not_a_name"))

    def test_a_pure_call_stub_is_recognized(self):
        self.assertTrue(self.port.is_purecall_name("_purecall"))
        self.assertFalse(self.port.is_purecall_name("Dog::speak"))


class TestTheDestinationName(unittest.TestCase):
    """``destination_name()``: the name to write into *this* database."""

    def setUp(self):
        import pyclassinformer.pci_port as pci_port
        self.port = pci_port

    def test_the_same_class_keeps_the_mangled_name(self):
        self.assertEqual(self.port.destination_name("Dog", "Dog", "?speak@Dog@@UEAAXXZ"),
                         ("?speak@Dog@@UEAAXXZ", ""))

    def test_the_same_class_keeps_a_demangled_name(self):
        self.assertEqual(self.port.destination_name("Dog", "Dog", "Dog::speak"),
                         ("Dog::speak", ""))

    def test_the_same_class_keeps_a_name_without_a_class(self):
        """A slot a PDB named without a class (a thunk, a helper) keeps it."""
        self.assertEqual(self.port.destination_name("Dog", "Dog", "speak"),
                         ("speak", ""))

    def test_a_signature_is_reduced_to_a_name(self):
        self.assertEqual(
            self.port.destination_name("Dog", "Dog",
                                      "public: virtual void __cdecl Dog::speak(void)"),
            ("Dog::speak", ""))

    def test_another_class_puts_the_method_under_its_own_name(self):
        """A sub-class the port file does not know: the base's method name."""
        self.assertEqual(self.port.destination_name("Dog", "Puppy", "Dog::speak"),
                         ("Puppy::speak", ""))

    def test_a_mangled_name_is_rewritten_to_this_class(self):
        """A PDB name carries the class *and* the signature: only the class moves."""
        self.assertEqual(self.port.destination_name("Dog", "Puppy", "?speak@Dog@@UEAAXXZ"),
                         ("?speak@Puppy@@UEAAXXZ", ""))
        # the signature comes along untouched (a method that returns a pointer)
        self.assertEqual(
            self.port.destination_name("Dog", "Puppy", "?fetch@Dog@@UEAAPEAUDog@@XZ"),
            ("?fetch@Puppy@@UEAAPEAUDog@@XZ", ""))

    def test_a_nested_class_is_rewritten_in_both_directions(self):
        self.assertEqual(
            self.port.destination_name("Outer::Inner", "Puppy",
                                       "?speak@Inner@Outer@@UEAAXXZ"),
            ("?speak@Puppy@@UEAAXXZ", ""))
        self.assertEqual(
            self.port.destination_name("Dog", "Outer::Puppy",
                                       "?speak@Dog@@UEAAXXZ"),
            ("?speak@Puppy@Outer@@UEAAXXZ", ""))

    def test_a_mangled_name_of_another_class_is_not_rewritten(self):
        """The name in the port file says which class it belongs to."""
        self.assertEqual(
            self.port.destination_name("Dog", "Puppy", "?speak@Cat@@UEAAXXZ"),
            ("Puppy::speak", ""))

    def test_a_name_that_cannot_become_a_name_is_refused(self):
        """``Puppy::<lambda_1>`` is not a name: IDA would write ``Puppy::_lambda_1_``."""
        self.assertEqual(
            self.port.destination_name("Dog", "Puppy", "?<lambda_invoker_cdecl_1>@Dog@@UEAAXXZ"),
            ("", "not_a_name"))
        self.assertEqual(self.port.destination_name("Dog", "Puppy", "Dog::operator="),
                         ("", "not_a_name"))
        # `Puppy::operator` is not the call operator and `Puppy::new` is not
        # `operator new`: both name nothing, so neither is written (round 136)
        self.assertEqual(self.port.destination_name("Dog", "Puppy", "Dog::operator()"),
                         ("", "not_a_name"))
        self.assertEqual(
            self.port.destination_name("Dog", "Puppy", "Dog::operator new(unsigned __int64)"),
            ("", "not_a_name"))
        # a plain method of the same shape is still put under the class
        self.assertEqual(self.port.destination_name("Dog", "Puppy", "Dog::speak(void)"),
                         ("Puppy::speak", ""))
        # a template method: the mangled class is the template's, so no rewrite,
        # and "$Vector" is not the method's name
        self.assertEqual(self.port.destination_name("Dog", "Puppy", "?$Vector@H@@QEAAXXZ"),
                         ("", "not_a_name"))

    def test_a_class_that_is_not_a_name_is_refused_too(self):
        """``Outer::<lambda>`` has no head, so it can stand in front of nothing."""
        self.assertEqual(self.port.destination_name("Dog", "Outer::<lambda>",
                                                    "?speak@Dog@@UEAAXXZ"),
                         ("", "not_a_name"))
        self.assertEqual(self.port.destination_name("Dog", "Outer::<lambda>",
                                                    "Dog::speak"),
                         ("", "not_a_name"))
        self.assertTrue(self.port.can_be_a_class("Dog"))
        self.assertTrue(self.port.can_be_a_class("Outer::Inner"))
        self.assertFalse(self.port.can_be_a_class(""))
        # a template *is* a class the classifier names (`Box<int>::get`, round
        # 236), so a port file of that database has to be able to say it back;
        # what it may not do is write it into a *mangled* name (round 238)
        self.assertTrue(self.port.can_be_a_class("Vector<int>"))
        self.assertFalse(self.port.can_be_mangled_class("Vector<int>"))
        self.assertTrue(self.port.can_be_mangled_class("Outer::Inner"))

    def test_the_name_of_a_template_class_is_composed(self):
        """``Vector<int>::speak`` is a name the classifier writes itself."""
        self.assertEqual(
            self.port.destination_name("Dog", "Vector<int>", "Dog::speak"),
            ("Vector<int>::speak", ""))
        self.assertEqual(
            self.port.destination_name("Dog", "std::vector<int>", "Dog::size(void)"),
            ("std::vector<int>::size", ""))

    def test_a_template_of_a_template_is_a_class_too(self):
        """The spelling a demangler writes for a pair: ``> >`` and all."""
        self.assertTrue(self.port.can_be_a_class("Box<std::pair<int, int> >"))

    def test_a_name_that_is_no_template_is_not_a_class(self):
        for text in ("Vector<>", "Vector<int", "Vector<int>>", "Vec tor<int>",
                     "1Vector", "<int>", "Vector<int>::", ""):
            self.assertFalse(self.port.can_be_a_class(text), text)

    def test_the_database_still_has_the_last_word_on_a_template(self):
        """The rule here is syntax; `plan()` asks ``is_ident()`` before it writes."""
        self.assertEqual(
            self.port.destination_name("Dog", "Box< int >", "Dog::speak"),
            ("Box< int >::speak", ""),
            "a composed name is the tool's; whether the database keeps it is the "
            "plan's")
        self.assertFalse(self.port.name_ida_can_keep("Box< int >::speak"))

    def test_a_demangled_constructor_is_a_constructor(self):
        """``Dog::Dog`` and ``Dog::~Dog`` are not methods that can be renamed."""
        self.assertEqual(self.port.split_name("Dog::Dog"), ("Dog", "Dog", "ctor"))
        self.assertEqual(self.port.split_name("Dog::Dog(void)"), ("Dog", "Dog", "ctor"))
        self.assertEqual(self.port.split_name("Dog::~Dog"), ("Dog", "~Dog", "dtor"))
        self.assertEqual(self.port.split_name("Outer::Inner::Inner"),
                         ("Outer::Inner", "Inner", "ctor"))
        # a method that merely ends with the class name is still a method
        self.assertEqual(self.port.split_name("Dog::speak"),
                         ("Dog", "speak", "member"))
        self.assertEqual(self.port.split_name("Dog::MyDog"),
                         ("Dog", "MyDog", "member"))
        self.assertEqual(self.port.destination_name("Dog", "Puppy", "Dog::Dog"),
                         ("", "ctor"))
        self.assertEqual(self.port.destination_name("Dog", "Puppy", "Dog::~Dog"),
                         ("", "ctor"))
        # ... and the same class keeps its own
        self.assertEqual(self.port.destination_name("Dog", "Dog", "Dog::Dog"),
                         ("Dog::Dog", ""))

    def test_a_mangled_name_without_a_signature_is_not_rewritten(self):
        """``?speak`` is not the member form: the rewrite says so, not a guess."""
        self.assertEqual(self.port.rewrite_mangled("?speak", "Dog", "Puppy"), "")
        self.assertEqual(self.port.rewrite_mangled("?speak@Dog@@UEAAXXZ", "Dog", "Puppy"),
                         "?speak@Puppy@@UEAAXXZ")

    def test_a_plain_name_is_composed_without_a_doubt(self):
        self.assertEqual(self.port.destination_name("Dog", "Puppy", "Dog::speak(int)"),
                         ("Puppy::speak", ""))
        self.assertTrue(self.port.is_identifier("speak"))
        self.assertTrue(self.port.is_identifier("speak_2"))
        self.assertFalse(self.port.is_identifier("2speak"))
        self.assertFalse(self.port.is_identifier("<lambda_1>"))
        self.assertFalse(self.port.is_identifier(""))
        # ASCII, not `str.isalnum()`: what IDA takes is a list in ida.cfg
        self.assertFalse(self.port.is_identifier("\u540d\u524d"))
        self.assertFalse(self.port.destination_name("Dog", "Dog\u540d",
                                                    "Dog::speak")[0])

    def test_a_constructor_of_another_class_has_no_name(self):
        self.assertEqual(self.port.destination_name("Dog", "Puppy", "??0Dog@@QEAA@XZ"),
                         ("", "ctor"))
        self.assertEqual(self.port.destination_name("Dog", "Puppy", "??_GDog@@UEAAPEAXI@Z"),
                         ("", "ctor"))

    def test_an_auto_name_is_not_knowledge(self):
        self.assertEqual(self.port.destination_name("Dog", "Dog", "sub_140001000"),
                         ("", "no_name"))
        self.assertEqual(self.port.destination_name("Dog", "Dog", ""), ("", "no_name"))

    def test_a_pure_slot_belongs_to_no_class(self):
        self.assertEqual(self.port.destination_name("Dog", "Dog", "_purecall"),
                         ("", "pure"))
        self.assertEqual(self.port.destination_name("Dog", "Dog", "?speak@Dog@@UEAAXXZ",
                                                    pure=True), ("", "pure"))

    def test_a_name_the_parser_cannot_read_gives_nothing(self):
        """The file has a name, this tool cannot read it: not a missing name."""
        self.assertEqual(self.port.destination_name("Dog", "Puppy", "??_7Dog@@6B@"),
                         ("", "not_a_name"))
        self.assertEqual(self.port.destination_name("Dog", "Puppy", "??4Dog@@QEAAAEAV0@AEBV0@@Z"),
                         ("", "not_a_name"))
        self.assertEqual(self.port.destination_name("Dog", "Puppy", "speak"),
                         ("", "not_a_name"))


class TestTheBaseNamesOfAColumn(unittest.TestCase):
    """The base classes of a vftable: the array first, the type second.

    ``col.bases`` is the base class array of the hierarchy descriptor; a
    vftable whose array cannot be read (a symbol named it, the descriptor is
    damaged) still has a hierarchy when a PDB brought the type in, and
    ``base_names()`` then answers the type's bases.  Both halves were
    unexecuted when round 157 walked the suite.
    """

    def test_the_array_is_read_in_its_own_order_without_repetition(self):
        import pyclassinformer.pci_port as pci_port

        class Col(object):
            bases = [type("BCD", (object,), {"name": name})()
                     for name in ("Derived", "Base1", "Base1", "Base2")]

        self.assertEqual(pci_port.base_names(Col()), ["Derived", "Base1", "Base2"])

    def test_an_array_that_raises_falls_back_to_the_type(self):
        import pyclassinformer.pci_port as pci_port

        class NoArray(object):
            name = "Dog"
            type_bases = ("Animal", "NS::Base")

            @property
            def bases(self):
                raise OSError("no array")

        self.assertEqual(pci_port.base_names(NoArray()), ["Animal", "NS::Base"])

    def test_a_column_with_neither_has_no_base_classes(self):
        import pyclassinformer.pci_port as pci_port

        class Bare(object):
            name = "Dog"

        self.assertEqual(pci_port.base_names(Bare()), [])


class TestThePortFile(unittest.TestCase):
    """What one database writes down about itself."""

    def setUp(self):
        self.img, self.result, self.document = port_of()

    def test_every_vftable_is_in_it(self):
        addresses = [row["vftable"] for row in self.document["vftables"]]
        self.assertEqual(addresses, sorted(self.result))
        self.assertEqual(len(addresses), len(self.result))

    def test_the_class_and_its_slots(self):
        rows = {row["class"]: row for row in self.document["vftables"]}
        self.assertEqual(sorted(rows), ["Animal", "Dog"])
        self.assertEqual(rows["Animal"]["slots"], 2)
        self.assertEqual(rows["Dog"]["slots"], 2)
        self.assertEqual(rows["Dog"]["bases"], ["Dog", "Animal"])
        self.assertEqual(rows["Dog"]["offset"], 0)
        self.assertTrue(rows["Dog"]["complete"])
        self.assertIsNone(rows["Dog"]["walk_stopped_at"])

    def test_the_mangled_name_of_the_type_descriptor_is_in_it(self):
        """The one name of a class that two databases of one binary share."""
        import pyclassinformer.pci_port as pci_port
        rows = {row["class"]: row for row in self.document["vftables"]}
        self.assertEqual(rows["Dog"]["mangled"], ".?AVDog@@")
        self.assertEqual(pci_port._mangled_name(self.result[[
            ea for ea in self.result
            if self.result[ea].name == "Dog"][0]]), ".?AVDog@@")

    def test_the_names_are_the_names_of_the_database(self):
        rows = {row["class"]: row for row in self.document["vftables"]}
        self.assertEqual([slot["name"] for slot in rows["Dog"]["methods"]],
                         ["Dog::speak", "Dog::fetch"])
        self.assertEqual([slot["method"] for slot in rows["Dog"]["methods"]],
                         ["speak", "fetch"])
        self.assertEqual([slot["pure"] for slot in rows["Dog"]["methods"]],
                         [False, False])

    def test_a_library_class_is_marked(self):
        for col in self.result.values():
            col.libflag = col.LIBLIB if col.name == "Dog" else col.LIBNOTLIB
        import pyclassinformer.pci_port as pci_port
        rows = {row["class"]: row for row in pci_port.collect(self.result)["vftables"]}
        self.assertTrue(rows["Dog"]["library"])
        self.assertFalse(rows["Animal"]["library"])

    def test_the_header_names_the_database(self):
        import pyclassinformer.pci_report as pci_report
        self.assertEqual(self.document["format"], "pyclassinformer-port")
        self.assertEqual(self.document["format_version"], 1)
        self.assertEqual(self.document["input_file"], pci_report.input_file_name())
        self.assertEqual(self.document["architecture"], "x64")
        self.assertEqual(self.document["imagebase"], pci_report.imagebase())
        self.assertTrue(self.document["input_file"])

    def test_a_short_method_list_is_not_complete(self):
        """A list that stopped at a slot IDA has not made code is not a count."""
        img, expected = harness.build(harness.SI_CLASSES, x64=True,
                                      extra_setup=stop_a_slot)
        result = harness.quiet(harness.parse, img)
        import pyclassinformer.pci_port as pci_port
        document = pci_port.collect(result)
        vtable = min(expected["vftables"])
        row = [entry for entry in document["vftables"]
               if entry["vftable"] == vtable][0]
        self.assertFalse(row["complete"])
        self.assertEqual(row["walk_stopped_at"], vtable + img.ptr_size)
        self.assertEqual(row["slots"], 1)
        # a complete list says so and has no address to report
        complete = [entry for entry in document["vftables"]
                    if entry["vftable"] != vtable][0]
        self.assertTrue(complete["complete"])
        self.assertIsNone(complete["walk_stopped_at"])

    def test_the_documented_example_is_what_is_written(self):
        """The JSON of the README is the schema: the keys must be the same."""
        import re
        import pyclassinformer.pci_port as pci_port
        path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                            "README.md")
        with open(path, "r", encoding="utf-8") as handle:
            readme = handle.read()
        section = readme.split("**The port file**", 1)[1]
        text = re.search(r"```json\n(.*?)```", section, re.S).group(1)
        example = json.loads(text)
        document = json.loads(pci_port.build_document(self.result))
        self.assertEqual(sorted(example), sorted(document))
        self.assertEqual(sorted(example["vftables"][0]),
                         sorted(document["vftables"][0]))
        self.assertEqual(sorted(example["vftables"][0]["methods"][0]),
                         sorted(document["vftables"][0]["methods"][0]))

    def test_the_json_is_the_document(self):
        import pyclassinformer.pci_port as pci_port
        text = pci_port.build_document(self.result)
        self.assertEqual(json.loads(text), self.document)

    def test_a_written_file_reads_back(self):
        import pyclassinformer.pci_port as pci_port
        tmpdir = tempfile.mkdtemp(prefix="pci_port_")
        try:
            path = os.path.join(tmpdir, "port.json")
            self.assertEqual(pci_port.write_document(self.result, path), path)
            self.assertEqual(pci_port.read_document(path), self.document)
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_a_report_is_read_as_a_source(self):
        """A report is not a port file, but its names are the same names (round 78)."""
        import pyclassinformer.pci_port as pci_port
        import pyclassinformer.pci_report as pci_report
        tmpdir = tempfile.mkdtemp(prefix="pci_port_")
        try:
            path = os.path.join(tmpdir, "report.json")
            pci_report.write(path, self.result, "json")
            document, out = harness.capture_stdout(pci_port.read_document, path)
            self.assertIn("is a report of this plugin, not a port file", out)
            self.assertIn("does not carry is a comment of the analyst's", out)
            # the rule of a whole method list is the port file's rule too
            # (round 272), and the sentence says so at the moment of reading
            self.assertIn("which is the rule the port file's lists follow",
                          out)
            self.assertNotIn("[PyClassInformer] Warning:", out)
            self.assertEqual(document["converted_from"], "report")
            self.assertEqual(document["format"], pci_port.KIND)
            self.assertEqual(pci_port.document_problem(document), "")
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_garbage_is_refused(self):
        import pyclassinformer.pci_port as pci_port
        tmpdir = tempfile.mkdtemp(prefix="pci_port_")
        try:
            path = os.path.join(tmpdir, "port.json")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write("{not json")
            _, out = harness.capture_stdout(pci_port.read_document, path)
            self.assertIn("could not be read as a port file", out)
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_the_document_check_says_what_is_wrong(self):
        import pyclassinformer.pci_port as pci_port
        broken = dict(self.document)
        broken["format"] = "something else"
        self.assertIn("not a PyClassInformer port file",
                      pci_port.document_problem(broken))

        # the smallest file of a newer format is already refused (99 would not
        # catch a check that is one version too lenient)
        for version in (pci_port.FORMAT_VERSION + 1, 99):
            newer = dict(self.document)
            newer["format_version"] = version
            self.assertIn("newer version", pci_port.document_problem(newer))
        older = dict(self.document)
        older["format_version"] = pci_port.FORMAT_VERSION
        self.assertEqual(pci_port.document_problem(older), "")

        no_rows = dict(self.document)
        no_rows["vftables"] = "not a list"
        self.assertIn("no list of vftables", pci_port.document_problem(no_rows))

        wrong_slots = json.loads(json.dumps(self.document))
        wrong_slots["vftables"][0]["slots"] = 99
        self.assertIn("says 99 slots and carries 2",
                      pci_port.document_problem(wrong_slots))
        wrong_slots["vftables"][0]["slots"] = 1
        self.assertIn("says 1 slot and carries 2",
                      pci_port.document_problem(wrong_slots))

        no_name = json.loads(json.dumps(self.document))
        no_name["vftables"][0]["methods"][0].pop("name")
        self.assertIn("slot without a name", pci_port.document_problem(no_name))

        self.assertEqual(pci_port.document_problem(self.document), "")

    def test_nothing_to_export(self):
        """A database with no RTTI has no names to save (and says so)."""
        import pyclassinformer.pci_port as pci_port
        harness.build([], x64=True)
        _, out = harness.capture_stdout(pci_port.save_port)
        self.assertIn("Parsing the RTTI of this database first", out)
        self.assertIn("[PyClassInformer] Nothing to export: no RTTI data.", out)

    def test_saving_asks_for_a_path(self):
        import ida_kernwin
        import pyclassinformer.pci_port as pci_port
        tmpdir = tempfile.mkdtemp(prefix="pci_port_")
        saved = ida_kernwin.ask_file
        try:
            path = os.path.join(tmpdir, "saved.json")
            ida_kernwin.ask_file = lambda *args: path
            returned, out = harness.capture_stdout(pci_port.save_port, self.result)
            self.assertEqual(returned, path)
            self.assertTrue(os.path.isfile(path))
            self.assertIn("Names of 2 vftables saved to", out)
            # ... and a canceled dialog writes nothing
            ida_kernwin.ask_file = lambda *args: None
            self.assertIsNone(harness.quiet(pci_port.save_port, self.result))
        finally:
            ida_kernwin.ask_file = saved
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_a_file_dialog_that_cannot_open_is_a_sentence(self):
        """The dialog is the first thing an entry does; it can fail too."""
        import ida_kernwin
        import pyclassinformer.pci_port as pci_port
        def boom(*args, **kwargs):
            raise RuntimeError("no window")
        saved = ida_kernwin.ask_file
        ida_kernwin.ask_file = boom
        try:
            returned, out = harness.capture_stdout(pci_port.save_port, self.result)
            read, read_out = harness.capture_stdout(pci_port.import_port,
                                                    None, self.result)
        finally:
            ida_kernwin.ask_file = saved
        self.assertIsNone(returned)
        self.assertIsNone(read)
        for text in (out, read_out):
            self.assertIn("[PyClassInformer] Warning: the file dialog could not "
                          "be opened (RuntimeError: no window); nothing was done.",
                          text)

    def test_a_comment_the_save_cannot_read_is_a_line(self):
        """A comment that cannot be read does not travel -- and the save says so.

        The *reading* half of the tool has said this since round 98; the save
        side ended in a traceback until round 99.
        """
        import ida_funcs
        import pyclassinformer.pci_port as pci_port
        def boom(*args, **kwargs):
            raise RuntimeError("no comments")
        saved = ida_funcs.get_func_cmt_ea
        ida_funcs.get_func_cmt_ea = boom
        try:
            path = os.path.join(tempfile.mkdtemp(prefix="pci_port_"), "port.json")
            returned, out = harness.capture_stdout(pci_port.save_port,
                                                   self.result, path)
            with open(path, encoding="utf-8") as handle:
                written = json.load(handle)
            # the same collector without a dict of its own: one line per kind,
            # not one per slot (the dict is made in collect(), round 99)
            _, collected = harness.capture_stdout(pci_port.collect, self.result)
        finally:
            ida_funcs.get_func_cmt_ea = saved
        self.assertEqual(returned, path)
        # four slots in this database, and each asks for its plain and its
        # repeatable comment: nothing travels, and the file says so by being
        # empty there
        self.assertEqual([slot["comment"] for row in written["vftables"]
                          for slot in row["methods"]], [""] * 4)
        self.assertIn("the comment at 0x", out)
        self.assertIn("could not be read (RuntimeError: no comments), so it does "
                      "not travel.", out)
        import pyclassinformer.msvc_rtti as msvc_rtti
        slots = sum(len(row["methods"]) for row in written["vftables"])
        self.assertIn("{} dropped from the file".format(
            msvc_rtti.plural(2 * slots, "comment")), out)
        # ... and the sentence about the first one appears once for the whole
        # run, not once per slot: a collector without a dict of its own would
        # print eight of them (the dict is made in collect(), round 99).  The
        # summary line quotes the sentence, so count the tail of it.
        self.assertEqual(out.count("so it does not travel"), 1)
        self.assertEqual(collected.count("so it does not travel"), 1)

    def test_the_save_reads_the_comments_once(self):
        """The document the save prints about and the one it writes are one.

        ``write_document()`` used to collect the document a second time, so
        every comment was read twice -- and a warning could name a different
        set of slots than the file the line above said it wrote (round 99).
        """
        import ida_funcs
        import pyclassinformer.pci_port as pci_port
        calls = []
        saved = ida_funcs.get_func_cmt_ea
        def remember(ea, repeatable):
            calls.append((ea, repeatable))
            return saved(ea, repeatable)
        ida_funcs.get_func_cmt_ea = remember
        try:
            path = os.path.join(tempfile.mkdtemp(prefix="pci_port_"), "port.json")
            harness.capture_stdout(pci_port.save_port, self.result, path)
        finally:
            ida_funcs.get_func_cmt_ea = saved
        slots = sum(len(col.vfeas) for col in self.result.values())
        self.assertEqual(len(calls), 2 * slots)

    def test_the_vftable_comment_that_cannot_be_read_is_a_line(self):
        import pyclassinformer.pci_port as pci_port
        def boom(*args, **kwargs):
            raise RuntimeError("no vftable comment")
        saved = pci_port.ida_bytes.get_cmt
        pci_port.ida_bytes.get_cmt = boom
        try:
            path = os.path.join(tempfile.mkdtemp(prefix="pci_port_"), "port.json")
            returned, out = harness.capture_stdout(pci_port.save_port,
                                                   self.result, path)
        finally:
            pci_port.ida_bytes.get_cmt = saved
        self.assertEqual(returned, path)
        self.assertIn("the vftable comment at 0x", out)
        self.assertIn("could not be read (RuntimeError: no vftable comment), so "
                      "it does not travel.", out)

    def test_a_file_that_cannot_be_written_is_a_warning(self):
        import pyclassinformer.pci_port as pci_port
        _, out = harness.capture_stdout(pci_port.save_port, self.result,
                                        os.path.join("no", "such", "dir", "port.json"))
        self.assertIn("Failed to write the port file", out)



class TestTheCountersOfARecordAreOptional(unittest.TestCase):
    """`vftable_record()` and `_method_comment()` default `counters` to `None`.

    Both say a caller that does not care about the losses may pass nothing, and
    nothing had ever passed nothing: the three ``counters = {}`` lines of
    `pci_port.py` were among the statements §12 of `docs/inventory.md` lists as
    executed by no run (round 219).
    """

    def setUp(self):
        self.img, self.result, _document = port_of()
        import pyclassinformer.pci_port as pci_port
        self.port = pci_port

    def test_a_record_written_without_a_counter_dict(self):
        vtable = sorted(self.result)[0]
        row = self.port.vftable_record(self.result[vtable], vtable)
        self.assertEqual(row["vftable"], vtable)
        self.assertTrue(row["methods"])

    def test_a_method_comment_read_without_a_counter_dict(self):
        vtable = sorted(self.result)[0]
        vfea = self.result[vtable].vfeas[0]
        self.assertEqual("", self.port._method_comment(vfea, False))

    def test_a_comment_read_without_a_counter_dict(self):
        self.assertEqual("", self.port._read_comment(
            lambda ea, repeatable: "", 0x1000, False, None, "a comment"))


class TestTheSampleInTheReadme(unittest.TestCase):
    """The report the README shows is the report this code writes.

    The sample is a user's first reading of the format: thirteen keys at the
    top, thirty in a vftable, and the four values a reader can check against
    the plugin (`tool`, `format_version`, `plugin_version`, and the timestamp
    the export stamps).  Nothing compared any of it with `build_json()` --
    round 200 found the sample's `generated` missing the `Z` the writer's
    format string puts there, which is the smallest form of the defect: the
    document showed a timestamp shape this code never writes.
    """

    def setUp(self):
        import pyclassinformer.pci_port as pci_port
        import pyclassinformer.pci_report as pci_report
        self.port = pci_port
        self.report = pci_report
        with open(os.path.join(os.path.dirname(os.path.dirname(
                os.path.abspath(__file__))), "README.md"), encoding="utf-8") as handle:
            self.readme = handle.read()

    def sample(self):
        """The README's JSON report, as the dict a reader sees."""
        import re
        blocks = re.findall(r"```json\n(.*?)```", self.readme, re.S)
        for block in blocks:
            if '"format_version"' in block:
                return json.loads(block)
        self.fail("the README no longer shows a report")

    def real(self):
        """The report `build_json()` writes for the corpus the tests use."""
        img, _expected = harness.build(harness.SI_CLASSES, x64=True)
        result = harness.quiet(harness.parse, img)
        return json.loads(self.report.build_json(result))

    def test_the_sample_has_the_keys_the_writer_writes(self):
        real, sample = self.real(), self.sample()
        self.assertEqual(sorted(real), sorted(sample),
                         "the README's report has another set of keys")
        self.assertEqual(sorted(real["vftables"][0]),
                         sorted(sample["vftables"][0]),
                         "the README's vftable has another set of keys")

    def port_sample(self):
        """The README's JSON port file, as the dict a reader sees."""
        import re
        blocks = re.findall(r"```json\n(.*?)```", self.readme, re.S)
        for block in blocks:
            if "pyclassinformer-port" in block:
                return json.loads(block)
        self.fail("the README no longer shows a port file")

    def test_the_port_sample_has_the_keys_the_writer_writes(self):
        """The other document the README shows, row and method included.

        The port file is what a user reads after a run and what the *next*
        database is built from, so a key this code writes and the sample does
        not (or the other way round) is a reader being told the wrong format
        (round 200).
        """
        img, _expected = harness.build(harness.SI_CLASSES, x64=True)
        result = harness.quiet(harness.parse, img)
        written = self.port.collect(result)
        sample = self.port_sample()
        self.assertEqual(sorted(written), sorted(sample))
        self.assertEqual(sorted(written["vftables"][0]),
                         sorted(sample["vftables"][0]))
        self.assertEqual(sorted(written["vftables"][0]["methods"][0]),
                         sorted(sample["vftables"][0]["methods"][0]))
        self.assertEqual(self.port.KIND, sample["format"])
        self.assertEqual(self.port.FORMAT_VERSION, sample["format_version"])
        self.assertEqual(self.report.PLUGIN_VERSION, sample["plugin_version"])

    def test_the_sample_names_the_tool_and_the_two_versions_the_modules_do(self):
        real, sample = self.real(), self.sample()
        self.assertEqual(real["tool"], sample["tool"])
        self.assertEqual(self.report.FORMAT_VERSION, sample["format_version"])
        self.assertEqual(self.report.PLUGIN_VERSION, sample["plugin_version"])

    def test_the_sample_timestamp_is_the_shape_the_writer_stamps(self):
        """A document may not show a date this code cannot produce."""
        import datetime
        import re
        with open(os.path.join(os.path.dirname(os.path.dirname(
                os.path.abspath(__file__))), "pyclassinformer", "pci_report.py"),
                encoding="utf-8") as handle:
            source = handle.read()
        format_string = re.search(r'time\.strftime\("([^"]+)"', source).group(1)
        stamp = self.sample()["generated"]
        self.assertEqual(stamp,
                         datetime.datetime.strptime(stamp, format_string).strftime(
                             format_string),
                         "the README's timestamp is not what {} writes".format(
                             format_string))
        # and the report's own stamp is the same shape, so the sample and the
        # writer cannot disagree about the format even as the dates differ
        written = self.real()["generated"]
        self.assertEqual(written,
                         datetime.datetime.strptime(written, format_string).strftime(
                             format_string))


class TestAReportAsTheSource(unittest.TestCase):
    """A report is not a port file, but it carries the same names (round 78).

    The database that had the names may be gone, and the report it exported is
    then the only file there is.  What a report cannot carry is said before the
    plan: no comment of the analyst's, and a method list is only complete when
    neither the walk nor the end check stopped.
    """

    def setUp(self):
        import pyclassinformer.pci_port as pci_port
        import pyclassinformer.pci_report as pci_report
        self.port = pci_port
        self.report = pci_report

    def report_of(self, classes=None, **kwargs):
        """``(result, report as JSON)`` of a database that has the names."""
        img, _expected = harness.build(classes or harness.SI_CLASSES, x64=True, **kwargs)
        result = harness.quiet(harness.parse, img)
        return result, json.loads(self.report.build_json(result))

    def document_of(self, classes=None, **kwargs):
        _result, report = self.report_of(classes, **kwargs)
        document, why_not = self.port.document_from_report(report)
        self.assertEqual(why_not, "")
        return document

    def test_the_tool_name_the_reader_wants_is_the_one_the_writer_writes(self):
        """One string, two modules: the reader refuses what the writer wrote.

        ``pci_report.build_json()`` writes ``"tool": "PyClassInformer"`` and
        ``pci_port.document_from_report()`` refuses anything else
        (``REPORT_TOOL``).  The conversion tests would fail if either changed,
        but only as "the report was refused" -- this says which two spellings
        are the same promise (round 196).
        """
        _result, report = self.report_of()
        self.assertEqual(self.port.REPORT_TOOL, report["tool"])

    def test_a_converted_file_carries_the_signature(self):
        """The signature is read off the name, so a report has it too (round 122).

        Until this round only the save path wrote it: the same names converted
        from a JSON report carried none, so importing a report could not tell a
        moved overload from the method a slot holds -- two ways of making a
        document and only one of them able to answer the question.
        """
        _result, report = self.report_of()
        row = [r for r in report["vftables"] if r["class"] == "Dog"][0]
        row["methods"][0]["name"] = "?speak@Dog@@UEAAXXZ"
        document, why_not = self.port.document_from_report(report)
        self.assertEqual(why_not, "")
        dog = [entry for entry in document["vftables"]
               if entry["class"] == "Dog"][0]
        self.assertEqual(dog["methods"][0]["signature"], "@UEAAXXZ")
        self.assertEqual(dog["methods"][0]["method"], "speak")
        # the other slot was not mangled, and an empty signature says so
        self.assertEqual(dog["methods"][1]["signature"], "")

    def test_a_converted_file_says_a_slot_holds_another_method(self):
        """The two ways of making a document now give the same answer."""
        import ida_name
        _result, report = self.report_of()
        row = [r for r in report["vftables"] if r["class"] == "Dog"][0]
        row["methods"][0]["name"] = "?speak@Dog@@UEAAXXZ"
        document, why_not = self.port.document_from_report(report)
        self.assertEqual(why_not, "")
        img, result = target_of(harness.SI_CLASSES)
        dog = [col for col in result.values() if col.name == "Dog"][0]
        ida_name.set_name(dog.vfeas[0], "?speak@Dog@@UEAAXH@Z",
                          ida_name.SN_FORCE | ida_name.SN_NOCHECK)
        answer = self.port.plan(document, result)
        self.assertEqual(1, answer["other_signature"])
        counters, out = harness.capture_stdout(
            self.port.apply_document, document, result)
        self.assertEqual(counters["other_signature"], 1)
        self.assertIn("holds a method with the signature @UEAAXH@Z here and "
                      "@UEAAXXZ in the port file", out)

    def test_plan_is_not_fooled_by_a_damaged_file(self):
        """``plan()`` alone: a signature that is not text is "cannot tell".

        ``apply_document()`` puts ``document_problem()`` in front of this, but
        the preview may be called by a tool that does not -- and a comparison
        with a number would say "another method" about a damaged file.
        """
        import ida_name
        document = self.document_of()
        dog_row = [row for row in document["vftables"] if row["class"] == "Dog"][0]
        dog_row["methods"][0]["name"] = "?speak@Dog@@UEAAXXZ"
        dog_row["methods"][0]["signature"] = 5
        img, result = target_of(harness.SI_CLASSES)
        dog = [col for col in result.values() if col.name == "Dog"][0]
        ida_name.set_name(dog.vfeas[0], "?speak@Dog@@UEAAXH@Z",
                          ida_name.SN_FORCE | ida_name.SN_NOCHECK)
        answer = self.port.plan(document, result)
        self.assertEqual(0, answer["other_signature"])

    def test_a_signature_that_is_not_text_is_refused(self):
        """A damaged file is refused by name, like every other field."""
        document = self.document_of()
        document["vftables"][0]["methods"][0]["signature"] = 5
        self.assertIn("has a slot whose signature is not text",
                      self.port.document_problem(document))

    def test_a_key_from_a_later_version_is_ignored(self):
        """The format is open in both directions (round 122).

        A key this version does not know is not damage: a file written after
        this round -- with another field in it -- still imports, and a file
        written *by* this round is read by the version before it, because that
        one ignores ``signature``.  Refusing unknown keys would make every
        addition a new ``format_version``.
        """
        document = self.document_of()
        document["future_key"] = 1
        document["vftables"][0]["future_key"] = {"a": 1}
        document["vftables"][0]["methods"][0]["signature_from_the_future"] = "@UEAAXXZ"
        self.assertEqual("", self.port.document_problem(document))
        img, result = target_of(harness.SI_CLASSES)
        counters, _out = harness.capture_stdout(
            self.port.apply_document, document, result)
        self.assertGreaterEqual(counters["renamed"], 1)

    def test_an_older_report_has_only_its_own_paths(self):
        """A report of a version before ``all_hierarchy_paths`` still converts.

        The per-vftable ``hierarchy`` is the fallback: it is one subobject's
        chain, which is all such a report has, and dropping it would convert
        those files with no base classes at all (round 94).
        """
        result, report = self.report_of()
        for row in report["vftables"]:
            row.pop("all_hierarchy_paths", None)
        notes = []
        document, why_not = self.port.document_from_report(report, notes)
        self.assertEqual(why_not, "")
        rows = {row["class"]: row for row in document["vftables"]}
        self.assertEqual(rows["Dog"]["bases"], ["Dog", "Animal"])
        self.assertEqual(rows["Animal"]["bases"], ["Animal"])
        # a key that was never there is not damage: no warning for an old file
        self.assertEqual(notes, [])

    def test_a_damaged_hierarchy_is_said_out_loud(self):
        """A file whose ``all_hierarchy_paths`` cannot be read still converts.

        The names are what the analyst came for, so the conversion runs with the
        chain of the damaged vftable -- but for a class with more than one
        vftable that is exactly the shape that loses base classes, so the caller
        is told which entry it was instead of the file being quietly less right
        than the port file of the same database (round 95).
        """
        _result, report = self.report_of(harness.MI_CLASSES)
        for row in report["vftables"]:
            if row["class"] == "Derived":
                row["all_hierarchy_paths"] = "no"
                break
        notes = []
        document, why_not = self.port.document_from_report(report, notes)
        self.assertEqual(why_not, "")
        self.assertEqual(len(notes), 1)
        self.assertIn("has hierarchy paths that cannot be read", notes[0])
        self.assertIn("more than one vftable", notes[0])
        rows = {(row["class"], row["offset"]): row for row in document["vftables"]}
        # the damaged row falls back to its own chain, and says so above
        self.assertEqual(rows[("Derived", 0)]["bases"], ["Derived", "Base1"])

    def test_a_record_of_the_paths_that_cannot_be_read(self):
        """One damaged record does not throw the good records away."""
        _result, report = self.report_of(harness.MI_CLASSES)
        for row in report["vftables"]:
            if row["class"] == "Derived":
                row["all_hierarchy_paths"] = [
                    {"offset": 0, "path": ["Derived", "Base1"]},
                    {"offset": 8},  # no path: the record cannot be read
                ]
                break
        notes = []
        document, why_not = self.port.document_from_report(report, notes)
        self.assertEqual(why_not, "")
        self.assertEqual(len(notes), 1)
        rows = {(row["class"], row["offset"]): row for row in document["vftables"]}
        # the readable record is used, so this is better than the fallback
        self.assertEqual(rows[("Derived", 0)]["bases"], ["Derived", "Base1"])

    def test_one_vftable_cannot_lose_a_base_class(self):
        """A single-vftable class is not warned about: nothing can be missing."""
        _result, report = self.report_of()
        for row in report["vftables"]:
            row["all_hierarchy_paths"] = "no"
        notes = []
        document, why_not = self.port.document_from_report(report, notes)
        self.assertEqual(why_not, "")
        self.assertEqual(notes, [])
        rows = {row["class"]: row for row in document["vftables"]}
        self.assertEqual(rows["Dog"]["bases"], ["Dog", "Animal"])

    def test_a_fallback_that_is_not_a_list_is_not_read(self):
        """A dict of names would hand its keys over; a string, its characters.

        Each of the three places a report keeps the hierarchy is read only in
        the shape the report writes: what is left is the fallback below it, and
        the file is told apart from an old one that never had the key at all
        (round 95).
        """
        _result, report = self.report_of(harness.MI_CLASSES)
        for row in report["vftables"]:
            if row["class"] == "Derived":
                row.pop("all_hierarchy_paths", None)
                row["hierarchy"] = "no"                     # not a list of lists
                row["hierarchy_from_types"] = ["Base1", "Base2"]
                break
        notes = []
        document, why_not = self.port.document_from_report(report, notes)
        self.assertEqual(why_not, "")
        self.assertEqual(len(notes), 1)
        rows = {(row["class"], row["offset"]): row for row in document["vftables"]}
        # the types are the last fallback, and they are a list: they are read
        self.assertEqual(rows[("Derived", 0)]["bases"], ["Base1", "Base2"])

        for row in report["vftables"]:
            if row["class"] == "Derived":
                # this time the chains are gone and only the last fallback is
                # damaged, so the note has one reason left: a dict whose keys
                # are not class names, and no names at all
                row.pop("hierarchy", None)
                row["hierarchy_from_types"] = {"Base1": 1}
                break
        notes = []
        document, why_not = self.port.document_from_report(report, notes)
        self.assertEqual(why_not, "")
        self.assertEqual(len(notes), 1)
        rows = {(row["class"], row["offset"]): row for row in document["vftables"]}
        self.assertEqual(rows[("Derived", 0)]["bases"], [])

    def test_vftables_only_a_symbol_named_are_not_one_class(self):
        """Two unnamed rows are not "a class with more than one vftable"."""
        _result, report = self.report_of(harness.MI_CLASSES)
        for row in report["vftables"]:
            if row["class"] == "Derived":
                row["class"] = ""
                row["all_hierarchy_paths"] = "no"
        notes = []
        document, why_not = self.port.document_from_report(report, notes)
        self.assertEqual(why_not, "")
        self.assertEqual(notes, [])
        self.assertTrue(document["vftables"])

    def test_the_warning_names_the_entry_it_read(self):
        """The sentence comes out of the menu action, with the file's name."""
        _result, report = self.report_of(harness.MI_CLASSES)
        for row in report["vftables"]:
            if row["class"] == "Derived":
                row["all_hierarchy_paths"] = {"not": "a list"}
                break
        directory = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, directory, True)
        path = os.path.join(directory, "damaged_pci.json")
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(report, handle)
        document, out = harness.capture_stdout(self.port.read_document, path)
        self.assertIsNotNone(document)
        self.assertIn("is a report of this plugin, but vftable entry", out)
        self.assertIn("has hierarchy paths that cannot be read", out)
        self.assertIn("damaged_pci.json", out)

    def test_something_that_is_not_an_object(self):
        document, why_not = self.port.document_from_report([])
        self.assertIsNone(document)
        self.assertEqual(why_not, "it is not a JSON object")

    def test_a_report_without_a_format_version(self):
        _result, report = self.report_of()
        report.pop("format_version")
        document, why_not = self.port.document_from_report(report)
        self.assertIsNone(document)
        self.assertEqual(why_not, "the report has no format_version")

    def test_a_row_that_is_not_an_object_is_skipped(self):
        """A report is read row by row: a row that is not one carries nothing."""
        _result, report = self.report_of()
        document, why_not = self.port.document_from_report(
            dict(report, vftables=["not a row"] + report["vftables"]))
        self.assertEqual(why_not, "")
        self.assertEqual(len(document["vftables"]), len(report["vftables"]))
        # and a file of nothing but such rows has no vftable at all
        document, why_not = self.port.document_from_report(
            dict(report, vftables=["not a row"]))
        self.assertIsNone(document)
        self.assertEqual(why_not, "the report has no vftable")

    def test_a_slot_without_a_name_is_carried_as_an_empty_one(self):
        """``"name": null`` is not text, but it is not a reason to refuse either.

        A port file's slot has a name; a report's slot that lost its name still
        says how many slots the vftable has, and the plan counts it as a slot
        with no name to write (round 95).
        """
        _result, report = self.report_of()
        for row in report["vftables"]:
            if row["class"] == "Dog":
                row["methods"] = [5] + [{"name": None, "pure": False}] + row["methods"][1:]
                break
        document, why_not = self.port.document_from_report(report)
        self.assertEqual(why_not, "")
        rows = {row["class"]: row for row in document["vftables"]}
        self.assertEqual(rows["Dog"]["slots"], 2)
        self.assertEqual([slot["name"] for slot in rows["Dog"]["methods"]],
                         ["", "Dog::fetch"])
        self.assertEqual(self.port.document_problem(document), "")
        # the plan counts it as a slot with no name to write, and names the rest
        img, _expected = harness.build(harness.SI_CLASSES, x64=True,
                                       name_functions=False)
        target = harness.quiet(harness.parse, img)
        options = self.port.port_options(force=False, add_funcs=False,
                                         comments=True, confirm=False)
        counters, _out = harness.capture_stdout(
            self.port.apply_plan, self.port.plan(document, target), options,
            dry_run=True)
        self.assertEqual(counters["no_name"], 1)
        self.assertEqual(counters["renamed"], 3)

    def test_an_older_report_of_two_vftables_is_not_damage(self):
        """The key was never there: the fallback is the file's whole truth."""
        _result, report = self.report_of(harness.MI_CLASSES)
        for row in report["vftables"]:
            row.pop("all_hierarchy_paths", None)
        notes = []
        document, why_not = self.port.document_from_report(report, notes)
        self.assertEqual(why_not, "")
        self.assertEqual(notes, [])
        rows = {(row["class"], row["offset"]): row for row in document["vftables"]}
        self.assertEqual(rows[("Derived", 0)]["bases"], ["Derived", "Base1"])

    def test_a_type_descriptor_that_is_not_an_object(self):
        """A report whose ``type_descriptor`` is text still converts."""
        _result, report = self.report_of()
        for row in report["vftables"]:
            row["type_descriptor"] = "not an object"
        document, why_not = self.port.document_from_report(report)
        self.assertEqual(why_not, "")
        self.assertEqual({row["mangled"] for row in document["vftables"]}, {""})

    def test_a_report_of_this_version_is_read_whole(self):
        """Nothing is damaged in a report this version wrote: no note at all."""
        _result, report = self.report_of(harness.MI_CLASSES)
        notes = []
        document, why_not = self.port.document_from_report(report, notes)
        self.assertEqual(why_not, "")
        self.assertEqual(notes, [])
        self.assertTrue(document["vftables"])

    def test_it_is_a_port_document(self):
        document = self.document_of()
        self.assertEqual(document["format"], self.port.KIND)
        self.assertEqual(document["format_version"], self.port.FORMAT_VERSION)
        self.assertEqual(document["converted_from"], "report")
        self.assertEqual(self.port.document_problem(document), "")
        self.assertEqual(document["architecture"], "x64")

    def test_the_class_offset_and_slots_come_from_the_report(self):
        rows = {row["class"]: row for row in self.document_of()["vftables"]}
        self.assertEqual(sorted(rows), ["Animal", "Dog"])
        self.assertEqual(rows["Dog"]["slots"], 2)
        self.assertEqual(rows["Dog"]["offset"], 0)
        self.assertEqual(rows["Dog"]["bases"], ["Dog", "Animal"])
        self.assertTrue(rows["Dog"]["complete"])

    def test_the_names_are_the_names_of_the_report(self):
        rows = {row["class"]: row for row in self.document_of()["vftables"]}
        self.assertEqual([slot["name"] for slot in rows["Dog"]["methods"]],
                         ["Dog::speak", "Dog::fetch"])
        self.assertEqual([slot["method"] for slot in rows["Dog"]["methods"]],
                         ["speak", "fetch"])
        self.assertEqual([slot["pure"] for slot in rows["Dog"]["methods"]],
                         [False, False])

    def test_the_mangled_name_and_the_library_flag(self):
        _result, report = self.report_of()
        for row in report["vftables"]:
            row["library_state"] = "lib" if row["class"] == "Dog" else "user"
        document, _why = self.port.document_from_report(report)
        rows = {row["class"]: row for row in document["vftables"]}
        self.assertEqual(rows["Dog"]["mangled"], ".?AVDog@@")
        self.assertTrue(rows["Dog"]["library"])
        self.assertFalse(rows["Animal"]["library"])

    def test_a_short_method_list_is_not_complete(self):
        """The walk stopped: the report says so, and the conversion carries it."""
        img, _expected = harness.build(harness.SI_CLASSES, x64=True,
                                       extra_setup=stop_a_slot)
        result = harness.quiet(harness.parse, img)
        report = json.loads(self.report.build_json(result))
        document, _why = self.port.document_from_report(report)
        short = [row for row in document["vftables"] if not row["complete"]]
        self.assertEqual(len(short), 1)
        self.assertIsNotNone(short[0]["walk_stopped_at"])
        self.assertEqual(short[0]["slots"], 1)

    def test_an_end_check_that_raised_is_not_complete(self):
        """The tail of a list whose end check raised may be the next structure."""
        _result, report = self.report_of()
        for row in report["vftables"]:
            row["end_check_failed_at"] = {"slot": 0x10, "error": "ValueError"}
        document, _why = self.port.document_from_report(report)
        self.assertFalse(any(row["complete"] for row in document["vftables"]))

    def test_a_report_of_a_newer_version_is_refused(self):
        _result, report = self.report_of()
        report["format_version"] = self.report.FORMAT_VERSION + 1
        document, why_not = self.port.document_from_report(report)
        self.assertIsNone(document)
        self.assertIn("newer version", why_not)

    def test_something_that_is_not_a_report_is_refused(self):
        for document, why_not in (({}, "not a report of this plugin"),
                                  ({"tool": "PyClassInformer", "format_version": 1},
                                   "no list of vftables")):
            converted, why = self.port.document_from_report(document)
            self.assertIsNone(converted)
            self.assertIn(why_not, why)

    def test_a_vftable_without_a_class_name_is_carried(self):
        """Neither route drops it: the mangled name still finds it, and both agree."""
        result, report = self.report_of()
        for row in report["vftables"]:
            row["class"] = ""
        document, why_not = self.port.document_from_report(report)
        self.assertEqual(why_not, "")
        self.assertEqual([row["class"] for row in document["vftables"]], ["", ""])
        port_document = self.port.collect(result)
        for row in port_document["vftables"]:
            row["class"] = ""
        _img, target = target_of(harness.SI_CLASSES)
        from_report = self.port.plan(document, target)
        from_port = self.port.plan(port_document, target)
        # the mangled type name is what still finds the vftable -- in both
        self.assertEqual({entry["tier"] for entry in from_report["matched"]},
                         {"mangled"})
        self.assertEqual(
            [(entry["class"], entry["tier"]) for entry in from_port["matched"]],
            [(entry["class"], entry["tier"]) for entry in from_report["matched"]])
        self.assertEqual([entry["reason"] for entry in from_port["unmatched"]],
                         [entry["reason"] for entry in from_report["unmatched"]])

    def test_the_two_routes_give_the_same_plan(self):
        """The report route and the port-file route must not disagree.

        A conversion that loses a fact would name fewer slots (or other ones),
        and this is the cheapest way to see it: build one database, take its
        port file and its report, and apply both to one target.
        """
        img, _expected = harness.build(harness.SI_CLASSES, x64=True)
        result = harness.quiet(harness.parse, img)
        port_document = self.port.collect(result)
        report_document, _why = self.port.document_from_report(
            json.loads(self.report.build_json(result)))
        _img, target = target_of(harness.SI_CLASSES)
        from_port = self.port.plan(port_document, target)
        from_report = self.port.plan(report_document, target)
        self.assertEqual(
            [(entry["class"], entry["tier"], entry["slots"]) for entry in from_port["matched"]],
            [(entry["class"], entry["tier"], entry["slots"]) for entry in from_report["matched"]])
        self.assertEqual(
            from_port["unmatched"], from_report["unmatched"])
        for one, other in zip(from_port["matched"], from_report["matched"]):
            self.assertEqual([(a["ea"], a["name"], a["reason"]) for a in one["actions"]],
                             [(a["ea"], a["name"], a["reason"]) for a in other["actions"]])


class TestAFileThisPluginDidNotWrite(unittest.TestCase):
    """A port file comes from somewhere: a colleague, a download, an edit.

    Every field has a documented type, and a file that gets one wrong is refused
    with a sentence.  Two of them were not refused at all before round 93:
    ``"library": "no"`` is a *string*, and a string is true, so every matched
    function was marked as library code; ``"bases": [1]`` reached the hierarchy
    comment, where ``", ".join`` raised a TypeError out of the menu action --
    which in IDA is a traceback, not a sentence.
    """

    def setUp(self):
        _img, _result, self.document = port_of()
        self.tmpdir = tempfile.mkdtemp(prefix="pci_port_")

    def tearDown(self):
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def refused(self, payload):
        """``(document, output)`` for a file that holds ``payload``."""
        import pyclassinformer.pci_port as pci_port
        path = os.path.join(self.tmpdir, "some.json")
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(payload, handle)
        return harness.capture_stdout(pci_port.read_document, path)

    def with_row(self, **changes):
        row = dict(self.document["vftables"][0])
        row.update(changes)
        return dict(self.document, vftables=[row])

    CASES = (
        ("a bases list of numbers", {"bases": [1, 2]},
         "has a bases list that is not a list of class names"),
        ("bases that are not a list", {"bases": "Base"},
         "has a bases list that is not a list of class names"),
        ("a library flag that is text", {"library": "no"},
         "has a library that is not true or false"),
        ("a complete flag that is text", {"complete": "yes"},
         "has a complete that is not true or false"),
        ("an offset that is text", {"offset": "0"},
         "has a offset that is not a number"),
        ("a vftable address that is text", {"vftable": "0x1000"},
         "has a vftable that is not a number"),
        ("a mangled name that is a number", {"mangled": 7},
         "has a mangled that is not text"),
        ("an end check address that is text", {"end_check_failed_at": "0x1000"},
         "has a end_check_failed_at that is not a number"),
        ("an end check address that is a flag", {"end_check_failed_at": True},
         "has a end_check_failed_at that is not a number"),
    )

    def test_every_wrong_type_is_refused_and_named(self):
        for title, change, sentence in self.CASES:
            document, out = self.refused(self.with_row(**change))
            self.assertIsNone(document, title)
            self.assertIn(sentence, out, title)

    def test_the_address_of_a_raised_check_may_be_absent(self):
        """A run that recorded the failure and no slot writes ``null``."""
        import pyclassinformer.pci_port as pci_port
        document, _out = self.refused(self.with_row(complete=False,
                                                    end_check_failed_at=None))
        self.assertIsNotNone(document)
        self.assertEqual("", pci_port.document_problem(document))

    def test_the_key_that_names_a_raised_check_is_read(self):
        """It is a field of the format now, not a key of a later version."""
        import pyclassinformer.pci_port as pci_port
        document = self.with_row(complete=False,
                                 end_check_failed_at=0x1400030e8)
        self.assertEqual([], pci_port.keys_not_read(document))
        # and a file of an older version that carries no such key still reads:
        # ``complete`` is the writer's answer either way
        without = self.with_row(complete=False)
        without["vftables"][0].pop("end_check_failed_at", None)
        self.assertEqual([], pci_port.keys_not_read(without))
        self.assertEqual("", pci_port.document_problem(without))
        document["vftables"][0]["later"] = 1
        out = harness.capture_stdout(pci_port._say_keys_not_read, document)[1]
        self.assertIn("a vftable carries class, mangled, comment", out)
        self.assertIn("end_check_failed_at, complete, library", out)

    def test_a_slot_flag_that_is_text_is_refused(self):
        row = dict(self.document["vftables"][0])
        methods = [dict(row["methods"][0], pure="yes")] + list(row["methods"][1:])
        row["methods"] = methods
        document, out = self.refused(dict(self.document, vftables=[row]))
        self.assertIsNone(document)
        self.assertIn("has a slot whose pure is not true or false", out)

    def test_a_report_slot_name_that_is_a_number_is_refused(self):
        """The conversion read the name into ``split_name()``: an int raised."""
        import pyclassinformer.pci_report as pci_report
        img, expected = harness.build(harness.SI_CLASSES, x64=True)
        named = harness.quiet(harness.parse, img)
        report = json.loads(pci_report.build_json(named))
        row = dict(report["vftables"][0])
        row["methods"] = [{"name": 12}]
        document, out = self.refused(dict(report, vftables=[row]))
        self.assertIsNone(document)
        self.assertIn("a slot of vftable entry 0 has a name that is not text", out)

    def test_a_report_that_converts_to_a_broken_port_file_is_refused(self):
        """The converted document is checked like a written one (round 93)."""
        import pyclassinformer.pci_report as pci_report
        img, expected = harness.build(harness.SI_CLASSES, x64=True)
        named = harness.quiet(harness.parse, img)
        report = json.loads(pci_report.build_json(named))
        row = dict(report["vftables"][0])
        # every source of base names has to be gone or broken: the class-wide
        # ``all_hierarchy_paths`` is read first (round 94)
        row.pop("hierarchy", None)
        row.pop("all_hierarchy_paths", None)
        row["hierarchy_from_types"] = [1, 2]
        document, out = self.refused(dict(report, vftables=[row]))
        self.assertIsNone(document)
        self.assertIn("the port file it converts to cannot be applied", out)
        self.assertIn("a bases list that is not a list of class names", out)

    def write_bytes(self, data, name="some.json"):
        """The path of a file written as the bytes ``data``."""
        path = os.path.join(self.tmpdir, name)
        with open(path, "wb") as handle:
            handle.write(data)
        return path

    def test_a_file_a_windows_editor_saved(self):
        """A byte order mark is what the editor adds, not what the format says.

        Notepad writes UTF-8 with one, and ``json.load`` on a utf-8 stream
        refuses it with ``Unexpected UTF-8 BOM`` -- a sentence about a byte the
        analyst did not put there.  The mark says how to decode the file, so it
        is read rather than refused (round 96).
        """
        import codecs
        import pyclassinformer.pci_port as pci_port
        text = json.dumps(self.document, indent=2)
        for title, payload in (
                ("utf-8 with a mark", codecs.BOM_UTF8 + text.encode("utf-8")),
                ("utf-16", text.encode("utf-16")),
                ("utf-16 big endian", codecs.BOM_UTF16_BE + text.encode("utf-16-be")),
                ("utf-32", text.encode("utf-32"))):
            document, out = harness.capture_stdout(
                pci_port.read_document, self.write_bytes(payload))
            self.assertIsNotNone(document, title)
            self.assertEqual(out, "", title)
            self.assertEqual(document["vftables"], self.document["vftables"], title)

    def test_a_file_a_windows_editor_saved_is_still_checked(self):
        """What the mark changes is the decoding, not the document check."""
        import codecs
        import pyclassinformer.pci_port as pci_port
        broken = self.with_row(library="no")
        path = self.write_bytes(codecs.BOM_UTF8 + json.dumps(broken).encode("utf-8"))
        document, out = harness.capture_stdout(pci_port.read_document, path)
        self.assertIsNone(document)
        self.assertIn("has a library that is not true or false", out)

    def test_a_file_that_is_not_there_is_a_sentence(self):
        """The menu action cannot end in a traceback over a typed path."""
        import pyclassinformer.pci_port as pci_port
        document, out = harness.capture_stdout(
            pci_port.read_document, os.path.join(self.tmpdir, "not-there.json"))
        self.assertIsNone(document)
        self.assertIn("could not be read as a port file", out)
        self.assertIn("FileNotFoundError", out)
        # a folder is not a file either
        document, out = harness.capture_stdout(pci_port.read_document, self.tmpdir)
        self.assertIsNone(document)
        self.assertIn("could not be read as a port file", out)

    def test_bytes_that_are_not_text_are_a_sentence(self):
        """A file of bytes that is not UTF-8 and names no encoding."""
        import pyclassinformer.pci_port as pci_port
        for title, payload in (("a byte that starts nothing", b"\x80\x81{}"),
                               ("half a character", b'{"a": "\xe4\xb8')):
            document, out = harness.capture_stdout(
                pci_port.read_document, self.write_bytes(payload))
            self.assertIsNone(document, title)
            self.assertIn("could not be read as a port file", out, title)
            self.assertIn("UnicodeDecodeError", out, title)

    def test_utf_16_without_a_mark_is_named(self):
        """Guessing is not done: the file is named for what it is instead."""
        import pyclassinformer.pci_port as pci_port
        text = json.dumps(self.document, indent=2)
        for title, payload in (("utf-16 little endian", text.encode("utf-16-le")),
                               ("utf-32 little endian", text.encode("utf-32-le"))):
            document, out = harness.capture_stdout(
                pci_port.read_document, self.write_bytes(payload))
            self.assertIsNone(document, title)
            self.assertIn("could not be read as a port file", out, title)
            self.assertIn("UTF-16 or UTF-32 without a byte order mark", out, title)
            self.assertIn("save it as UTF-8", out, title)

    def test_a_key_that_is_named_twice_is_refused(self):
        """``{"a": 1, "a": 2}`` is one value chosen by the library, and silence."""
        import pyclassinformer.pci_port as pci_port
        text = json.dumps(self.document, indent=2)
        twice = text.replace('"format_version": 1,',
                             '"format_version": 1,\n  "format_version": 2,', 1)
        self.assertNotEqual(text, twice)
        document, out = harness.capture_stdout(
            pci_port.read_document, self.write_bytes(twice.encode("utf-8")))
        self.assertIsNone(document)
        self.assertIn("could not be read as a port file", out)
        self.assertIn("names the key 'format_version' twice", out)
        self.assertIn("will not choose between two values", out)

    def test_a_key_named_twice_inside_a_slot_is_refused_too(self):
        import pyclassinformer.pci_port as pci_port
        text = json.dumps(self.document, indent=2)
        twice = text.replace('"method": "speak",',
                             '"method": "speak", "method": "eat",', 1)
        self.assertNotEqual(text, twice)
        document, out = harness.capture_stdout(
            pci_port.read_document, self.write_bytes(twice.encode("utf-8")))
        self.assertIsNone(document)
        self.assertIn("names the key 'method' twice", out)

    def test_a_report_a_windows_editor_saved(self):
        """The mark is about bytes: a report is a report either way."""
        import codecs
        import pyclassinformer.pci_port as pci_port
        import pyclassinformer.pci_report as pci_report
        img, _expected = harness.build(harness.SI_CLASSES, x64=True)
        named = harness.quiet(harness.parse, img)
        report = pci_report.build_json(named)
        payload = codecs.BOM_UTF8 + report.encode("utf-8")
        document, out = harness.capture_stdout(
            pci_port.read_document, self.write_bytes(payload, "report.json"))
        self.assertIsNotNone(document)
        self.assertEqual(document["converted_from"], "report")
        self.assertIn("is a report of this plugin, not a port file", out)

    def test_a_truncated_or_empty_file_is_a_sentence(self):
        import pyclassinformer.pci_port as pci_port
        for payload in (b'{"format": "pyclassinformer-port"', b"", b"\xff\xfe"):
            path = os.path.join(self.tmpdir, "some.json")
            with open(path, "wb") as handle:
                handle.write(payload)
            document, out = harness.capture_stdout(pci_port.read_document, path)
            self.assertIsNone(document)
            self.assertIn("could not be read as a port file", out)

    def test_applying_a_bad_document_that_was_built_in_python_says_so(self):
        """``apply_document()`` writes: it refuses what ``read_document()`` would."""
        import pyclassinformer.pci_port as pci_port
        bad = self.with_row(library="no")
        img, result = target_of(harness.SI_CLASSES)
        counters, out = harness.capture_stdout(
            pci_port.apply_document, bad, result=result,
            options=pci_port.port_options(confirm=False))
        self.assertIsNone(counters)
        self.assertIn("this cannot be applied", out)
        self.assertIn("has a library that is not true or false", out)


class TestTheTwoFilesAgree(unittest.TestCase):
    """A port file and a report say the same thing about the same database.

    The README promises it -- "the same database, read both ways, gives the same
    plan" -- and for a class with two vftables it was not true: the port file
    carried the class's whole hierarchy (``[Derived, Base1, Base2]``) and the
    report carried only the chain of *its own* subobject (``[Derived, Base1]``
    at offset 0), because the conversion read the per-vftable ``hierarchy`` and
    not the class-wide ``all_hierarchy_paths`` (round 94).
    """

    def fields(self, classes, end_check_raises=False):
        """``{(class, offset): the facts both files carry}`` for both files."""
        import pyclassinformer.pci_port as pci_port
        import pyclassinformer.pci_report as pci_report
        img, _expected = harness.build(classes, x64=True)
        if end_check_raises:
            with EndCheckRaises():
                result = harness.quiet(harness.parse, img)
        else:
            result = harness.quiet(harness.parse, img)
        port_doc = pci_port.collect(result)
        report_doc, why_not = pci_port.document_from_report(
            json.loads(pci_report.build_json(result)))
        self.assertEqual(why_not, "")
        out = []
        for document in (port_doc, report_doc):
            rows = {}
            for row in document["vftables"]:
                rows[(row["class"], row["offset"])] = {
                    "slots": row["slots"],
                    "complete": row["complete"],
                    "end_check_failed_at": row["end_check_failed_at"],
                    "library": row["library"],
                    "mangled": row["mangled"],
                    "bases": row["bases"],
                    "names": [m["name"] for m in row["methods"]],
                }
            out.append(rows)
        return out

    def test_single_inheritance(self):
        port_rows, report_rows = self.fields(harness.SI_CLASSES)
        self.assertEqual(port_rows, report_rows)

    def test_a_checked_end_is_absent_in_both_files(self):
        for classes in (harness.SI_CLASSES, harness.MI_CLASSES):
            port_rows, report_rows = self.fields(classes)
            for rows in (port_rows, report_rows):
                for row in rows.values():
                    self.assertTrue(row["complete"])
                    self.assertIsNone(row["end_check_failed_at"])

    def test_an_end_check_that_raised_is_the_same_fact_in_both_files(self):
        """A list nobody checked must not be *complete* in one file and not the other.

        A run whose end checks raise is a run where every method list may run
        into the next structure, and the report says so: ``complete`` false and
        the slot the check raised at.  The saved port file said ``complete``
        true for the same vftables of the same run, so the file a person carries
        to another database promised lists it had not checked -- and the plan
        took them: two wrong names, where the report of the same run wrote none
        (round 272).
        """
        port_rows, report_rows = self.fields(harness.SI_CLASSES,
                                             end_check_raises=True)
        self.assertEqual(port_rows, report_rows)
        for row in port_rows.values():
            self.assertFalse(row["complete"])
            self.assertIsInstance(row["end_check_failed_at"], int)

    def test_the_two_files_refuse_a_list_that_was_not_checked(self):
        """One fact, one plan: the same words from either file, and no names."""
        import pyclassinformer.pci_port as pci_port
        import pyclassinformer.pci_report as pci_report
        img, _expected = harness.build(harness.SI_CLASSES, x64=True)
        with EndCheckRaises():
            source = harness.quiet(harness.parse, img)
        documents = [pci_port.collect(source),
                     pci_port.document_from_report(
                         json.loads(pci_report.build_json(source)))[0]]
        img, _expected = harness.build(harness.SI_CLASSES, x64=True,
                                       name_functions=False)
        target = harness.quiet(harness.parse, img)
        plans = [pci_port.plan(document, target) for document in documents]
        for plan in plans:
            self.assertEqual(0, len(plan["matched"]))
            self.assertEqual(2, len(plan["unmatched"]))
            for row in plan["unmatched"]:
                self.assertIn("may include slots that belong to the next "
                              "structure", row["reason"])
                self.assertIn("its end check raised at 0x", row["reason"])
        self.assertEqual(pci_port.format_plan(plans[0]),
                         pci_port.format_plan(plans[1]))

    def test_multiple_inheritance_carries_every_base_class(self):
        port_rows, report_rows = self.fields(harness.MI_CLASSES)
        self.assertEqual(port_rows, report_rows)
        # the row at offset 0 and the row at offset 8 are one class: both name
        # the class's whole hierarchy, like the port file does
        for offset in (0, 8):
            self.assertEqual(["Derived", "Base1", "Base2"],
                             report_rows[("Derived", offset)]["bases"])

    def test_the_two_files_give_the_same_plan(self):
        import pyclassinformer.pci_port as pci_port
        import pyclassinformer.pci_report as pci_report
        named_img, _expected = harness.build(harness.MI_CLASSES, x64=True)
        named = harness.quiet(harness.parse, named_img)
        port_doc = pci_port.collect(named)
        report_doc = pci_port.document_from_report(
            json.loads(pci_report.build_json(named)))[0]
        img, target = harness.build(harness.MI_CLASSES, x64=True, name_functions=False)
        target = harness.quiet(harness.parse, img)
        plans = [pci_port.plan(document, target)
                 for document in (port_doc, report_doc)]
        self.assertEqual(plans[0]["matched"], plans[1]["matched"])
        self.assertEqual(plans[0]["unmatched"], plans[1]["unmatched"])
        self.assertEqual(len(plans[0]["matched"]), 4)
        # the sentence a person reads is the same one, word for word
        self.assertEqual(pci_port.format_plan(plans[0]),
                         pci_port.format_plan(plans[1]))

    def test_no_warning_about_two_hierarchies(self):
        """Nor is one file warned about for a hierarchy the other is not.

        The divergence had a second face, and a louder one: since the report
        said ``[Derived, Base1]`` where the database showed
        ``[Derived, Base1, Base2]``, every vftable of the class came back with
        ``hierarchy differs`` -- two warnings and a summary line ("2 with another
        hierarchy") for two files that describe one database (round 95).  The
        counters and the words have to be the port file's, not merely the plan.
        """
        import pyclassinformer.pci_port as pci_port
        import pyclassinformer.pci_report as pci_report
        named_img, _expected = harness.build(harness.MI_CLASSES, x64=True)
        named = harness.quiet(harness.parse, named_img)
        documents = [pci_port.collect(named),
                     pci_port.document_from_report(
                         json.loads(pci_report.build_json(named)))[0]]
        options = pci_port.port_options(force=False, add_funcs=False,
                                        comments=True, confirm=False)
        seen = []
        for document in documents:
            img, _expected = harness.build(harness.MI_CLASSES, x64=True,
                                          name_functions=False)
            target = harness.quiet(harness.parse, img)
            answer = pci_port.plan(document, target)
            counters, out = harness.capture_stdout(pci_port.apply_plan, answer,
                                                   options, dry_run=True)
            seen.append((counters, out))
        self.assertEqual(seen[0][0], seen[1][0])
        self.assertEqual(seen[0][1], seen[1][1])
        self.assertNotIn("hierarchy_differs", seen[1][0])
        self.assertNotIn("another hierarchy", seen[1][1])


class TestTheHeaderOfTheFile(unittest.TestCase):
    """What the port file says about itself before anything is applied."""

    def setUp(self):
        _img, _result, self.document = port_of()
        import pyclassinformer.pci_port as pci_port
        self.port = pci_port

    def test_the_header_names_the_database(self):
        text = self.port.header_text(self.document)
        self.assertTrue(text.startswith(
            "Port file of test_x64.exe (x64, 2 vftables), written by "
            "PyClassInformer "), text)
        self.assertIn(self.document["generated"], text)
        self.assertTrue(text.endswith("."))

    def test_a_converted_file_says_so(self):
        """The reader of a converted report must know it is not a port file."""
        document = dict(self.document)
        document["converted_from"] = "report"
        text = self.port.header_text(document)
        self.assertTrue(text.endswith(", converted from a report."), text)
        self.assertNotIn("converted", self.port.header_text(self.document))

    def test_a_file_without_a_header_still_says_something(self):
        """An older file, or one written by hand: no field is required."""
        text = self.port.header_text({})
        self.assertIn("an unnamed input file", text)
        self.assertNotIn("(", text)
        self.assertIn("an unrecorded version", text)
        self.assertNotIn(" on ", text)

    def test_a_partial_header_keeps_the_parts_that_are_there(self):
        document = {"input_file": "/tmp/other.exe", "architecture": "x86",
                    "vftables": [{}, {}], "generated": "2026-01-02T03:04:05Z"}
        text = self.port.header_text(document)
        self.assertIn("other.exe (x86, 2 vftables)", text)
        self.assertIn("an unrecorded version of PyClassInformer on "
                      "2026-01-02T03:04:05Z", text)

    def test_the_warning_is_silent_for_the_same_architecture(self):
        self.assertEqual(self.port.architecture_warning(self.document), "")

    def test_the_warning_names_both_architectures(self):
        document = json.loads(json.dumps(self.document))
        document["architecture"] = "arm64"
        warning = self.port.architecture_warning(document)
        self.assertIn("was written in an arm64 database", warning)
        self.assertIn("this one is x64", warning)
        self.assertIn("Warning:", warning)

    def test_a_file_without_a_vftable_is_answered_before_the_parse(self):
        """Parsing this database is the expensive part: a file with nothing in it
        gets its answer without it."""
        from pyclassinformer import pci_report
        saved = pci_report.LAST_RESULT.get("result")
        pci_report.LAST_RESULT["result"] = None
        empty = {"format": "pyclassinformer-port", "format_version": 1,
                 "vftables": []}
        try:
            counters, out = harness.capture_stdout(
                self.port.apply_document, empty)
        finally:
            pci_report.LAST_RESULT["result"] = saved
        self.assertIsNone(counters)
        self.assertIn("the port file has no vftable", out)
        self.assertNotIn("Parsing the RTTI", out)
        self.assertIn("Port file of an unnamed input file (0 vftables)", out)

    def test_a_file_without_an_architecture_is_not_guessed(self):
        document = json.loads(json.dumps(self.document))
        document.pop("architecture")
        self.assertEqual(self.port.architecture_warning(document), "")


class TestThePlan(unittest.TestCase):
    """Which vftable of this database means the same thing."""

    def setUp(self):
        _img, _result, self.document = port_of()

    def plan_for(self, classes, **kwargs):
        import pyclassinformer.pci_port as pci_port
        img, result = target_of(classes, **kwargs)
        return result, pci_port.plan(self.document, result)

    def test_the_same_classes_match(self):
        result, answer = self.plan_for(harness.SI_CLASSES)
        self.assertEqual([entry["class"] for entry in answer["matched"]],
                         ["Animal", "Dog"])
        self.assertEqual({entry["tier"] for entry in answer["matched"]}, {"class"})
        self.assertEqual(answer["unmatched"], [])

    def test_every_slot_gets_a_name(self):
        result, answer = self.plan_for(harness.SI_CLASSES)
        by_class = {entry["class"]: entry for entry in answer["matched"]}
        self.assertEqual([action["name"] for action in by_class["Dog"]["actions"]],
                         ["Dog::speak", "Dog::fetch"])

    def test_a_row_is_about_one_subobject_of_a_class(self):
        """A class with two vftables has two subobjects, and a row is one of them.

        The port file of a class with one vftable carries one row at offset 0.
        When *this* database has two vftables of the same class -- two base
        classes, a primary and a secondary subobject -- the offset says which
        subobject the row is about, and until round 146 the single fitting row
        was planned onto both: "3 vftables can take names" for a file with two
        rows, and two names refused by the database for functions that were
        never the methods the file named.
        """
        classes = [
            {"name": "Animal", "bases": [], "vftables": [
                {"offset": 0, "methods": ["Animal::speak", "Animal::eat"]}]},
            {"name": "Dog", "bases": ["Animal"], "vftables": [
                {"offset": 0, "methods": ["Dog::speak", "Dog::fetch"]},
                {"offset": 8, "methods": ["Dog::run", "Dog::jump"]}]},
        ]
        result, answer = self.plan_for(classes)
        self.assertEqual([entry["class"] for entry in answer["matched"]],
                         ["Animal", "Dog"])
        # the class, not the offset: a dog is named "Dog" in both databases
        self.assertEqual(answer["matched"][1]["source"]["offset"], 0)
        self.assertEqual([entry["class"] for entry in answer["unmatched"]], ["Dog"])
        reason = answer["unmatched"][0]["reason"]
        self.assertIn("the port file has 1 vftable of Dog (offset 0x0)", reason)
        self.assertIn("this class has 2 vftables in this database", reason)
        self.assertIn("this one is at offset 0x8", reason)

    def test_two_rows_of_one_class_go_to_their_own_subobjects(self):
        """Both subobjects in both databases: each row names its own vftable."""
        classes = [
            {"name": "Animal", "bases": [], "vftables": [
                {"offset": 0, "methods": ["Animal::speak", "Animal::eat"]}]},
            {"name": "Dog", "bases": ["Animal"], "vftables": [
                {"offset": 0, "methods": ["Dog::speak", "Dog::fetch"]},
                {"offset": 8, "methods": ["Dog::run", "Dog::jump"]}]},
        ]
        import pyclassinformer.pci_port as pci_port
        img, _expected = harness.build(classes, x64=True)
        source = harness.quiet(harness.parse, img)
        document = pci_port.collect(source)
        self.assertEqual(len(document["vftables"]), 3)
        img, target = target_of(classes)
        answer = pci_port.plan(document, target)
        self.assertEqual(answer["unmatched"], [])
        named = {}
        for entry in answer["matched"]:
            named[(entry["class"], entry["source"]["offset"])] = [
                action["name"] for action in entry["actions"]]
        self.assertEqual(named[("Dog", 0)], ["Dog::speak", "Dog::fetch"])
        self.assertEqual(named[("Dog", 8)], ["Dog::run", "Dog::jump"])

    def test_a_subclass_is_matched_through_its_base(self):
        """A class only the newer build has, derived from a class both know."""
        classes = harness.SI_CLASSES + [
            {"name": "Puppy", "bases": ["Dog", "Animal"], "vftables": [
                {"offset": 0, "methods": ["Puppy::speak", "Puppy::fetch"]}]}]
        result, answer = self.plan_for(classes)
        puppy = [entry for entry in answer["matched"] if entry["class"] == "Puppy"]
        self.assertEqual(len(puppy), 1)
        self.assertEqual(puppy[0]["tier"], "base")
        self.assertEqual(puppy[0]["source"]["class"], "Dog")
        self.assertEqual([action["name"] for action in puppy[0]["actions"]],
                         ["Puppy::speak", "Puppy::fetch"])

    def test_a_match_through_a_base_does_not_ask_the_offset(self):
        """The two offsets would name two different classes, so neither is asked.

        ``Puppy`` here is a class only this database has, derived from ``Dog``;
        its two subobjects are matched through ``Dog``'s one row, and that is
        the rule of a base match -- the names are the base's methods, which is
        what a sub-class that did not change adds to its parent.
        """
        classes = [
            {"name": "Animal", "bases": [], "vftables": [
                {"offset": 0, "methods": ["Animal::speak", "Animal::eat"]}]},
            {"name": "Dog", "bases": ["Animal"], "vftables": [
                {"offset": 0, "methods": ["Dog::speak", "Dog::fetch"]}]},
            {"name": "Puppy", "bases": ["Dog", "Animal"], "vftables": [
                {"offset": 0, "methods": ["Puppy::speak", "Puppy::fetch"]},
                {"offset": 8, "methods": ["Puppy::run", "Puppy::jump"]}]},
        ]
        result, answer = self.plan_for(classes)
        puppy = [entry for entry in answer["matched"] if entry["class"] == "Puppy"]
        self.assertEqual(len(puppy), 2)
        self.assertEqual({entry["tier"] for entry in puppy}, {"base"})
        # one of the two is matched through Dog, the other through Animal: the
        # nearest ancestor whose slot count fits is the one the row comes from
        self.assertEqual({entry["source"]["class"] for entry in puppy},
                         {"Dog", "Animal"})

    def test_a_subclass_with_another_slot_count_is_not_matched(self):
        classes = harness.SI_CLASSES + [
            {"name": "Puppy", "bases": ["Dog", "Animal"], "vftables": [
                {"offset": 0, "methods": ["Puppy::speak", "Puppy::fetch", "Puppy::bark"]}]}]
        result, answer = self.plan_for(classes)
        self.assertEqual([entry["class"] for entry in answer["matched"]], ["Animal", "Dog"])
        puppy = [entry for entry in answer["unmatched"] if entry["class"] == "Puppy"][0]
        self.assertIn("no base class has 3 slots in the port file", puppy["reason"])

    def test_a_subclass_whose_base_hierarchy_disagrees_is_not_matched(self):
        """The port file's Dog derives from a class this database does not know."""
        document = json.loads(json.dumps(self.document))
        for row in document["vftables"]:
            if row["class"] == "Dog":
                row["bases"] = ["Dog", "Animal", "Object"]
        classes = harness.SI_CLASSES + [
            {"name": "Puppy", "bases": ["Dog", "Animal"], "vftables": [
                {"offset": 0, "methods": ["Puppy::speak", "Puppy::fetch"]}]}]
        import pyclassinformer.pci_port as pci_port
        img, result = target_of(classes)
        answer = pci_port.plan(document, result)
        puppy = [entry for entry in answer["unmatched"] if entry["class"] == "Puppy"][0]
        self.assertIn("does not match this database's", puppy["reason"])

    def test_a_class_demangled_differently_is_matched_by_its_mangled_name(self):
        """``Dog`` here and ``class Dog`` there are one class: the mangled name says so."""
        document = json.loads(json.dumps(self.document))
        for row in document["vftables"]:
            if row["class"] == "Dog":
                row["class"] = "class Dog"
        import pyclassinformer.pci_port as pci_port
        img, result = target_of(harness.SI_CLASSES)
        answer = pci_port.plan(document, result)
        dog = [entry for entry in answer["matched"] if entry["class"] == "Dog"][0]
        self.assertEqual(dog["tier"], "mangled")
        self.assertEqual(dog["source"]["class"], "class Dog")
        # the name of the port file is *not* written: it names the wrong spelling
        self.assertEqual([action["name"] for action in dog["actions"]],
                         ["Dog::speak", "Dog::fetch"])
        self.assertIn("1 by the mangled type name", pci_port.format_plan(answer))

    def test_a_differently_spelled_class_counts_its_subobjects_too(self):
        """Two demanglings of one class are still two vftables of one class.

        ``class Dog`` in the port file and ``Dog`` here are the same class
        (the mangled name says so), so the subobjects are counted the same way:
        the row is about the subobject at its own offset, and this database's
        other vftable of the class has no row in the file.
        """
        document = json.loads(json.dumps(self.document))
        for row in document["vftables"]:
            if row["class"] == "Dog":
                row["class"] = "class Dog"
        classes = [
            {"name": "Animal", "bases": [], "vftables": [
                {"offset": 0, "methods": ["Animal::speak", "Animal::eat"]}]},
            {"name": "Dog", "bases": ["Animal"], "vftables": [
                {"offset": 0, "methods": ["Dog::speak", "Dog::fetch"]},
                {"offset": 8, "methods": ["Dog::run", "Dog::jump"]}]},
        ]
        import pyclassinformer.pci_port as pci_port
        img, result = target_of(classes)
        answer = pci_port.plan(document, result)
        dog = [entry for entry in answer["matched"] if entry["class"] == "Dog"]
        self.assertEqual(len(dog), 1)
        self.assertEqual(dog[0]["tier"], "mangled")
        self.assertEqual(dog[0]["source"]["offset"], 0)
        unmatched = [entry for entry in answer["unmatched"]
                     if entry["class"] == "Dog"]
        self.assertEqual(len(unmatched), 1)
        self.assertIn("this one is at offset 0x8", unmatched[0]["reason"])

    def test_a_document_whose_rows_cannot_be_read_is_refused(self):
        """``plan()`` says the sentence instead of raising an exception.

        ``apply_document()`` puts ``document_problem()`` in front of the plan,
        but a preview can be called by a tool that does not, and a row that is
        a number where an object belongs has no field to degrade (round 149).
        """
        import pyclassinformer.pci_port as pci_port
        img, result = target_of(harness.SI_CLASSES)
        for document in ({"format": pci_port.KIND, "format_version": 1,
                          "vftables": [42]},
                         [],
                         "a port file",
                         {"vftables": "two"}):
            answer = pci_port.plan(document, result)
            self.assertTrue(answer["problem"], document)
            self.assertEqual([], answer["matched"])
            self.assertEqual([], answer["unmatched"])
            self.assertIn("nothing can take names",
                          pci_port.format_plan(answer))

    def test_the_sentence_of_an_unreadable_document_is_the_readers(self):
        """One wording for one fact: the reader's sentence, and the apply's.

        A plan that carries a problem is refused by ``apply_plan()`` as well:
        the function that writes is the one that has to say why it did not.
        """
        import pyclassinformer.pci_port as pci_port
        img, result = target_of(harness.SI_CLASSES)
        document = {"format": pci_port.KIND, "format_version": 1,
                    "vftables": [42]}
        answer = pci_port.plan(document, result)
        self.assertEqual("vftable entry 0 is not an object", answer["problem"])
        self.assertEqual(
            "Port plan: nothing can take names: vftable entry 0 is not an "
            "object.", pci_port.format_plan(answer))
        counters, out = harness.capture_stdout(pci_port.apply_plan, answer)
        self.assertIsNone(counters)
        self.assertIn("[PyClassInformer] Warning: this cannot be applied: "
                      "vftable entry 0 is not an object.", out)

    def test_a_mangled_name_that_only_one_side_has_is_no_match(self):
        """Both names have to name the class: one spelling, and it is not here."""
        document = json.loads(json.dumps(self.document))
        for row in document["vftables"]:
            if row["class"] == "Animal":
                row["class"] = "Creature"
                row["mangled"] = ""
        import pyclassinformer.pci_port as pci_port
        img, result = target_of(harness.SI_CLASSES)
        answer = pci_port.plan(document, result)
        self.assertEqual([entry["class"] for entry in answer["matched"]], ["Dog"])
        animal = [entry for entry in answer["unmatched"] if entry["class"] == "Animal"][0]
        self.assertEqual(animal["reason"], "the class is not in the port file")

    def test_a_renamed_record_still_names_a_subclass_through_its_base(self):
        """The class name is the fallback, not the only way: a base still fits."""
        document = json.loads(json.dumps(self.document))
        for row in document["vftables"]:
            if row["class"] == "Dog":
                row["class"] = "class Dog"
                row["mangled"] = ""
        import pyclassinformer.pci_port as pci_port
        img, result = target_of(harness.SI_CLASSES)
        answer = pci_port.plan(document, result)
        dog = [entry for entry in answer["matched"] if entry["class"] == "Dog"][0]
        # Animal has the same number of slots, so every slot of Dog is one of
        # Animal's virtual functions (inherited or overridden: an override keeps
        # the declaration's name), and the name is written under this class.
        # The method part is the *base* class's name for the slot -- "eat" here,
        # while this fixture calls Dog's override "fetch": a base tier match
        # cannot know that a derived class renamed the method of its own build.
        self.assertEqual(dog["tier"], "base")
        self.assertEqual(dog["source"]["class"], "Animal")
        self.assertEqual([action["name"] for action in dog["actions"]],
                         ["Dog::speak", "Dog::eat"])

    def test_a_class_that_is_not_in_the_port_file(self):
        classes = harness.SI_CLASSES + [
            {"name": "Zebra", "bases": [], "vftables": [
                {"offset": 0, "methods": ["Zebra::run"]}]}]
        result, answer = self.plan_for(classes)
        zebra = [entry for entry in answer["unmatched"] if entry["class"] == "Zebra"][0]
        self.assertEqual(zebra["reason"], "the class is not in the port file")

    def test_a_different_slot_count_says_both_counts(self):
        classes = [{"name": "Animal", "bases": [], "vftables": [
            {"offset": 0, "methods": ["a", "b", "c"]}]},
            {"name": "Dog", "bases": ["Animal"], "vftables": [
                {"offset": 0, "methods": ["Dog::speak", "Dog::fetch"]}]}]
        result, answer = self.plan_for(classes)
        animal = [entry for entry in answer["unmatched"] if entry["class"] == "Animal"][0]
        self.assertEqual(animal["reason"], "3 slots here, 2 in the port file")

    def test_a_short_method_list_here_is_not_matched(self):
        import pyclassinformer.pci_port as pci_port
        img, expected = harness.build(harness.SI_CLASSES, x64=True,
                                      extra_setup=stop_a_slot)
        result = harness.quiet(harness.parse, img)
        answer = pci_port.plan(self.document, result)
        animal = [entry for entry in answer["unmatched"]
                  if entry["class"] == "Animal"][0]
        self.assertIn("the method list of this database is short", animal["reason"])
        self.assertIn("method walk stopped at", animal["reason"])

    def test_a_short_method_list_in_the_port_file_is_not_matched(self):
        document = json.loads(json.dumps(self.document))
        for row in document["vftables"]:
            if row["class"] == "Animal":
                row["complete"] = False
                row["walk_stopped_at"] = 0x140003100
        import pyclassinformer.pci_port as pci_port
        img, result = target_of(harness.SI_CLASSES)
        answer = pci_port.plan(document, result)
        animal = [entry for entry in answer["unmatched"] if entry["class"] == "Animal"][0]
        self.assertIn("the method list of the port file is short", animal["reason"])
        self.assertIn("0x140003100", animal["reason"])

    def test_a_list_whose_end_check_raised_in_the_port_file_is_not_matched(self):
        """The other reason a list is not whole, said as itself (round 272).

        A file whose ``complete`` is false because its end check raised does not
        say the file is *short*: it says the slots after the raise may be
        another structure's.  The sentence used to be the short one for both,
        with "an unknown slot" where the address should be.
        """
        document = json.loads(json.dumps(self.document))
        for row in document["vftables"]:
            if row["class"] == "Animal":
                row["complete"] = False
                row["walk_stopped_at"] = None
                row["end_check_failed_at"] = 0x1400030e8
        import pyclassinformer.pci_port as pci_port
        img, result = target_of(harness.SI_CLASSES)
        answer = pci_port.plan(document, result)
        animal = [entry for entry in answer["unmatched"]
                  if entry["class"] == "Animal"][0]
        self.assertIn("may include slots that belong to the next structure",
                      animal["reason"])
        self.assertIn("its end check raised at 0x1400030e8", animal["reason"])
        self.assertNotIn("is short", animal["reason"])
        # the class that is whole is still matched: one row's doubt is not
        # another row's
        self.assertEqual(["Dog"], [row["class"] for row in answer["matched"]])

    def test_the_offset_decides_between_the_vftables_of_a_class(self):
        """Multiple inheritance: offset 0 and offset 8 are different vftables."""
        _img, _result, document = port_of(harness.MI_CLASSES)
        img, result = target_of(harness.MI_CLASSES)
        import pyclassinformer.pci_port as pci_port
        answer = pci_port.plan(document, result)
        derived = [entry for entry in answer["matched"] if entry["class"] == "Derived"]
        self.assertEqual(sorted(entry["source"]["offset"] for entry in derived), [0, 8])
        self.assertEqual([action["name"] for entry in derived
                          for action in entry["actions"]],
                         ["Derived::a1", "Derived::x", "Derived::b1"])

    def test_an_ambiguous_class_is_not_matched(self):
        document = json.loads(json.dumps(self.document))
        record = [row for row in document["vftables"] if row["class"] == "Dog"][0]
        other = json.loads(json.dumps(record))
        other["offset"] = 0
        other["methods"] = [{"name": "Other::x", "method": "x", "pure": False},
                            {"name": "Other::y", "method": "y", "pure": False}]
        document["vftables"].append(other)
        import pyclassinformer.pci_port as pci_port
        img, result = target_of(harness.SI_CLASSES)
        answer = pci_port.plan(document, result)
        dog = [entry for entry in answer["unmatched"] if entry["class"] == "Dog"][0]
        self.assertIn("ambiguous", dog["reason"])

    def test_a_base_that_is_not_in_the_port_file_is_skipped(self):
        """A class absent from the file is not an answer, so the next one is tried."""
        document = json.loads(json.dumps(self.document))
        document["vftables"] = [row for row in document["vftables"]
                                if row["class"] == "Animal"]
        classes = harness.SI_CLASSES + [
            {"name": "Puppy", "bases": ["Dog", "Animal"], "vftables": [
                {"offset": 0, "methods": ["Puppy::speak", "Puppy::fetch"]}]}]
        import pyclassinformer.pci_port as pci_port
        img, result = target_of(classes)
        answer = pci_port.plan(document, result)
        puppy = [entry for entry in answer["matched"] if entry["class"] == "Puppy"][0]
        self.assertEqual(puppy["tier"], "base")
        self.assertEqual(puppy["source"]["class"], "Animal")
        self.assertEqual(puppy["slots"], 2)

    def test_a_class_with_another_hierarchy_is_flagged(self):
        """The same class name is applied, but the difference is said."""
        classes = [{"name": "Animal", "bases": [], "vftables": [
            {"offset": 0, "methods": ["Animal::speak", "Animal::eat"]}]},
            {"name": "Dog", "bases": [], "vftables": [
                {"offset": 0, "methods": ["Dog::speak", "Dog::fetch"]}]}]
        result, answer = self.plan_for(classes)
        dog = [entry for entry in answer["matched"] if entry["class"] == "Dog"][0]
        self.assertEqual(dog["hierarchy_differs"]["here"], ["Dog"])
        self.assertEqual(dog["hierarchy_differs"]["port"], ["Dog", "Animal"])
        animal = [entry for entry in answer["matched"] if entry["class"] == "Animal"][0]
        self.assertNotIn("hierarchy_differs", animal)

    def test_the_plan_is_one_line(self):
        import pyclassinformer.pci_port as pci_port
        result, answer = self.plan_for(harness.SI_CLASSES)
        self.assertEqual(pci_port.format_plan(answer),
                         "Port plan: 2 vftables can take names (2 by class name).")
        self.assertEqual(pci_port.format_plan({"matched": [], "unmatched": []}),
                         "No vftable of this database is in the port file.")

    def test_the_unmatched_are_described(self):
        import pyclassinformer.pci_port as pci_port
        classes = harness.SI_CLASSES + [
            {"name": "Zebra{}".format(i), "bases": [], "vftables": [
                {"offset": 0, "methods": ["Zebra::run"]}]} for i in range(3)]
        result, answer = self.plan_for(classes)
        lines = pci_port.describe_unmatched(answer)
        self.assertEqual(len(lines), 3)
        self.assertIn("Zebra0", lines[0])
        self.assertIn("the class is not in the port file", lines[0])
        self.assertIn("(0x", lines[0])
        # ... and a long list is cut, with the number that was left out
        lines = pci_port.describe_unmatched(answer, limit=1)
        self.assertEqual(len(lines), 2)
        self.assertEqual(lines[1], "and 2 more")


class TestApplying(unittest.TestCase):
    """Writing the names into this database, and what must never happen."""

    def setUp(self):
        _img, _result, self.document = port_of()

    def run_port(self, classes=None, document=None, options=None, dry_run=False):
        import pyclassinformer.pci_port as pci_port
        img, result = target_of(classes or harness.SI_CLASSES)
        counters, out = harness.capture_stdout(
            pci_port.apply_document, document or self.document, result,
            options=options, dry_run=dry_run)
        return img, result, counters, out

    def test_the_names_are_written(self):
        img, result, counters, out = self.run_port()
        self.assertEqual(names_of(result), {"Animal": ["Animal::speak", "Animal::eat"],
                                            "Dog": ["Dog::speak", "Dog::fetch"]})
        self.assertEqual(counters["renamed"], 4)
        self.assertEqual(counters["vftables"], 2)
        self.assertIn("Ported the names of 2 vftables: 4 renamed.", out)

    def test_a_different_hierarchy_is_printed(self):
        """The names are applied anyway, but the difference is a warning."""
        document = json.loads(json.dumps(self.document))
        for row in document["vftables"]:
            if row["class"] == "Dog":
                row["bases"] = ["Dog", "Object"]
        img, result, counters, out = self.run_port(document=document)
        self.assertEqual(names_of(result)["Dog"], ["Dog::speak", "Dog::fetch"])
        # the class itself is not one of the classes it derives from: the list
        # is the base class array, which starts with the class (round 95)
        self.assertIn("[PyClassInformer] Warning: Dog derives from Object in the "
                      "port file and from Animal in this database; its names "
                      "were applied anyway.", out)
        self.assertNotIn("Dog derives from Dog", out)
        self.assertEqual(counters["hierarchy_differs"], 1)
        self.assertIn("1 with another hierarchy.", out)

    def test_a_second_subobject_is_not_named_after_the_first(self):
        """Nothing of the port file reaches a subobject it has no row for.

        The plan counts what the apply counts (round 122), and here the apply
        has nothing for the second subobject -- so the plan must not promise it,
        and the run must not end with names the database refuses for a slot that
        was never the method the file named (round 146).
        """
        classes = [
            {"name": "Animal", "bases": [], "vftables": [
                {"offset": 0, "methods": ["Animal::speak", "Animal::eat"]}]},
            {"name": "Dog", "bases": ["Animal"], "vftables": [
                {"offset": 0, "methods": ["Dog::speak", "Dog::fetch"]},
                {"offset": 8, "methods": ["Dog::run", "Dog::jump"]}]},
        ]
        img, result = target_of(classes)
        import pyclassinformer.pci_port as pci_port
        counters, out = harness.capture_stdout(
            pci_port.apply_document, self.document, result)
        self.assertEqual(counters["renamed"], 4)
        self.assertEqual(counters["unmatched"], 1)
        self.assertNotIn("failed", counters)
        self.assertNotIn("IDA refused the name", out)
        self.assertIn("Port plan: 2 vftables can take names (2 by class name); "
                      "1 cannot.", out)
        import ida_funcs
        import pyclassinformer.pci_port as pci_port
        second = [col for col in result.values()
                  if col.name == "Dog" and col.offset == 8][0]
        # the two functions of the subobject the file has no row for keep the
        # names IDA made (not the names of the primary subobject's methods)
        self.assertEqual([pci_port.is_auto_name(ida_funcs.get_func_name(ea))
                          for ea in second.vfeas], [True, True])

    def test_a_name_in_a_sentence_keeps_the_sentence_on_one_line(self):
        """A port file is text a person can edit, and a name can hold a newline.

        A base class named ``"Ani\\nmal"`` in the file split the hierarchy
        warning into two lines -- the first one starting with
        ``[PyClassInformer] Warning:`` and the second one without the prefix,
        which reads like another message and is not found by a search for the
        prefix (round 145).  The character is shown the way Python spells it.
        """
        document = json.loads(json.dumps(self.document))
        for row in document["vftables"]:
            if row["class"] == "Dog":
                row["bases"] = ["Dog", "Ani\nmal"]
        img, result, counters, out = self.run_port(document=document)
        self.assertEqual(counters["hierarchy_differs"], 1)
        self.assertEqual(counters["renamed"], 4)
        self.assertIn("[PyClassInformer] Warning: Dog derives from Ani\\nmal in the "
                      "port file and from Animal in this database; its names were "
                      "applied anyway.", out)
        # ... and the sentence is one line, with the prefix on it, whatever the
        # file put in the name
        warning = [line for line in out.splitlines() if "derives from" in line]
        self.assertEqual(1, len(warning))
        self.assertTrue(warning[0].startswith("[PyClassInformer] Warning: "))
        for line in out.splitlines():
            self.assertTrue(all(char.isprintable() for char in line), repr(line))

    def test_a_slot_name_with_a_newline_is_not_a_name_here(self):
        """The slot keeps its own name, and no line of the run is torn.

        The name is refused where a name with a space is refused (``not_a_name``
        at compose time), not later and under a different sentence (round 145).
        """
        document = json.loads(json.dumps(self.document))
        for row in document["vftables"]:
            if row["class"] == "Dog":
                row["methods"][0]["name"] = "Dog::speak\nsecond"
        img, result, counters, out = self.run_port(document=document)
        self.assertEqual(counters["not_a_name"], 1)
        self.assertNotIn("no_name", counters)
        self.assertEqual(counters["renamed"], 3)
        import pyclassinformer.pci_port as pci_port
        self.assertTrue(pci_port.is_auto_name(names_of(result)["Dog"][0]))
        self.assertEqual(names_of(result)["Dog"][1], "Dog::fetch")
        for line in out.splitlines():
            self.assertTrue(all(char.isprintable() for char in line), repr(line))

    def test_the_sentence_that_names_a_refused_name_keeps_to_one_line(self):
        """``refusal_sentence()`` names a name, so it shows one that fits a line."""
        import pyclassinformer.msvc_rtti as msvc_rtti
        import pyclassinformer.pci_port as pci_port
        self.assertEqual("Dog::speak\\nsecond",
                         msvc_rtti.shown("Dog::speak\nsecond"))
        self.assertEqual("Dog::speak", msvc_rtti.shown("Dog::speak"))
        # a printable character is shown as it is, whatever it is: a name IDA
        # may refuse is still the name the file has, and hiding its letters
        # would be a lie about the file
        self.assertEqual("\u540d\u524d::speak",
                         msvc_rtti.shown("\u540d\u524d::speak"))
        for reason, signatures in (("not_a_name", None),
                                   ("other_signature", ("@UEAAXXZ", "@UEAAXH@Z"))):
            text = pci_port.refusal_sentence(reason, "Dog::speak\nsecond",
                                             0x140001000, signatures)
            self.assertNotIn("\n", text)
            self.assertIn("Dog::speak\\nsecond", text)

    def test_a_root_class_in_the_file_derives_from_no_class(self):
        """The other way round: the file says root, this database has a base."""
        document = json.loads(json.dumps(self.document))
        for row in document["vftables"]:
            if row["class"] == "Dog":
                row["bases"] = ["Dog"]
        img, result, counters, out = self.run_port(document=document)
        self.assertEqual(names_of(result)["Dog"], ["Dog::speak", "Dog::fetch"])
        self.assertIn("[PyClassInformer] Warning: Dog derives from no class in the "
                      "port file and from Animal in this database; its names were "
                      "applied anyway.", out)
        self.assertEqual(counters["hierarchy_differs"], 1)

    def test_the_hierarchy_warnings_are_cut_after_five(self):
        import pyclassinformer.pci_port as pci_port
        document = json.loads(json.dumps(self.document))
        classes = []
        for i in range(7):
            name = "Class{}".format(i)
            classes.append({"name": name, "bases": ["Animal"], "vftables": [
                {"offset": 0, "methods": [name + "::speak", name + "::eat"]}]})
        img, result = target_of(classes)
        for name in ["Class{}".format(i) for i in range(7)]:
            row = json.loads(json.dumps(document["vftables"][0]))
            row["class"] = name
            row["bases"] = [name, "Object"]
            row["methods"] = [{"name": name + "::speak", "method": "speak", "pure": False},
                              {"name": name + "::eat", "method": "eat", "pure": False}]
            document["vftables"].append(row)
        counters, out = harness.capture_stdout(pci_port.apply_document, document, result)
        self.assertEqual(counters["hierarchy_differs"], 7)
        self.assertEqual(out.count("derives from"), pci_port.MAX_WARNINGS)
        self.assertIn("[PyClassInformer] Warning: and 2 more classes with another "
                      "hierarchy.", out)

    def test_a_name_of_the_analyst_is_kept(self):
        import ida_funcs
        import ida_name
        img, result = target_of(harness.SI_CLASSES)
        dog = [col for col in result.values() if col.name == "Dog"][0]
        ida_name.set_name(dog.vfeas[0], "Mine", ida_name.SN_FORCE)
        import pyclassinformer.pci_port as pci_port
        counters, out = harness.capture_stdout(
            pci_port.apply_document, self.document, result)
        self.assertEqual(ida_funcs.get_func_name(dog.vfeas[0]), "Mine")
        self.assertEqual(counters["kept"], 1)
        self.assertEqual(counters["renamed"], 3)
        self.assertIn("1 kept their name", out)

    def test_force_replaces_it(self):
        import ida_funcs
        import ida_name
        img, result = target_of(harness.SI_CLASSES)
        dog = [col for col in result.values() if col.name == "Dog"][0]
        ida_name.set_name(dog.vfeas[0], "Mine", ida_name.SN_FORCE)
        import pyclassinformer.pci_port as pci_port
        counters, out = harness.capture_stdout(
            pci_port.apply_document, self.document, result,
            options=pci_port.port_options(force=True))
        self.assertEqual(ida_funcs.get_func_name(dog.vfeas[0]), "Dog::speak")
        self.assertEqual(counters["renamed"], 4)
        self.assertNotIn("kept", counters)

    def test_a_second_run_writes_nothing(self):
        import pyclassinformer.pci_port as pci_port
        img, result = target_of(harness.SI_CLASSES)
        harness.quiet(pci_port.apply_document, self.document, result)
        before = names_of(result)
        counters, out = harness.capture_stdout(
            pci_port.apply_document, self.document, result)
        self.assertEqual(names_of(result), before)
        self.assertEqual(counters["same"], 4)
        self.assertNotIn("renamed", counters)

    def test_a_slot_that_is_not_a_function(self):
        import ida_funcs
        img, result = target_of(harness.SI_CLASSES)
        dog = [col for col in result.values() if col.name == "Dog"][0]
        ida_funcs.del_func(dog.vfeas[0])
        import pyclassinformer.pci_port as pci_port
        counters, out = harness.capture_stdout(
            pci_port.apply_document, self.document, result)
        self.assertEqual(counters["no_function"], 1)
        self.assertIn("1 not in a function", out)

    def test_add_funcs_creates_the_function(self):
        import ida_funcs
        img, result = target_of(harness.SI_CLASSES)
        dog = [col for col in result.values() if col.name == "Dog"][0]
        ida_funcs.del_func(dog.vfeas[0])
        import pyclassinformer.pci_port as pci_port
        counters, out = harness.capture_stdout(
            pci_port.apply_document, self.document, result,
            options=pci_port.port_options(add_funcs=True))
        self.assertIsNotNone(ida_funcs.get_func(dog.vfeas[0]))
        self.assertEqual(ida_funcs.get_func_name(dog.vfeas[0]), "Dog::speak")
        self.assertNotIn("no_function", counters)
        # the function that can be read back is the fact, and the line says it
        self.assertEqual(counters["added"], 1)
        self.assertIn("1 function added", out)

    def test_a_function_ida_refuses_to_make_is_not_counted(self):
        """``add_func()`` answers a bool; a refusal leaves the slot as it was.

        The preview counts the function a run *would* make, and IDA is the one
        that decides: a refusal -- an address inside another function is the case
        a real IDA refuses -- is a ``not in a function`` line and no ``added``,
        so the preview's ``1 function added`` is a promise only IDA can keep
        (round 132).
        """
        import ida_funcs
        import pyclassinformer.pci_port as pci_port
        img, result = target_of(harness.SI_CLASSES)
        dog = [col for col in result.values() if col.name == "Dog"][0]
        ida_funcs.del_func(dog.vfeas[0])
        def no(ea):
            return False
        saved = ida_funcs.add_func
        ida_funcs.add_func = no
        try:
            counters, out = harness.capture_stdout(
                pci_port.apply_document, self.document, result,
                options=pci_port.port_options(add_funcs=True))
        finally:
            ida_funcs.add_func = saved
        self.assertIsNone(ida_funcs.get_func(dog.vfeas[0]))
        self.assertNotIn("added", counters)
        self.assertEqual(counters["no_function"], 1)
        self.assertEqual(counters["renamed"], 3)
        self.assertIn("3 renamed, 1 not in a function", out)

    def test_a_function_made_that_cannot_be_read_keeps_its_own_name(self):
        """``add_func()`` answered; the read-back raised: no rename, and a line.

        The function a run made is the fact the counter is about, and asking
        about it can raise like any other SDK call (rounds 98-102).  The slot
        keeps its own name and the run says why, on the address it made.
        """
        import ida_funcs
        import pyclassinformer.ida_compat as ida_compat
        import pyclassinformer.pci_port as pci_port
        img, result = target_of(harness.SI_CLASSES)
        dog = [col for col in result.values() if col.name == "Dog"][0]
        ida_funcs.del_func(dog.vfeas[0])
        made = {"yes": False}
        real_start = ida_compat.func_start
        def start(ea):
            if made["yes"] and ea == dog.vfeas[0]:
                raise RuntimeError("gone")
            return real_start(ea)
        def add(ea):
            made["yes"] = True
            return True
        saved_start, saved_add = ida_compat.func_start, ida_funcs.add_func
        ida_compat.func_start, ida_funcs.add_func = start, add
        try:
            counters, out = harness.capture_stdout(
                pci_port.apply_document, self.document, result,
                options=pci_port.port_options(add_funcs=True))
        finally:
            ida_compat.func_start, ida_funcs.add_func = saved_start, saved_add
        self.assertNotIn("added", counters)
        self.assertNotIn("no_function", counters)
        self.assertEqual(counters["raised"], 1)
        self.assertEqual(counters["renamed"], 3)
        self.assertIn("the function just made at ", out)
        self.assertIn("could not be asked about (RuntimeError: gone)", out)

    def test_a_dry_run_does_not_promise_a_rename_of_a_name_that_stays(self):
        """The file's name is already at the address: the run says ``same``.

        A function deleted and made again keeps its name -- ``del_func()`` does
        not remove it -- so an import after an import meets its own work.  The
        preview asked no question about that name and counted a rename (round
        133); now it asks the question the run would ask, so the two agree.
        """
        import ida_funcs
        import ida_name
        import pyclassinformer.pci_port as pci_port
        img, result = target_of(harness.SI_CLASSES)
        dog = [col for col in result.values() if col.name == "Dog"][0]
        ida_funcs.del_func(dog.vfeas[0])
        ida_name.set_name(dog.vfeas[0], "Dog::speak", ida_name.SN_NOWARN)
        counters, out = harness.capture_stdout(
            pci_port.apply_document, self.document, result,
            options=pci_port.port_options(add_funcs=True), dry_run=True)
        self.assertEqual(counters["same"], 1)
        self.assertEqual(counters["renamed"], 3)
        self.assertEqual(counters["added"], 1)
        self.assertIn("Would port the names of 2 vftables: 3 renamed, "
                      "1 already named, 1 function added.", out)
        written, out = harness.capture_stdout(
            pci_port.apply_document, self.document, result,
            options=pci_port.port_options(add_funcs=True))
        self.assertEqual(counters, written)
        self.assertIn("3 renamed, 1 already named, 1 function added.", out)

    def test_a_dry_run_counts_a_name_two_slots_want_as_taken(self):
        """Two slots that would take one name: the preview says whose it is.

        A port file can name two slots the same way -- a hand-edited file, a
        class whose two methods the demangler reads alike -- and only the first
        of them can have it: ``set_name()`` answers 0 for a name another item
        holds (name.hpp:49) and this tool never passes ``SN_FORCE``, whose
        variation would be a name nobody asked for (``:81``).  Both slots here
        are in no function, so the preview is also in the branch that *makes*
        functions: it has written nothing to the database and the name it would
        have written lives in its own bookkeeping (round 269 found the branch
        unreached -- the two slots of one class with one name and ``add_funcs``
        is what enters it).
        """
        import copy
        import ida_funcs
        import pyclassinformer.pci_port as pci_port
        document = copy.deepcopy(self.document)
        dog = [row for row in document["vftables"] if row["class"] == "Dog"][0]
        dog["methods"][0]["name"] = "Dog::speak"
        dog["methods"][1]["name"] = "Dog::speak"
        img, result = target_of(harness.SI_CLASSES)
        column = [col for col in result.values() if col.name == "Dog"][0]
        for vfea in column.vfeas:
            ida_funcs.del_func(vfea)
        options = pci_port.port_options(add_funcs=True)
        preview, said = harness.capture_stdout(
            pci_port.apply_document, document, result,
            options=options, dry_run=True)
        self.assertEqual(preview["taken"], 1, said)
        self.assertEqual(preview["renamed"], 3, said)
        self.assertEqual(preview["added"], 2, said)
        self.assertIn("the name Dog::speak is already the name of the item at "
                      "{:#x}".format(column.vfeas[0]), said)
        # the run makes the same count -- it has written the name, so it reads
        # it out of the database instead of out of its own bookkeeping
        written, said = harness.capture_stdout(
            pci_port.apply_document, document, result, options=options)
        self.assertEqual(preview, written, said)
        self.assertEqual("Dog::speak", ida_funcs.get_func_name(column.vfeas[0]))

    def test_a_preview_knows_a_name_an_earlier_slot_freed(self):
        """The preview must not refuse a name the run can write.

        The tool writes the names in the order of the slots and never deletes
        one, so a name a *later* slot wants is free when an earlier slot has
        renamed the function that held it.  A preview has written nothing: the
        database still shows the old name at that address, and reading only the
        database would count a refusal the run does not make (round 269).
        """
        import copy
        import ida_name
        import pyclassinformer.pci_port as pci_port
        document = copy.deepcopy(self.document)
        animal = [row for row in document["vftables"] if row["class"] == "Animal"][0]
        # the second slot wants the name the first slot's function holds now
        animal["methods"][1]["name"] = "Old::name"
        img, result = target_of(harness.SI_CLASSES)
        column = [col for col in result.values() if col.name == "Animal"][0]
        self.assertTrue(ida_name.set_name(column.vfeas[0], "Old::name",
                                          ida_name.SN_NOWARN))
        self.assertTrue(ida_name.set_name(column.vfeas[1], "Old::other",
                                          ida_name.SN_NOWARN))
        options = pci_port.port_options(force=True)
        preview, said = harness.capture_stdout(
            pci_port.apply_document, document, result,
            options=options, dry_run=True)
        self.assertEqual(0, preview.get("taken", 0), said)
        self.assertEqual(preview["renamed"], 4, said)
        written, said = harness.capture_stdout(
            pci_port.apply_document, document, result, options=options)
        self.assertEqual(preview, written, said)
        import ida_funcs
        self.assertEqual("Old::name", ida_funcs.get_func_name(column.vfeas[1]))

    def test_two_addresses_are_one_item_when_they_are_one_function(self):
        """``_same_item()``: a name belongs to an item, not to an address.

        A vftable slot may point past the start of a function chunk
        (``get_func_flags()`` takes any address in one, funcs.hpp:881), so the
        address that holds a name and the address a slot names can be two
        addresses of one function -- and then the name is the slot's own and not
        another item's.  Two addresses outside any function are two items even
        when they are equal only by accident, which is why the equality is asked
        first (round 269).
        """
        import pyclassinformer.pci_port as pci_port
        img, result = target_of(harness.SI_CLASSES)
        column = [col for col in result.values() if col.name == "Dog"][0]
        first, second = column.vfeas[0], column.vfeas[1]
        self.assertTrue(pci_port._same_item(first, first))
        self.assertFalse(pci_port._same_item(first, second))
        # an address inside the function is the same item as its start
        import ida_funcs
        start = ida_funcs.get_func_start(first)
        self.assertTrue(pci_port._same_item(first, start + 1))
        self.assertFalse(pci_port._same_item(first, start + 0x1000))

    def test_an_ida_that_raises_when_asked_whose_a_name_is(self):
        """``get_name_ea()`` is an SDK call like any other and can raise.

        A raise is "cannot tell", not "free": the tool goes on and asks IDA to
        write, which is what it did before round 269 and what the counters then
        say -- ``failed``, with the sentence about the name IDA refused.  A
        silent ``taken`` for an answer nobody got would be a refusal invented by
        this side of the call.
        """
        import copy
        import ida_name
        import pyclassinformer.pci_port as pci_port
        document = copy.deepcopy(self.document)
        dog = [row for row in document["vftables"] if row["class"] == "Dog"][0]
        dog["methods"][1]["name"] = dog["methods"][0]["name"]
        img, result = target_of(harness.SI_CLASSES)
        saved = ida_name.get_name_ea

        def refusing(_ea, _name):
            raise RuntimeError("no name table")

        ida_name.get_name_ea = refusing
        try:
            counters, said = harness.capture_stdout(
                pci_port.apply_document, document, result)
        finally:
            ida_name.get_name_ea = saved
        self.assertNotIn("taken", counters)
        self.assertEqual(1, counters["failed"], said)
        self.assertIn("IDA refused the name", said)

    def test_a_dry_run_does_not_promise_to_replace_an_analysts_name(self):
        """An analyst's name at the address stays; the preview says ``kept``.

        The rule of round 83 is that a name IDA did not make is never replaced
        without asking, and a preview that counts a rename over it promises the
        one write the tool refuses to make.
        """
        import ida_funcs
        import ida_name
        import pyclassinformer.pci_port as pci_port
        img, result = target_of(harness.SI_CLASSES)
        dog = [col for col in result.values() if col.name == "Dog"][0]
        ida_funcs.del_func(dog.vfeas[0])
        ida_name.set_name(dog.vfeas[0], "my_own_helper", ida_name.SN_NOWARN)
        counters, out = harness.capture_stdout(
            pci_port.apply_document, self.document, result,
            options=pci_port.port_options(add_funcs=True), dry_run=True)
        self.assertEqual(counters["kept"], 1)
        self.assertEqual(counters["renamed"], 3)
        self.assertIn("3 renamed, 1 kept their name, 1 function added.", out)
        written, out = harness.capture_stdout(
            pci_port.apply_document, self.document, result,
            options=pci_port.port_options(add_funcs=True))
        self.assertEqual(counters, written)
        self.assertEqual("my_own_helper", ida_name.get_short_name(dog.vfeas[0]))

    def test_a_preview_says_a_signature_kept_the_name_of_a_made_function(self):
        """The third answer a run can give about a name: another method here."""
        import ida_funcs
        import ida_name
        import pyclassinformer.pci_port as pci_port
        img, result = target_of(harness.SI_CLASSES)
        dog = [col for col in result.values() if col.name == "Dog"][0]
        ida_funcs.del_func(dog.vfeas[0])
        ida_name.set_name(dog.vfeas[0], "my_own_helper", ida_name.SN_NOWARN)
        answer = pci_port.plan(self.document, result)
        marked = 0
        for entry in answer["matched"]:
            for action in entry["actions"]:
                if action["ea"] == dog.vfeas[0]:
                    action["other_signature"] = True
                    action["signature_here"] = "@UEAAXH@Z"
                    action["signature_there"] = "@UEAAXXZ"
                    marked += 1
        self.assertEqual(marked, 1)
        counters, out = harness.capture_stdout(
            pci_port.apply_plan, answer,
            pci_port.port_options(add_funcs=True), dry_run=True)
        self.assertEqual(counters["other_signature"], 1)
        self.assertNotIn("kept", counters)
        self.assertIn("the slot at {:#x} holds a method with the signature "
                      "@UEAAXH@Z here and @UEAAXXZ in the port file".format(
                          dog.vfeas[0]), out)
        written, _out = harness.capture_stdout(
            pci_port.apply_plan, answer, pci_port.port_options(add_funcs=True))
        self.assertEqual(counters, written)

    def test_a_preview_counts_one_function_for_two_slots(self):
        """Two slots with one implementation: one function, and one name each."""
        import ida_funcs
        import pyclassinformer.pci_port as pci_port
        document = self.document
        img, expected = harness.build(harness.SI_CLASSES, x64=True,
                                      name_functions=False,
                                      extra_setup=share_a_slot)
        result = harness.quiet(harness.parse, img)
        animal = [col for col in result.values() if col.name == "Animal"][0]
        self.assertEqual([animal.vfeas[0]] * 2, list(animal.vfeas))
        ida_funcs.del_func(animal.vfeas[0])
        counters, out = harness.capture_stdout(
            pci_port.apply_document, document, result,
            options=pci_port.port_options(add_funcs=True), dry_run=True)
        self.assertEqual(counters["added"], 1)
        self.assertEqual(counters["renamed"], 3)
        self.assertEqual(counters["kept"], 1)
        self.assertIn("3 renamed, 1 kept their name, 1 function added.", out)
        written, out = harness.capture_stdout(
            pci_port.apply_document, document, result,
            options=pci_port.port_options(add_funcs=True))
        self.assertEqual(counters, written)

    def test_a_preview_counts_one_flag_for_one_function(self):
        """The library flag belongs to the function: two slots, one flag."""
        import pyclassinformer.pci_port as pci_port
        document = json.loads(json.dumps(self.document))
        for row in document["vftables"]:
            row["library"] = True
        img, expected = harness.build(harness.SI_CLASSES, x64=True,
                                      name_functions=False,
                                      extra_setup=share_a_slot)
        result = harness.quiet(harness.parse, img)
        counters, out = harness.capture_stdout(
            pci_port.apply_document, document, result,
            options=pci_port.port_options(add_funcs=True), dry_run=True)
        # Animal's two slots are one function; Dog's two are two more, and
        # every class is library code here: three functions, three flags
        self.assertEqual(counters["library"], 3)
        self.assertIn("3 marked library", out)
        written, _out = harness.capture_stdout(
            pci_port.apply_document, document, result,
            options=pci_port.port_options(add_funcs=True))
        self.assertEqual(counters, written)

    def test_a_preview_does_not_promise_a_rename_of_a_shared_function(self):
        """One function in two classes: the second name is kept, not written.

        The run writes ``Animal::speak`` for the first slot and then finds its
        own name at the second slot of another class, so ``Dog::speak`` stays
        where it is -- and the preview said two renames (round 133).
        """
        import pyclassinformer.pci_port as pci_port
        img, expected = harness.build(harness.SI_CLASSES, x64=True,
                                      name_functions=False,
                                      extra_setup=share_between_classes)
        result = harness.quiet(harness.parse, img)
        counters, out = harness.capture_stdout(
            pci_port.apply_document, self.document, result, dry_run=True)
        self.assertEqual(counters["renamed"], 3)
        self.assertEqual(counters["kept"], 1)
        self.assertIn("3 renamed, 1 kept their name.", out)
        written, _out = harness.capture_stdout(
            pci_port.apply_document, self.document, result)
        self.assertEqual(counters, written)

    def test_a_dry_run_makes_no_function(self):
        """``add_func()`` is a write, and "writes nothing" is the whole promise.

        ``apply_plan()``'s docstring says a dry run "counts what it *would* do and
        writes nothing", and the option that makes a function for a slot called
        ``add_func()`` before it looked at ``dry_run``: a preview of a run with
        that option on created the function (round 132).  It is counted now --
        the address is the function a run would make, and the plan knows the name
        it would write there -- so, when IDA makes the function, the preview's
        numbers are the apply's numbers.
        """
        import ida_funcs
        import pyclassinformer.pci_port as pci_port
        img, result = target_of(harness.SI_CLASSES)
        dog = [col for col in result.values() if col.name == "Dog"][0]
        ida_funcs.del_func(dog.vfeas[0])
        counters, out = harness.capture_stdout(
            pci_port.apply_document, self.document, result,
            options=pci_port.port_options(add_funcs=True), dry_run=True)
        self.assertIsNone(ida_funcs.get_func(dog.vfeas[0]))
        self.assertEqual(counters["added"], 1)
        self.assertEqual(counters["renamed"], 4)
        self.assertIn("Would port the names of 2 vftables: 4 renamed, 1 function added.", out)
        # the same run, writing this time: the numbers of the preview are its own
        written, out = harness.capture_stdout(
            pci_port.apply_document, self.document, result,
            options=pci_port.port_options(add_funcs=True))
        self.assertIsNotNone(ida_funcs.get_func(dog.vfeas[0]))
        self.assertEqual(counters, written)
        self.assertIn("Ported the names of 2 vftables: 4 renamed, 1 function added.", out)

    def test_a_dry_run_counts_the_flag_of_the_function_it_would_make(self):
        """The flag goes on right after the function is made; the preview says so."""
        import ida_funcs
        import pyclassinformer.pci_port as pci_port
        document = json.loads(json.dumps(self.document))
        for row in document["vftables"]:
            row["library"] = row["class"] == "Dog"
        img, result = target_of(harness.SI_CLASSES)
        dog = [col for col in result.values() if col.name == "Dog"][0]
        ida_funcs.del_func(dog.vfeas[0])
        counters, out = harness.capture_stdout(
            pci_port.apply_document, document, result,
            options=pci_port.port_options(add_funcs=True), dry_run=True)
        self.assertIsNone(ida_funcs.get_func(dog.vfeas[0]))
        self.assertEqual(counters["added"], 1)
        self.assertEqual(counters["library"], 2)
        self.assertIn("1 function added, 2 marked library", out)
        # without the option that makes the function, nothing would be marked
        # there: the slot is not in a function, and the counter says so
        import importlib
        harness.reset_modules()
        pci_port = importlib.import_module("pyclassinformer.pci_port")
        img, result = target_of(harness.SI_CLASSES)
        dog = [col for col in result.values() if col.name == "Dog"][0]
        ida_funcs.del_func(dog.vfeas[0])
        counters, out = harness.capture_stdout(
            pci_port.apply_document, document, result, dry_run=True)
        self.assertEqual(counters["library"], 1)
        self.assertEqual(counters["no_function"], 1)
        self.assertNotIn("added", counters)

    def test_a_pure_slot_is_left_alone(self):
        classes = [{"name": "Animal", "bases": [], "vftables": [
            {"offset": 0, "methods": ["Animal::speak", "_purecall"]}]},
            {"name": "Dog", "bases": ["Animal"], "vftables": [
                {"offset": 0, "methods": ["Dog::speak", "Dog::fetch"]}]}]
        _img, _result, document = port_of(classes)
        import ida_funcs
        import pyclassinformer.pci_port as pci_port
        img, result = target_of(classes)
        animal = [col for col in result.values() if col.name == "Animal"][0]
        self.img_names = {"purecall_slot": ida_funcs.get_func_name(animal.vfeas[1])}
        counters, out = harness.capture_stdout(
            pci_port.apply_document, document, result)
        self.assertEqual(counters["pure"], 1)
        # one slot is one *slot*, not "1 pure slots"
        self.assertIn("1 pure slot.", out)
        self.assertNotIn("1 pure slots", out)
        # the slot holds the CRT's stub, which belongs to no class: it is not
        # renamed to a method of this class
        animal = [col for col in result.values() if col.name == "Animal"][0]
        self.assertEqual(ida_funcs.get_func_name(animal.vfeas[1]),
                         self.img_names["purecall_slot"])

    def test_a_library_class_marks_its_functions(self):
        import ida_funcs
        document = json.loads(json.dumps(self.document))
        for row in document["vftables"]:
            row["library"] = row["class"] == "Dog"
        img, result, counters, out = self.run_port(document=document)
        dog = [col for col in result.values() if col.name == "Dog"][0]
        for ea in dog.vfeas:
            self.assertTrue(ida_funcs.get_func(ea).flags & ida_funcs.FUNC_LIB)
        self.assertEqual(counters["library"], 2)
        self.assertIn("2 marked library", out)

    def test_the_library_flag_goes_to_the_function_not_the_slot(self):
        """``set_func_flags()`` takes "start address of the function chunk" (funcs.hpp:913).

        A vftable slot is usually the first instruction of its function, and then
        the two addresses are the same one.  A slot that points into the middle of
        a function -- a thunk, a body two methods share -- is not, and the model
        accepted the slot address for both calls, so no test could tell the two
        apart (round 84).
        """
        import ida_funcs
        import ida_name
        import pyclassinformer.pci_port as pci_port
        document = json.loads(json.dumps(self.document))
        for row in document["vftables"]:
            row["library"] = row["class"] == "Dog"
        img, result = target_of(harness.SI_CLASSES)
        dog = [col for col in result.values() if col.name == "Dog"][0]
        # the first slot now points four bytes into its function; the second one
        # still points at the start, so the counter has both kinds in it.  The
        # function in front of the slot is shortened first, or add_func() finds
        # an address that is already inside a function and does nothing
        slot = dog.vfeas[0]
        before = ida_funcs.get_func(slot - 4)
        before.end_ea = slot - 4
        ida_funcs.update_func(before)
        ida_funcs.del_func(slot)
        self.assertTrue(ida_funcs.add_func(slot - 4, slot + 4))
        counters, out = harness.capture_stdout(
            pci_port.apply_document, document, result)
        self.assertTrue(ida_funcs.get_func_flags(slot - 4) & ida_funcs.FUNC_LIB)
        self.assertEqual(counters["library"], 2)
        # the name went to the function's start, never to the slot
        self.assertEqual(ida_name.get_name(slot - 4), "Dog::speak")
        self.assertNotEqual(ida_name.get_name(slot), "Dog::speak")

    def test_a_library_flag_ida_refuses_is_counted(self):
        """The flag is written through ida_funcs.set_func_flags (funcs.hpp:917)."""
        import ida_funcs
        document = json.loads(json.dumps(self.document))
        for row in document["vftables"]:
            row["library"] = row["class"] == "Dog"
        saved = ida_funcs.set_func_flags
        ida_funcs.set_func_flags = lambda *args: False
        try:
            img, result, counters, out = self.run_port(document=document)
        finally:
            ida_funcs.set_func_flags = saved
        dog = [col for col in result.values() if col.name == "Dog"][0]
        for ea in dog.vfeas:
            self.assertFalse(ida_funcs.get_func(ea).flags & ida_funcs.FUNC_LIB)
        self.assertNotIn("library", counters)
        self.assertEqual(counters["failed"], 2)
        self.assertIn("IDA refused to mark the function at {:#x} as a library "
                      "function; it is still user code.".format(dog.vfeas[0]), out)

    def test_a_library_class_marks_the_slots_the_file_has_no_name_for(self):
        """The flag says the function is library code; the name is another question.

        It used to be written inside the loop that writes names, so a slot the
        port file has no name for stayed user code -- while the classifier marks
        the flag before it looks at the name (``rename_func()``), so the two
        paths said different things about the same class (round 131).
        """
        import ida_funcs
        document = json.loads(json.dumps(self.document))
        for row in document["vftables"]:
            row["library"] = row["class"] == "Dog"
            if row["class"] == "Dog":
                row["methods"][0]["name"] = ""
        img, result, counters, out = self.run_port(document=document)
        dog = [col for col in result.values() if col.name == "Dog"][0]
        self.assertEqual([True, True],
                         [bool(ida_funcs.get_func_flags(ea) & ida_funcs.FUNC_LIB)
                          for ea in dog.vfeas])
        self.assertEqual(counters["library"], 2)
        self.assertEqual(counters["no_name"], 1)
        self.assertIn("3 renamed, 1 had no name in the port file, 2 marked library.", out)

    def test_a_pure_slot_of_a_library_class_is_still_a_function_of_it(self):
        """The CRT stub belongs to no class, and the function is still library code."""
        import ida_funcs
        document = json.loads(json.dumps(self.document))
        for row in document["vftables"]:
            row["library"] = True
            if row["class"] == "Animal":
                row["methods"][1]["pure"] = True
        img, result, counters, out = self.run_port(document=document)
        animal = [col for col in result.values() if col.name == "Animal"][0]
        # slot 1 of Animal is the pure one
        self.assertTrue(ida_funcs.get_func_flags(animal.vfeas[1]) & ida_funcs.FUNC_LIB)
        self.assertEqual(counters["pure"], 1)
        self.assertEqual(counters["library"], 4)

    def test_a_dry_run_says_the_flags_it_would_set(self):
        """A dry run that says nothing about the flags hides half of what it would do."""
        import ida_funcs
        document = json.loads(json.dumps(self.document))
        for row in document["vftables"]:
            row["library"] = row["class"] == "Dog"
        img, result, counters, out = self.run_port(document=document, dry_run=True)
        dog = [col for col in result.values() if col.name == "Dog"][0]
        self.assertEqual([False, False],
                         [bool(ida_funcs.get_func_flags(ea) & ida_funcs.FUNC_LIB)
                          for ea in dog.vfeas])
        self.assertEqual(counters["library"], 2)
        self.assertIn("Would port the names of 2 vftables: 4 renamed, 2 marked library.", out)

    def test_a_slot_with_no_function_is_not_a_library_mark(self):
        """An address that holds no function is counted once, by the pass that names."""
        import ida_funcs
        document = json.loads(json.dumps(self.document))
        for row in document["vftables"]:
            row["library"] = row["class"] == "Dog"
        img, result = target_of(harness.SI_CLASSES)
        dog = [col for col in result.values() if col.name == "Dog"][0]
        ida_funcs.del_func(dog.vfeas[1])
        import pyclassinformer.pci_port as pci_port
        counters, out = harness.capture_stdout(pci_port.apply_document, document, result)
        self.assertEqual(counters["no_function"], 1)
        self.assertEqual(counters["library"], 1)
        # and nothing was asked of the address: it holds no function, so the
        # flag pass has nothing to read or to write there
        self.assertNotIn("raised", counters)
        self.assertNotIn("failed", counters)
        self.assertNotIn("could not be read", out)

    def test_a_name_check_that_raises_lets_ida_decide(self):
        """``is_ident()`` documents an answer (name.hpp:233); an IDA that cannot
        answer writes the name without ``SN_NOCHECK`` and refuses what it will
        not keep -- which is a counted refusal, not a traceback (round 99)."""
        import ida_name
        import pyclassinformer.pci_port as pci_port
        def boom(name):
            raise RuntimeError("no ida.cfg")
        saved = ida_name.is_ident
        pci_port._IDENT_SAID.clear()
        ida_name.is_ident = boom
        try:
            img, result, counters, out = self.run_port()
        finally:
            ida_name.is_ident = saved
            pci_port._IDENT_SAID.clear()
        self.assertEqual(counters["renamed"], 4)
        self.assertIn("[PyClassInformer] Warning: IDA could not answer whether "
                      "the characters of a name are allowed (RuntimeError: no "
                      "ida.cfg), so every name is written and IDA refuses the "
                      "ones it will not keep.", out)
        # one line per session, not one per slot
        self.assertEqual(out.count("could not answer whether the characters"),
                         1)

    def test_a_name_call_that_raises_is_a_sentence(self):
        """An API that raises is not a name that was written, and not a crash.

        ``set_name()`` documents its *return* (name.hpp:49); what it does when
        it raises is nothing a menu action can show the analyst, and a raise in
        the middle of a run would leave the database half named with no summary
        at all (round 98).
        """
        import ida_name
        def boom(*args, **kwargs):
            raise RuntimeError("boom")
        saved = ida_name.set_name
        ida_name.set_name = boom
        try:
            img, result, counters, out = self.run_port()
        finally:
            ida_name.set_name = saved
        self.assertNotIn("renamed", counters)
        self.assertEqual(counters["raised"], 4)
        self.assertNotIn("failed", counters)
        self.assertIn("[PyClassInformer] Warning: IDA raised RuntimeError: boom "
                      "while naming the function at ", out)
        self.assertIn("Ported the names of 2 vftables: 4 raised an exception.", out)

    def test_a_name_that_cannot_be_read_back_is_not_counted(self):
        """The read-back is the fact the counter is about, and it can fail too."""
        import ida_name
        def boom(*args, **kwargs):
            raise RuntimeError("no name")
        saved = ida_name.get_name
        ida_name.get_name = boom
        try:
            img, result, counters, out = self.run_port()
        finally:
            ida_name.get_name = saved
        self.assertNotIn("renamed", counters)
        self.assertEqual(counters["raised"], 4)
        self.assertIn("was written but cannot be read back (RuntimeError: no "
                      "name), so this run does not count it as renamed.", out)

    def test_a_function_question_that_raises_is_a_sentence(self):
        """``func_start()`` is an SDK call like any other: it can raise."""
        import pyclassinformer.ida_compat as ida_compat
        def boom(ea):
            raise RuntimeError("no functions")
        saved = ida_compat.func_start
        ida_compat.func_start = boom
        try:
            img, result, counters, out = self.run_port()
        finally:
            ida_compat.func_start = saved
        self.assertNotIn("renamed", counters)
        self.assertEqual(counters["raised"], 4)
        self.assertIn("could not be asked about (RuntimeError: no functions), so "
                      "its slot keeps its own name.", out)

    def test_making_a_function_that_raises_is_a_sentence(self):
        """``add_func()`` with the option on: a raise is not a new function."""
        import ida_funcs
        import ida_idaapi
        import pyclassinformer.ida_compat as ida_compat
        import pyclassinformer.pci_port as pci_port
        def no_function(ea):
            return ida_idaapi.BADADDR
        def boom(ea):
            raise RuntimeError("busy")
        saved_start, saved_add = ida_compat.func_start, ida_funcs.add_func
        ida_compat.func_start, ida_funcs.add_func = no_function, boom
        try:
            img, result, counters, out = self.run_port(
                options=pci_port.port_options(force=False, add_funcs=True,
                                              comments=False, confirm=False))
        finally:
            ida_compat.func_start, ida_funcs.add_func = saved_start, saved_add
        self.assertNotIn("renamed", counters)
        self.assertEqual(counters["raised"], 4)
        self.assertIn("IDA raised RuntimeError: busy while making a function at ", out)

    def test_a_function_already_marked_library_is_left_alone(self):
        """The flag is already there: no second call, and no second counter.

        ``calls`` is a list and not an assertion inside the fake: an
        ``AssertionError`` raised in there would be caught by the very handler
        this test is about, and the test would pass with the branch removed
        (found while mutating, round 98).
        """
        import ida_funcs
        calls = []
        def already(ea):
            return ida_funcs.FUNC_LIB
        def remember(*args, **kwargs):
            calls.append((args, kwargs))
            return True
        saved_get, saved_set = ida_funcs.get_func_flags, ida_funcs.set_func_flags
        ida_funcs.get_func_flags, ida_funcs.set_func_flags = already, remember
        try:
            img, result, counters, out = self.run_port(
                document=self.library_document())
        finally:
            ida_funcs.get_func_flags, ida_funcs.set_func_flags = saved_get, saved_set
        self.assertEqual([], calls)
        self.assertEqual(counters["renamed"], 4)
        self.assertNotIn("library", counters)
        self.assertNotIn("raised", counters)
        self.assertNotIn("failed", counters)

    def test_a_name_that_does_not_come_back_is_not_counted(self):
        """``set_name()`` said yes, the address holds no name: not a rename.

        The read-back is the fact the counter is about, so an empty answer is a
        failure with its own sentence -- not a name this run may call renamed.
        """
        import ida_name
        saved_set, saved_get = ida_name.set_name, ida_name.get_name
        ida_name.set_name = lambda *args, **kwargs: True
        ida_name.get_name = lambda ea: ""
        try:
            img, result, counters, out = self.run_port()
        finally:
            ida_name.set_name, ida_name.get_name = saved_set, saved_get
        self.assertNotIn("renamed", counters)
        self.assertEqual(counters["failed"], 4)
        self.assertIn("IDA stored the name nothing instead of Animal::speak for "
                      "the function at ", out)

    def test_the_flags_of_a_function_that_raise_are_a_sentence(self):
        """``get_func_flags()``: "flags, or 0 if no chunk" (funcs.hpp:884)."""
        import ida_funcs
        def boom(ea):
            raise RuntimeError("no flags")
        saved = ida_funcs.get_func_flags
        ida_funcs.get_func_flags = boom
        try:
            img, result, counters, out = self.run_port(
                document=self.library_document())
        finally:
            ida_funcs.get_func_flags = saved
        self.assertNotIn("library", counters)
        self.assertEqual(counters["raised"], 4)
        self.assertIn("could not be read (RuntimeError: no flags), so it is not "
                      "marked as library code.", out)

    def test_marking_a_function_that_raises_is_a_sentence(self):
        """``set_func_flags()``: ":return: success" (funcs.hpp:915)."""
        import ida_funcs
        def boom(*args, **kwargs):
            raise RuntimeError("read-only")
        saved = ida_funcs.set_func_flags
        ida_funcs.set_func_flags = boom
        try:
            img, result, counters, out = self.run_port(
                document=self.library_document())
        finally:
            ida_funcs.set_func_flags = saved
        self.assertNotIn("library", counters)
        self.assertEqual(counters["raised"], 4)
        self.assertIn("IDA raised RuntimeError: read-only while marking the "
                      "function at ", out)

    def test_a_comment_whose_question_raises_is_a_sentence(self):
        """The comment path asks the same question: it gets the same answer."""
        import pyclassinformer.ida_compat as ida_compat
        def boom(ea):
            raise RuntimeError("no functions")
        document = json.loads(json.dumps(self.document))
        for row in document["vftables"]:
            row["methods"][0]["comment"] = "the analyst's note"
        saved = ida_compat.func_start
        ida_compat.func_start = boom
        try:
            img, result, counters, out = self.run_port(document=document)
        finally:
            ida_compat.func_start = saved
        self.assertEqual(counters.get("comment_failed", 0), 2)
        self.assertIn("whether there is a function at ", out)
        self.assertIn("could not be asked (RuntimeError: no functions), so a "
                      "comment stays where it was.", out)

    def library_document(self):
        """The port file with every row marked as library code."""
        document = json.loads(json.dumps(self.document))
        for row in document["vftables"]:
            row["library"] = True
        return document

    def test_a_comment_that_cannot_be_read_is_a_warning(self):
        import ida_bytes
        import pyclassinformer.pci_port as pci_port
        damaged = [{"name": "Animal", "bases": [], "vftables": [
            {"offset": 0, "methods": ["Animal::speak", "Animal::eat"]}]},
            {"name": "Dog", "bases": ["Animal"], "bad_chd_signature": True,
             "vftables": [{"offset": 0, "methods": ["Dog::speak", "Dog::fetch"]}]}]
        _img, _result, document = port_of(harness.SI_CLASSES)
        img, result = target_of(damaged)
        saved = ida_bytes.get_cmt

        def boom(*args, **kwargs):
            raise ValueError("no comment")

        ida_bytes.get_cmt = boom
        try:
            counters, out = harness.capture_stdout(
                pci_port.apply_document, document, result)
        finally:
            ida_bytes.get_cmt = saved
        self.assertEqual(counters["hierarchy_failed"], 1)
        self.assertIn("the hierarchy comment at 0x", out)
        self.assertIn("could not be read", out)
        # a comment that cannot be read is a comment that is not written
        self.assertNotIn("hierarchy", counters)
        dog_ea = [ea for ea, col in result.items() if col.name == "Dog"][0]
        self.assertEqual(ida_bytes.get_cmt(dog_ea, True), "")

    def test_a_comment_that_cannot_be_written_is_a_warning(self):
        import ida_bytes
        import pyclassinformer.pci_port as pci_port
        damaged = [{"name": "Animal", "bases": [], "vftables": [
            {"offset": 0, "methods": ["Animal::speak", "Animal::eat"]}]},
            {"name": "Dog", "bases": ["Animal"], "bad_chd_signature": True,
             "vftables": [{"offset": 0, "methods": ["Dog::speak", "Dog::fetch"]}]}]
        _img, _result, document = port_of(harness.SI_CLASSES)
        img, result = target_of(damaged)
        saved = ida_bytes.set_cmt

        def boom(*args, **kwargs):
            raise ValueError("read only")

        ida_bytes.set_cmt = boom
        try:
            counters, out = harness.capture_stdout(
                pci_port.apply_document, document, result)
        finally:
            ida_bytes.set_cmt = saved
        self.assertEqual(counters["hierarchy_failed"], 1)
        self.assertIn("could not be written", out)
        # the names were still written: one comment is not the whole run
        self.assertEqual(counters["renamed"], 4)

    def test_the_question_comes_after_the_plan(self):
        """The plan is what the question is about, so it has to be on screen."""
        import sys
        import ida_kernwin
        import pyclassinformer.pci_port as pci_port
        img, result = target_of(harness.SI_CLASSES)
        seen = []
        saved = ida_kernwin.ask_yn
        ida_kernwin.ask_yn = lambda *args: seen.append(sys.stdout.getvalue()) or 1
        try:
            counters, out = harness.capture_stdout(
                pci_port.apply_document, self.document, result,
                options=pci_port.port_options(confirm=True))
        finally:
            ida_kernwin.ask_yn = saved
        self.assertEqual(len(seen), 1)
        self.assertIn("Port plan: 2 vftables can take names", seen[0])
        self.assertEqual(counters["renamed"], 4)

    def test_a_stray_enter_does_not_write_names(self):
        """The default button of the question is No.

        ``ask_yn(deflt, prompt)``: "``deflt`` -- the default choice, one of the
        ASKBTN_ constants" (apidoc/ida_kernwin.py:202), and the answers are
        ASKBTN_YES 1, ASKBTN_NO 0, ASKBTN_CANCEL -1 (kernwin.hpp:8359-8361).  The
        question this tool asks writes into the user's database, so Enter has to
        cancel it.  The model threw ``deflt`` away and answered yes, so the two
        questions looked alike (round 86).
        """
        import ida_kernwin
        import ida_name
        import pyclassinformer.pci_port as pci_port
        img, result = target_of(harness.SI_CLASSES)
        saved = ida_kernwin.ASK_YN_ANSWER["value"]
        ida_kernwin.ASK_YN_ANSWER["value"] = None          # the user pressed Enter
        try:
            counters, out = harness.capture_stdout(
                pci_port.apply_document, self.document, result,
                options=pci_port.port_options(confirm=True))
        finally:
            ida_kernwin.ASK_YN_ANSWER["value"] = saved
        self.assertIsNone(counters)
        self.assertIn("Canceled", out)
        dog = [col for col in result.values() if col.name == "Dog"][0]
        self.assertTrue(ida_name.get_name(dog.vfeas[0]).startswith("sub_"))

    def test_a_click_on_cancel_is_not_a_yes(self):
        """Cancel is -1, so it is neither a yes nor "the default" (0).

        "``\\returns`` -- the selected button, one of the ASKBTN_ constants.
        Esc returns ASKBTN_CANCEL" (apidoc/ida_kernwin.py:204-205), and
        `ASKBTN_YES` 1 / `ASKBTN_NO` 0 / `ASKBTN_CANCEL` -1 are kernwin.hpp:8359-8361.
        Comparing with Yes rather than with "not No" is what keeps a click on
        Cancel from writing -- the model had no way to say Cancel at all.
        """
        import ida_kernwin
        import ida_name
        import pyclassinformer.pci_port as pci_port
        img, result = target_of(harness.SI_CLASSES)
        saved = ida_kernwin.ASK_YN_ANSWER["value"]
        ida_kernwin.ASK_YN_ANSWER["value"] = ida_kernwin.ASKBTN_CANCEL
        try:
            counters, out = harness.capture_stdout(
                pci_port.apply_document, self.document, result,
                options=pci_port.port_options(confirm=True))
        finally:
            ida_kernwin.ASK_YN_ANSWER["value"] = saved
        self.assertIsNone(counters)
        self.assertIn("Canceled", out)
        dog = [col for col in result.values() if col.name == "Dog"][0]
        self.assertTrue(ida_name.get_name(dog.vfeas[0]).startswith("sub_"))

    def test_a_click_on_yes_still_ports_the_names(self):
        """The other half: the question can still be answered."""
        import ida_kernwin
        import pyclassinformer.pci_port as pci_port
        img, result = target_of(harness.SI_CLASSES)
        saved = ida_kernwin.ASK_YN_ANSWER["value"]
        ida_kernwin.ASK_YN_ANSWER["value"] = ida_kernwin.ASKBTN_YES
        try:
            counters, out = harness.capture_stdout(
                pci_port.apply_document, self.document, result,
                options=pci_port.port_options(confirm=True))
        finally:
            ida_kernwin.ASK_YN_ANSWER["value"] = saved
        self.assertEqual(counters["renamed"], 4)
        self.assertNotIn("Canceled", out)

    def test_a_confirmation_that_cannot_be_asked_writes_nothing(self):
        import ida_kernwin
        import pyclassinformer.pci_port as pci_port
        img, result = target_of(harness.SI_CLASSES)
        saved = ida_kernwin.ask_yn

        def boom(*args, **kwargs):
            raise ValueError("no dialog")

        ida_kernwin.ask_yn = boom
        try:
            counters, out = harness.capture_stdout(
                pci_port.apply_document, self.document, result,
                options=pci_port.port_options(confirm=True))
        finally:
            ida_kernwin.ask_yn = saved
        self.assertIsNone(counters)
        self.assertIn("the confirmation could not be asked", out)
        self.assertIn("nothing was written", out)

    def test_a_name_longer_than_ida_keeps_is_not_written(self):
        """``MAXNAMELEN`` is 512 *with the trailing zero* (name.hpp:26): 511 fit.

        A demangled C++ template is easily 600 characters long, and this tool used
        to hand one to ``set_name()`` -- the model stored it, so nothing in the
        tests could notice that no database can hold it.  The headers fix the
        maximum and say nothing about what ``set_name()`` does past it (refuse,
        truncate, vary), so the port does not ask: a truncated name and a ``_1``
        variation are both a name nobody asked for (round 80), and the count says
        the file has a name this database cannot keep -- not that the file has no
        name.
        """
        import copy
        import ida_name
        import pyclassinformer.pci_port as pci_port
        document = copy.deepcopy(self.document)
        long_name = "Dog::" + "speak_with_a_long_template_argument_" * 16
        self.assertGreater(len(long_name), pci_port.MAX_NAME_LENGTH)
        document["vftables"][1]["methods"][0]["name"] = long_name
        seen = []
        saved = ida_name.set_name
        ida_name.set_name = lambda ea, name, flags=0: (
            seen.append(name) or saved(ea, name, flags))
        try:
            img, result, counters, out = self.run_port(document=document)
        finally:
            ida_name.set_name = saved
        # the tool does not even ask: nothing this database could do with it is
        # the name the file has
        self.assertNotIn(long_name, seen)
        self.assertEqual(counters["too_long"], 1)
        # the measure is bytes: a `char[512]` holds bytes, and this name is ASCII,
        # so the two counts agree here (round 179)
        self.assertIn("is {} bytes and IDA keeps at most {}".format(
            len(long_name.encode("utf-8")), pci_port.MAX_NAME_LENGTH), out)
        self.assertEqual(out.count("Warning:"), 1)
        # the slot is not a slot the file has no name for: the sentence after the
        # run says which of the two it is
        self.assertIn("1 too long for IDA",
                      pci_port.format_counters(counters))
        # the three short names are still written, and the slot keeps its own
        self.assertEqual(counters["renamed"], 3)
        dog = [col for col in result.values() if col.name == "Dog"][0]
        self.assertTrue(ida_name.get_name(dog.vfeas[0]).startswith("sub_"))

    def test_two_names_of_one_kind_are_said_once(self):
        """Two names too long for this database, one sentence about it.

        ``apply_plan()`` says the reason a name cannot be kept once per run and
        counts every slot it happened to: a file with two 600-character template
        names has two slots this database cannot name, and one sentence is the
        whole of what a reader needs about it (round 267 -- the count of the
        second one is what makes the run's line say two).
        """
        import ida_funcs
        import pyclassinformer.pci_port as pci_port
        document = json.loads(json.dumps(self.document))
        long_name = "Dog::" + "speak_with_a_long_template_argument_" * 16
        for method in document["vftables"][1]["methods"]:
            method["name"] = long_name
        img, result, counters, out = self.run_port(document=document)
        self.assertEqual(counters["too_long"], 2)
        self.assertEqual(out.count("Warning:"), 1)
        self.assertIn("is {} bytes and IDA keeps at most {}".format(
            len(long_name.encode("utf-8")), pci_port.MAX_NAME_LENGTH), out)
        # the other class's two names are still written, and nothing of the two
        # long ones reached the database
        self.assertEqual(counters["renamed"], 2)
        self.assertIn("2 too long for IDA", pci_port.format_counters(counters))
        dog = [col for col in result.values() if col.name == "Dog"][0]
        for vfea in dog.vfeas:
            self.assertTrue(ida_funcs.get_func_name(vfea).startswith("sub_"),
                            ida_funcs.get_func_name(vfea))

    def test_a_name_of_511_characters_is_written(self):
        """The boundary is the one ``MAXNAMELEN`` sets, not something smaller."""
        import copy
        import ida_name
        import pyclassinformer.pci_port as pci_port
        document = copy.deepcopy(self.document)
        # the number comes from the header, not from the constant under test
        self.assertEqual(pci_port.MAX_NAME_LENGTH, ida_name.MAXNAMELEN - 1)
        name = "Dog::" + "s" * (511 - len("Dog::"))
        self.assertEqual(len(name), 511)
        document["vftables"][1]["methods"][0]["name"] = name
        img, result, counters, out = self.run_port(document=document)
        self.assertEqual(counters["renamed"], 4)
        dog = [col for col in result.values() if col.name == "Dog"][0]
        self.assertEqual(ida_name.get_name(dog.vfeas[0]), name)

    def test_a_name_this_database_already_holds_is_not_varied(self):
        """No ``SN_FORCE``: a duplicate is a failure, never ``Dog::speak_1``.

        "if the specified name is already present in the database, try
        variations with a numerical suffix like '_123'" (name.hpp:81) -- a name
        nobody asked for is worse than no name, which is this tool's own rule, so
        the flag is not passed and the duplicate keeps its own name and says so
        with its address.  Round 269 made it a *refusal* rather than a failure:
        `get_name_ea()` (name.hpp:288) answers which item holds the name, so the
        tool knows before it asks, and its own counter (`taken`) says the name is
        another item's -- the run and its preview count the same thing now, and
        the sentence names both addresses.
        """
        import ida_name
        import pyclassinformer.pci_port as pci_port
        img, result = target_of(harness.SI_CLASSES)
        animal = [col for col in result.values() if col.name == "Animal"][0]
        self.assertTrue(ida_name.set_name(animal.vfeas[0], "Dog::speak",
                                          ida_name.SN_NOWARN))
        counters, out = harness.capture_stdout(
            pci_port.apply_document, self.document, result)
        import ida_funcs
        dog = [col for col in result.values() if col.name == "Dog"][0]
        # the slot was not given a variation of the name: it keeps its own
        self.assertTrue(ida_funcs.get_func_name(dog.vfeas[0]).startswith("sub_"),
                        ida_funcs.get_func_name(dog.vfeas[0]))
        self.assertEqual([ida_funcs.get_func_name(ea) for ea in dog.vfeas[1:]],
                         ["Dog::fetch"])
        self.assertEqual(counters["taken"], 1)
        self.assertNotIn("failed", counters)
        # the four slots: two renamed, the one I named by hand is "kept", and
        # the duplicate is refused before IDA is asked (not a "_1" that would
        # look renamed)
        self.assertEqual((counters["renamed"], counters["kept"]), (2, 1))
        self.assertIn("the name Dog::speak is already the name of the item at "
                      "{:#x}".format(animal.vfeas[0]), out)
        # the address that held the name still holds it
        self.assertEqual(ida_funcs.get_func_name(animal.vfeas[0]), "Dog::speak")

    def test_a_name_stored_differently_is_a_failure(self):
        """The counter is about what the database holds, not what was asked.

        Whatever a flag does inside IDA, the name is read back: a database that
        stores something else is a failure with the name it stored, and the tool
        never reports a name it did not verify.
        """
        import ida_name
        saved = ida_name.set_name

        def storing_another(ea, name, flags=0):
            saved(ea, name + "_x", flags)
            return True

        ida_name.set_name = storing_another
        try:
            _img, _result, counters, out = self.run_port()
        finally:
            ida_name.set_name = saved
        self.assertEqual(counters["failed"], 4)
        self.assertNotIn("renamed", counters)
        self.assertIn("IDA stored the name", out)
        self.assertIn("instead of Animal::speak", out)
        self.assertIn("4 refused by IDA", out)

    def test_a_name_the_analyst_gave_is_kept_whatever_it_starts_with(self):
        """A user name is not replaced, even when it looks like a dummy one.

        ``has_user_name()`` is "user-specified name" (bytes.hpp:943); the tool
        used to decide by the first characters, so an analyst's
        ``sub_parse_header`` read exactly like IDA's ``sub_140001000`` and the
        port overwrote a name somebody had written (round 83).
        """
        import ida_name
        import pyclassinformer.pci_port as pci_port
        img, result = target_of(harness.SI_CLASSES)
        dog = [col for col in result.values() if col.name == "Dog"][0]
        self.assertTrue(ida_name.set_name(dog.vfeas[0], "sub_parse_header"))
        counters, out = harness.capture_stdout(
            pci_port.apply_document, self.document, result)
        self.assertEqual(counters["kept"], 1)
        self.assertEqual(counters["renamed"], 3)
        self.assertEqual(ida_name.get_name(dog.vfeas[0]), "sub_parse_header")

    def test_a_name_ida_generated_without_a_prefix_is_replaced(self):
        """``has_auto_name()``: "auto-generated (no special prefix)" (bytes.hpp:933).

        The other half of the guess: a name IDA made that carries none of the
        dummy prefixes is still IDA's, and the port may replace it.  It used to
        keep it for ever, and the counter called that "kept their name".
        """
        import ida_name
        import pyclassinformer.pci_port as pci_port
        img, result = target_of(harness.SI_CLASSES)
        dog = [col for col in result.values() if col.name == "Dog"][0]
        self.assertTrue(ida_name.set_name(dog.vfeas[0], "speak_table_entry",
                                          ida_name.SN_AUTO))
        counters, out = harness.capture_stdout(
            pci_port.apply_document, self.document, result)
        self.assertEqual(counters["renamed"], 4)
        self.assertEqual(ida_name.get_name(dog.vfeas[0]), "Dog::speak")

    def test_a_database_that_cannot_be_asked_falls_back_to_the_prefix(self):
        """An IDA without the predicates keeps the old guess, and nothing more."""
        import ida_bytes
        import pyclassinformer.pci_port as pci_port
        saved = ida_bytes.has_dummy_name
        del ida_bytes.has_dummy_name
        try:
            self.assertTrue(pci_port.name_is_ida_s_own(0x1000, "sub_140001000"))
            self.assertFalse(pci_port.name_is_ida_s_own(0x1000, "Dog::speak"))
            # the fallback is a rule about the *name*, so a whole port still
            # renames the dummy names of the target database
            img, result, counters, out = self.run_port()
        finally:
            ida_bytes.has_dummy_name = saved
        # 0 would say the fallback never looked at the name itself
        self.assertEqual(counters.get("renamed", 0), 4)

    def test_a_refused_name_is_counted_and_said(self):
        import ida_name
        saved = ida_name.set_name
        ida_name.set_name = lambda *args, **kwargs: False
        try:
            img, result, counters, out = self.run_port()
        finally:
            ida_name.set_name = saved
        self.assertEqual(counters["failed"], 4)
        self.assertEqual(out.count("Warning:"), 1)
        self.assertIn("IDA refused the name", out)

    def test_a_name_the_file_has_and_this_database_cannot_keep(self):
        """``Dog::operator=`` is not a name any database keeps: it is not written.

        The counter says *that* ("could not be named here"), not "had no name in
        the port file", and the first one is named in a warning with its address.
        """
        document = json.loads(json.dumps(self.document))
        for row in document["vftables"]:
            if row["class"] == "Dog":
                row["methods"][0]["name"] = "Dog::operator="
        classes = harness.SI_CLASSES + [
            {"name": "Puppy", "bases": ["Dog", "Animal"], "vftables": [
                {"offset": 0, "methods": ["Puppy::speak", "Puppy::fetch"]}]}]
        img, result, counters, out = self.run_port(classes=classes,
                                                   document=document)
        import ida_funcs
        import pyclassinformer.pci_port as pci_port
        dog = [col for col in result.values() if col.name == "Dog"][0]
        puppy = names_of(result)["Puppy"]
        self.assertTrue(pci_port.is_auto_name(puppy[0]), puppy[0])
        self.assertEqual(puppy[1], "Puppy::fetch")
        # ... and the class that *has* the name does not get it either: IDA
        # would store "Dog::operator_" there, which is a wrong name
        self.assertTrue(pci_port.is_auto_name(ida_funcs.get_func_name(dog.vfeas[0])))
        self.assertEqual(ida_funcs.get_func_name(dog.vfeas[1]), "Dog::fetch")
        self.assertEqual(counters["not_a_name"], 2)
        self.assertNotIn("no_name", counters)
        self.assertIn("2 could not be named here", out)
        self.assertIn("the name Dog::operator= would be stored with '_' in it here", out)
        self.assertIn("the function at {:#x} keeps its own".format(dog.vfeas[0]), out)
        # the names the file has and this database accepts are still written
        self.assertEqual(counters["renamed"], 4)

    def test_the_warning_is_not_lost_to_another_refusal(self):
        """A name the tool may not compose must not swallow the other warning.

        Both are counted under one word ("could not be named here"), so the line
        cannot hang on the counter being 1: a plan whose first refusal is a
        composition and whose second is a character still has to say the second.
        """
        import pyclassinformer.pci_port as pci_port
        plan = {"unmatched": [], "matched": [{"class": "Dog", "actions": [
            {"index": 0, "ea": 0x1000, "name": "", "reason": "not_a_name",
             "refused": ""},
            {"index": 1, "ea": 0x1010, "name": "", "reason": "not_a_name",
             "refused": "Dog::operator="}]}]}
        counters, out = harness.capture_stdout(pci_port.apply_plan, plan)
        self.assertEqual(counters["not_a_name"], 2)
        self.assertIn("the name Dog::operator= would be stored with '_' in it here",
                      out)
        self.assertEqual(out.count("Warning:"), 1)

    def test_a_database_without_the_check_writes_the_name(self):
        """An older IDA has no is_ident(): nothing is known, the name is written."""
        import ida_name
        import pyclassinformer.pci_port as pci_port
        saved = ida_name.is_ident
        del ida_name.is_ident
        try:
            self.assertTrue(pci_port.name_ida_can_keep("Dog::operator="))
        finally:
            ida_name.is_ident = saved
        self.assertFalse(pci_port.name_ida_can_keep("Dog::operator="))

    def test_the_names_of_a_pdb_are_names_ida_keeps(self):
        """The gate that refused ``Dog::operator=`` lets a mangled name through."""
        import pyclassinformer.pci_port as pci_port
        for name in ("?speak@Dog@@UEAAXXZ", "?f@Dog@@QEAAXPEAVDog@@@Z",
                     "Dog::speak", "Outer::Inner::speak", "_purecall",
                     "?fetch@Puppy@@UEAAPEAUDog@@XZ"):
            self.assertTrue(pci_port.name_ida_can_keep(name), name)
        for name in ("Dog::operator=", "Dog::speak(int)",
                     "public: virtual void __cdecl Dog::speak(void)",
                     "Dog travel", "Dog::speak\\"):
            self.assertFalse(pci_port.name_ida_can_keep(name), name)
        # the *composition* rule is stricter than this database's own rule: a
        # template name would be kept by IDA, but this tool does not build one
        self.assertTrue(pci_port.name_ida_can_keep("Vector<int>::speak"))

    def test_the_hierarchy_comment_of_a_class_without_rtti(self):
        """A damaged class hierarchy descriptor: the port file knows the bases."""
        import ida_bytes
        damaged = [{"name": "Animal", "bases": [], "vftables": [
            {"offset": 0, "methods": ["Animal::speak", "Animal::eat"]}]},
            {"name": "Dog", "bases": ["Animal"], "bad_chd_signature": True,
             "vftables": [{"offset": 0, "methods": ["Dog::speak", "Dog::fetch"]}]}]
        _img, _result, document = port_of(harness.SI_CLASSES)
        import pyclassinformer.pci_port as pci_port
        img, result = target_of(damaged)
        counters, out = harness.capture_stdout(
            pci_port.apply_document, document, result)
        dog_ea = [ea for ea, col in result.items() if col.name == "Dog"][0]
        comment = ida_bytes.get_cmt(dog_ea, True)
        self.assertTrue(comment.startswith("[PyClassInformer] hierarchy from "), comment)
        self.assertIn("Animal", comment)
        self.assertEqual(counters["hierarchy"], 1)
        # the non-repeatable comment of the plugin is not touched by it
        self.assertEqual(ida_bytes.get_cmt(dog_ea, False) or "", "")
        # ... and the second run says the comment is already there
        counters, out = harness.capture_stdout(
            pci_port.apply_document, document, result)
        self.assertEqual(counters["hierarchy_same"], 1)

    def test_a_hierarchy_comment_ida_refuses_is_not_counted(self):
        """The repeatable write reads the answer too (``bytes.hpp:2283``).

        ``set_cmt(ea, comm, rptble)`` is "``\\return`` success" (:2283, the
        declaration is :2285).  The item comments of this run already read it;
        the hierarchy comment counted itself as written whatever came back, so
        a database that refused it still got "1 hierarchy comment" in the line
        (round 87).
        """
        import ida_bytes
        damaged = [{"name": "Animal", "bases": [], "vftables": [
            {"offset": 0, "methods": ["Animal::speak", "Animal::eat"]}]},
            {"name": "Dog", "bases": ["Animal"], "bad_chd_signature": True,
             "vftables": [{"offset": 0, "methods": ["Dog::speak", "Dog::fetch"]}]}]
        _img, _result, document = port_of(harness.SI_CLASSES)
        import pyclassinformer.pci_port as pci_port
        img, result = target_of(damaged)
        dog_ea = [ea for ea, col in result.items() if col.name == "Dog"][0]
        saved = ida_bytes.set_cmt
        # only the repeatable one is refused: the item comments still write, so
        # the run has a failure of one kind next to a success of another
        ida_bytes.set_cmt = lambda ea, text, rptble: False if rptble \
            else saved(ea, text, rptble)
        try:
            counters, out = harness.capture_stdout(
                pci_port.apply_document, document, result)
        finally:
            ida_bytes.set_cmt = saved
        self.assertNotIn("hierarchy", counters)
        self.assertEqual(counters["hierarchy_failed"], 1)
        self.assertIn("the hierarchy comment at {:#x} was refused by the "
                      "database".format(dog_ea), out)
        self.assertFalse(ida_bytes.get_cmt(dog_ea, True) or "")
        text = pci_port.format_counters(counters)
        self.assertIn("1 (hierarchy comment refused)", text)
        self.assertNotIn("hierarchy comment", text.replace(
            "(hierarchy comment refused)", ""))

    def test_a_comment_of_the_analyst_is_not_replaced(self):
        import ida_bytes
        damaged = [{"name": "Animal", "bases": [], "vftables": [
            {"offset": 0, "methods": ["Animal::speak", "Animal::eat"]}]},
            {"name": "Dog", "bases": ["Animal"], "bad_chd_signature": True,
             "vftables": [{"offset": 0, "methods": ["Dog::speak", "Dog::fetch"]}]}]
        _img, _result, document = port_of(harness.SI_CLASSES)
        import pyclassinformer.pci_port as pci_port
        img, result = target_of(damaged)
        dog_ea = [ea for ea, col in result.items() if col.name == "Dog"][0]
        ida_bytes.set_cmt(dog_ea, "mine", True)
        counters, out = harness.capture_stdout(
            pci_port.apply_document, document, result)
        self.assertEqual(ida_bytes.get_cmt(dog_ea, True), "mine")
        self.assertEqual(counters["hierarchy_skipped"], 1)

    def test_no_comment_when_the_hierarchy_was_read(self):
        img, result, counters, out = self.run_port()
        self.assertNotIn("hierarchy", counters)

    def test_no_comment_through_a_base_class(self):
        """The hierarchy of the base class is not the hierarchy of the sub-class."""
        classes = harness.SI_CLASSES + [
            {"name": "Puppy", "bases": ["Dog", "Animal"], "vftables": [
                {"offset": 0, "methods": ["Puppy::speak", "Puppy::fetch"]}]}]
        img, result, counters, out = self.run_port(classes=classes)
        self.assertNotIn("hierarchy", counters)

    def test_dry_run_writes_nothing(self):
        img, result, counters, out = self.run_port(dry_run=True)
        self.assertEqual(counters["renamed"], 4)
        self.assertTrue(all(name.startswith("sub_")
                            for names in names_of(result).values() for name in names))
        self.assertIn("Would port the names of 2 vftables: 4 renamed.", out)

    def test_the_unmatched_are_in_the_output(self):
        classes = harness.SI_CLASSES + [
            {"name": "Zebra", "bases": [], "vftables": [
                {"offset": 0, "methods": ["Zebra::run"]}]}]
        img, result, counters, out = self.run_port(classes=classes)
        self.assertIn("1 cannot", out)
        self.assertIn("Zebra", out)
        self.assertIn("the class is not in the port file", out)

    def test_nothing_to_apply(self):
        import pyclassinformer.pci_port as pci_port
        harness.build([], x64=True)
        _, out = harness.capture_stdout(pci_port.apply_document, self.document)
        self.assertIn("Nothing to apply: no RTTI data in this database", out)

    def test_a_database_with_no_common_class(self):
        classes = [{"name": "Zebra", "bases": [], "vftables": [
            {"offset": 0, "methods": ["Zebra::run"]}]}]
        img, result, counters, out = self.run_port(classes=classes)
        self.assertIn("cannot", out)
        self.assertEqual(counters["vftables"], 0)
        self.assertNotIn("renamed", counters)

    def test_the_counters_say_what_happened(self):
        import pyclassinformer.pci_port as pci_port
        self.assertEqual(pci_port.format_counters({}),
                         "Nothing to apply: no vftable of this database matched the "
                         "port file.")
        self.assertEqual(pci_port.format_counters({"vftables": 1}),
                         "Nothing to apply: every slot of the matched vftables is "
                         "already right.")
        self.assertEqual(
            pci_port.format_counters({"vftables": 2, "renamed": 4, "same": 1,
                                      "no_name": 2}),
            "Ported the names of 2 vftables: 4 renamed, 1 already named, 2 had no "
            "name in the port file.")
        # a name the file has and this tool may not write is not a missing name
        self.assertEqual(
            pci_port.format_counters({"vftables": 1, "renamed": 1, "not_a_name": 2}),
            "Ported the names of 1 vftable: 1 renamed, 2 could not be named here.")
        self.assertEqual(
            pci_port.format_counters({"vftables": 1, "renamed": 1}, dry_run=True),
            "Would port the names of 1 vftable: 1 renamed.")

    def test_every_counter_agrees_with_its_number(self):
        """A label that is a noun takes the number with it: `1 pure slot`."""
        import pyclassinformer.pci_port as pci_port
        for entry in pci_port.COUNTER_WORDS:
            key, singular = entry[0], entry[1]
            many = entry[2] if len(entry) > 2 else singular
            one = pci_port.format_counters({"vftables": 1, key: 1})
            two = pci_port.format_counters({"vftables": 1, key: 2})
            self.assertIn(singular, one, key)
            self.assertIn(many, two, key)
            if many != singular:                        # never "1 pure slots"
                self.assertNotIn(many, one, key)
            self.assertNotIn("1 " + many, two, key)     # never "2 1 pure slot"
            self.assertEqual(
                pci_port.format_counters({"vftables": 1, key: 0}),
                "Nothing to apply: every slot of the matched vftables is already "
                "right.")
            self.assertNotIn("{", one, key)

    def test_a_counter_that_counts_a_noun_has_a_singular(self):
        import pyclassinformer.pci_port as pci_port
        self.assertEqual(
            pci_port.format_counters({"vftables": 1, "pure": 1, "ctor": 1,
                                      "hierarchy": 1}),
            "Ported the names of 1 vftable: 1 pure slot, 1 constructor of another "
            "class, 1 hierarchy comment.")
        self.assertEqual(
            pci_port.format_counters({"vftables": 2, "pure": 2, "ctor": 3,
                                      "hierarchy": 4}),
            "Ported the names of 2 vftables: 2 pure slots, 3 constructors of "
            "another class, 4 hierarchy comments.")


class TestNoCallOfTheSdkEndsTheEntry(unittest.TestCase):
    """Every SDK call of the three port entries is asked for its answer.

    The rule this file has had since round 88 -- "the menu action never ends in
    a traceback" -- was a claim about the *reading* half.  Round 98 gave the
    writing half its own handlers, and round 99 found the rest by sweeping:
    every public callable of every module the mock provides, made to raise, in
    all three entries and in both of their forms (with a path and with the file
    dialog).  The three escapes it found were the save path's comment reader
    (``get_func_start()``/``get_func_cmt_ea()``), ``ida_name.is_ident()`` in
    ``plan()``, and ``ask_file()`` itself.

    This test is that sweep.  It is not a list of the calls the plugin is
    *supposed* to guard: it walks the modules, so a new call added to one of
    these paths has to answer for itself.
    """

    MODULES = ("ida_name", "ida_funcs", "ida_bytes", "ida_kernwin", "ida_nalt",
               "ida_ida", "ida_auto", "ida_segment", "ida_typeinf", "ida_idaapi")

    @classmethod
    def setUpClass(cls):
        import pyclassinformer.pci_port as pci_port
        cls.port = pci_port
        cls.img, cls.named, cls.document = port_of()
        cls.img2, cls.target = target_of(harness.SI_CLASSES)
        cls.dir = tempfile.mkdtemp(prefix="pci_port_")
        cls.path = os.path.join(cls.dir, "port.json")
        harness.quiet(pci_port.save_port, cls.named, cls.path)

    @classmethod
    def tearDownClass(cls):
        # the "one line per session" of the name check is per *process*: leave
        # it as this test found it, so no later test loses its line
        cls.port._IDENT_SAID.clear()
        shutil.rmtree(cls.dir, ignore_errors=True)

    def entries(self):
        """The five ways the three menu entries run, as (name, call)."""
        port = self.port
        return (
            ("save", lambda: harness.capture_stdout(port.save_port, self.named)),
            ("preview", lambda: harness.capture_stdout(
                port.apply_document, self.document, self.target,
                options=port.port_options(confirm=False))),
            ("read", lambda: harness.capture_stdout(
                port.import_port, self.path, self.target,
                options=port.port_options(confirm=False))),
            ("save dialog", lambda: harness.capture_stdout(port.save_port, self.named)),
            ("read dialog", lambda: harness.capture_stdout(
                port.import_port, None, self.target)),
        )

    def test_no_call_of_the_sdk_ends_an_entry(self):
        import importlib
        escapes = []
        for module_name in self.MODULES:
            module = importlib.import_module(module_name)
            for attr in sorted(dir(module)):
                if attr.startswith("_"):
                    continue
                saved = getattr(module, attr)
                if not callable(saved) or isinstance(saved, type):
                    continue
                def boom(*args, **kwargs):
                    raise RuntimeError("the model broke on purpose")
                setattr(module, attr, boom)
                try:
                    for label, call in self.entries():
                        try:
                            call()
                        except Exception as e:
                            escapes.append("{} of {}.{}: {}: {}".format(
                                label, module_name, attr, type(e).__name__, e))
                finally:
                    setattr(module, attr, saved)
        self.assertEqual([], escapes)


class TestTheComments(unittest.TestCase):
    """The comments of the analyst's: what travels, and what never does."""

    def source_with_comments(self):
        """A database whose vftable and two methods carry a comment."""
        import ida_bytes
        import ida_funcs
        import pyclassinformer.pci_port as pci_port
        img, _expected = harness.build(harness.SI_CLASSES, x64=True)
        result = harness.quiet(harness.parse, img)
        dog_ea = [ea for ea, col in result.items() if col.name == "Dog"][0]
        dog = result[dog_ea]
        ida_bytes.set_cmt(dog_ea, "the callback table", False)
        ida_funcs.set_func_cmt(ida_funcs.get_func(dog.vfeas[0]), "loads the config", False)
        ida_funcs.set_func_cmt(ida_funcs.get_func(dog.vfeas[1]), "called by the loader",
                               True)
        return result, pci_port.collect(result), dog_ea

    def test_the_item_comment_of_the_vftable_is_in_the_file(self):
        _result, document, _ea = self.source_with_comments()
        rows = {row["class"]: row for row in document["vftables"]}
        self.assertEqual(rows["Dog"]["comment"], "the callback table")
        self.assertEqual(rows["Animal"]["comment"], "")

    def test_the_function_comments_of_a_method_are_in_the_file(self):
        _result, document, _ea = self.source_with_comments()
        rows = {row["class"]: row for row in document["vftables"]}
        dog = rows["Dog"]["methods"]
        self.assertEqual([slot["comment"] for slot in dog],
                         ["loads the config", ""])
        self.assertEqual([slot["repeatable"] for slot in dog],
                         ["", "called by the loader"])

    def test_the_comments_of_the_plugin_do_not_travel(self):
        """Our annotations describe *this* database's RTTI: the reader has its own."""
        import ida_bytes
        import ida_funcs
        import pyclassinformer.pci_port as pci_port
        img, _expected = harness.build(harness.SI_CLASSES, x64=True)
        result = harness.quiet(harness.parse, img)
        dog_ea = [ea for ea, col in result.items() if col.name == "Dog"][0]
        dog = result[dog_ea]
        ida_bytes.set_cmt(dog_ea, "[PyClassInformer] vftable of Dog", False)
        ida_funcs.set_func_cmt(ida_funcs.get_func(dog.vfeas[0]),
                               "[PyClassInformer] virtual method of Dog", False)
        document = pci_port.collect(result)
        rows = {row["class"]: row for row in document["vftables"]}
        self.assertEqual(rows["Dog"]["comment"], "")
        self.assertEqual(rows["Dog"]["methods"][0]["comment"], "")

    def test_a_slot_that_is_not_a_function_has_no_comment(self):
        _result, document, _ea = self.source_with_comments()
        rows = {row["class"]: row for row in document["vftables"]}
        for slot in rows["Animal"]["methods"]:
            self.assertEqual((slot["comment"], slot["repeatable"]), ("", ""))

    def test_a_comment_that_is_not_text_is_refused(self):
        import pyclassinformer.pci_port as pci_port
        _result, document, _ea = self.source_with_comments()
        broken = json.loads(json.dumps(document))
        broken["vftables"][0]["comment"] = 17
        self.assertIn("comment that is not text", pci_port.document_problem(broken))
        broken = json.loads(json.dumps(document))
        broken["vftables"][0]["methods"][0]["repeatable"] = ["no"]
        self.assertIn("whose repeatable is not text",
                      pci_port.document_problem(broken))
        self.assertEqual(pci_port.document_problem(document), "")

    def apply_to_target(self, document, options=None, dry_run=False, prepare=None):
        import pyclassinformer.pci_port as pci_port
        img, result = target_of(harness.SI_CLASSES)
        dog_ea = [ea for ea, col in result.items() if col.name == "Dog"][0]
        if prepare is not None:
            prepare(dog_ea, result[dog_ea])
        counters, out = harness.capture_stdout(
            pci_port.apply_document, document, result,
            options=options, dry_run=dry_run)
        dog_ea = [ea for ea, col in result.items() if col.name == "Dog"][0]
        return result, dog_ea, counters, out

    def test_the_comments_are_written(self):
        import ida_bytes
        import ida_funcs
        _result, document, _ea = self.source_with_comments()
        result, dog_ea, counters, out = self.apply_to_target(document)
        dog = result[dog_ea]
        self.assertEqual(ida_bytes.get_cmt(dog_ea, False), "the callback table")
        self.assertEqual(
            ida_funcs.get_func_cmt(ida_funcs.get_func(dog.vfeas[0]), False),
            "loads the config")
        self.assertEqual(
            ida_funcs.get_func_cmt(ida_funcs.get_func(dog.vfeas[1]), True),
            "called by the loader")
        self.assertEqual(counters["comment"], 3)
        self.assertIn("3 comments carried", out)
        # the text is not marked: the annotation feature of this plugin replaces
        # the comments that start with its prefix, and would undo the port
        self.assertFalse(ida_bytes.get_cmt(dog_ea, False).startswith(
            "[PyClassInformer]"))

    def test_a_comment_of_the_analyst_of_this_database_is_kept(self):
        import ida_bytes
        _result, document, _ea = self.source_with_comments()

        def prepare(dog_ea, _dog):
            ida_bytes.set_cmt(dog_ea, "my own note", False)

        result, dog_ea, counters, out = self.apply_to_target(document,
                                                             prepare=prepare)
        self.assertEqual(ida_bytes.get_cmt(dog_ea, False), "my own note")
        self.assertEqual(counters["comment_kept"], 1)
        self.assertIn("1 (comment of the analyst's kept)", out)

    def test_an_annotation_of_this_plugin_is_replaced(self):
        """The annotation is a description of *this* database: it is regenerated."""
        import ida_bytes
        _result, document, _ea = self.source_with_comments()

        def prepare(dog_ea, _dog):
            ida_bytes.set_cmt(dog_ea, "[PyClassInformer] vftable of Dog", False)

        result, dog_ea, counters, out = self.apply_to_target(document,
                                                             prepare=prepare)
        self.assertEqual(ida_bytes.get_cmt(dog_ea, False), "the callback table")
        self.assertEqual(counters["comment_replaced"], 1)
        self.assertIn("1 annotation replaced", out)

    def test_a_second_run_writes_nothing(self):
        import ida_bytes
        _result, document, _ea = self.source_with_comments()
        result, dog_ea, counters, out = self.apply_to_target(document)
        import pyclassinformer.pci_port as pci_port
        counters, out = harness.capture_stdout(
            pci_port.apply_document, document, result)
        self.assertEqual(counters["comment_same"], 3)
        self.assertNotIn("comment", [k for k in ("comment", "comment_replaced")
                                     if counters.get(k)])
        self.assertEqual(ida_bytes.get_cmt(dog_ea, False), "the callback table")
        self.assertIn("3 (comment already there)", out)

    def test_no_comment_without_the_option(self):
        import ida_bytes
        import pyclassinformer.pci_port as pci_port
        _result, document, _ea = self.source_with_comments()
        img, result = target_of(harness.SI_CLASSES)
        dog_ea = [ea for ea, col in result.items() if col.name == "Dog"][0]
        counters, out = harness.capture_stdout(
            pci_port.apply_document, document, result,
            options=pci_port.port_options(comments=False))
        self.assertEqual(ida_bytes.get_cmt(dog_ea, False), "")
        self.assertNotIn("comment", counters)
        self.assertEqual(counters["renamed"], 4)

    def test_a_dry_run_writes_no_comment(self):
        import ida_bytes
        _result, document, _ea = self.source_with_comments()
        result, dog_ea, counters, out = self.apply_to_target(document, dry_run=True)
        self.assertEqual(ida_bytes.get_cmt(dog_ea, False), "")
        self.assertEqual(counters["comment"], 3)
        self.assertIn("Would port", out)
        self.assertIn("3 comments carried", out)

    def test_a_comment_that_cannot_be_read_is_a_warning(self):
        import ida_bytes
        _result, document, _ea = self.source_with_comments()
        saved = ida_bytes.get_cmt

        def boom(*args, **kwargs):
            raise ValueError("no comment")

        ida_bytes.get_cmt = boom
        try:
            result, dog_ea, counters, out = self.apply_to_target(document)
        finally:
            ida_bytes.get_cmt = saved
        self.assertEqual(counters["comment_failed"], 1)
        self.assertIn("a comment could not be read", out)
        # the names were written anyway: one comment is not the whole run
        self.assertEqual(counters["renamed"], 4)

    def test_a_comment_that_cannot_be_written_is_a_warning(self):
        import ida_funcs
        _result, document, _ea = self.source_with_comments()
        saved = ida_funcs.set_func_cmt
        ida_funcs.set_func_cmt = lambda *args: False
        try:
            result, dog_ea, counters, out = self.apply_to_target(document)
        finally:
            ida_funcs.set_func_cmt = saved
        self.assertEqual(counters["comment_failed"], 2)
        self.assertIn("IDA refused a comment", out)

    def test_a_write_that_raises_is_a_warning_too(self):
        """``set_cmt()`` raises: the item comment does not travel, the rest does.

        "IDA refused it" and "the call raised" are two answers of two APIs; this
        is the second one, which no test made before round 158 (the port still
        writes the function comments, because those go through ``ida_funcs``).
        """
        import ida_bytes
        _result, document, _ea = self.source_with_comments()
        saved = ida_bytes.set_cmt

        def boom(*args, **kwargs):
            raise ValueError("no database write")

        ida_bytes.set_cmt = boom
        try:
            result, dog_ea, counters, out = self.apply_to_target(document)
        finally:
            ida_bytes.set_cmt = saved
        self.assertEqual(counters["comment_failed"], 1)
        self.assertEqual(counters["comment"], 2)
        self.assertIn("a comment could not be written (ValueError: no database write)",
                      out)
        self.assertIn("1 (comment refused)", out)
        # the names are not comments: the run wrote all four
        self.assertEqual(counters["renamed"], 4)

    def test_a_comment_does_not_travel_to_a_subclass(self):
        """The name of a base-tier slot travels; the prose about the base does not.

        The slot means the same method, but the comment was written about Dog,
        and putting it on Puppy's vftable would say something nobody said.
        """
        import ida_bytes
        import ida_funcs
        import pyclassinformer.pci_port as pci_port
        _result, document, _ea = self.source_with_comments()
        classes = harness.SI_CLASSES + [
            {"name": "Puppy", "bases": ["Dog", "Animal"], "vftables": [
                {"offset": 0, "methods": ["Puppy::speak", "Puppy::fetch"]}]}]
        img, result = target_of(classes)
        counters, out = harness.capture_stdout(
            pci_port.apply_document, document, result)
        puppy_ea = [ea for ea, col in result.items() if col.name == "Puppy"][0]
        puppy = result[puppy_ea]
        self.assertEqual([ida_funcs.get_func_name(ea) for ea in puppy.vfeas],
                         ["Puppy::speak", "Puppy::fetch"])
        self.assertEqual(
            ida_funcs.get_func_cmt(ida_funcs.get_func(puppy.vfeas[0]), False), "")
        self.assertEqual(ida_bytes.get_cmt(puppy_ea, False), "")
        # ... while the class both databases have keeps its comments
        dog_ea = [ea for ea, col in result.items() if col.name == "Dog"][0]
        self.assertEqual(ida_bytes.get_cmt(dog_ea, False), "the callback table")
        self.assertEqual(counters["comment"], 3)

    def test_a_method_with_both_comments_carries_both(self):
        """The plain and the repeatable function comment are two places."""
        import ida_funcs
        _result, document, _ea = self.source_with_comments()
        for row in document["vftables"]:
            if row["class"] == "Dog":
                row["methods"][0]["comment"] = "loads the config"
                row["methods"][0]["repeatable"] = "called from three places"
        result, dog_ea, counters, out = self.apply_to_target(document)
        dog = result[dog_ea]
        func = ida_funcs.get_func(dog.vfeas[0])
        self.assertEqual(ida_funcs.get_func_cmt(func, False), "loads the config")
        self.assertEqual(ida_funcs.get_func_cmt(func, True), "called from three places")
        self.assertEqual(counters["comment"], 4)
        # ... and the dry run counts the same places
        _result, _dog, dry, _out = self.apply_to_target(document, dry_run=True)
        self.assertEqual(dry["comment"], 4)

    def test_the_hierarchy_line_and_the_comment_use_two_places(self):
        """The vftable has two comment slots: the analyst's text and the line."""
        import ida_bytes
        import pyclassinformer.pci_port as pci_port
        damaged = [{"name": "Animal", "bases": [], "vftables": [
            {"offset": 0, "methods": ["Animal::speak", "Animal::eat"]}]},
            {"name": "Dog", "bases": ["Animal"], "bad_chd_signature": True,
             "vftables": [{"offset": 0, "methods": ["Dog::speak", "Dog::fetch"]}]}]
        _img, _result, document = port_of(harness.SI_CLASSES)
        for row in document["vftables"]:
            if row["class"] == "Dog":
                row["comment"] = "the callback table"
        img, result = target_of(damaged)
        counters, out = harness.capture_stdout(
            pci_port.apply_document, document, result)
        dog_ea = [ea for ea, col in result.items() if col.name == "Dog"][0]
        self.assertEqual(ida_bytes.get_cmt(dog_ea, False), "the callback table")
        self.assertEqual(ida_bytes.get_cmt(dog_ea, True),
                         "[PyClassInformer] hierarchy from test_x64.exe: Animal")
        self.assertEqual(counters["comment"], 1)
        self.assertEqual(counters["hierarchy"], 1)

    def test_an_older_port_file_without_comments_is_read(self):
        """A file of the first version has no comment fields: still a port file."""
        import pyclassinformer.pci_port as pci_port
        _result, document, _ea = self.source_with_comments()
        older = json.loads(json.dumps(document))
        for row in older["vftables"]:
            row.pop("comment", None)
            for slot in row["methods"]:
                slot.pop("comment", None)
                slot.pop("repeatable", None)
        self.assertEqual(pci_port.document_problem(older), "")
        img, result = target_of(harness.SI_CLASSES)
        counters, out = harness.capture_stdout(
            pci_port.apply_document, older, result)
        self.assertEqual(counters["renamed"], 4)
        self.assertNotIn("comment", counters)

    def test_a_comment_of_only_whitespace_is_not_carried(self):
        _result, document, _ea = self.source_with_comments()
        for row in document["vftables"]:
            if row["class"] == "Dog":
                row["comment"] = "  \n "
        result, dog_ea, counters, out = self.apply_to_target(document)
        self.assertEqual(counters["comment"], 2)
        self.assertNotIn("comment_same", counters)

    def test_the_address_form_of_the_api_is_preferred(self):
        """IDA 9 deprecates set_func_cmt; the *_ea form is used when it is there."""
        import unittest.mock as mock
        import ida_funcs
        _result, document, _ea = self.source_with_comments()
        with mock.patch.object(ida_funcs, "get_func_cmt_ea", None), \
                mock.patch.object(ida_funcs, "set_func_cmt_ea", None):
            result, dog_ea, counters, out = self.apply_to_target(document)
        dog = result[dog_ea]
        self.assertEqual(
            ida_funcs.get_func_cmt(ida_funcs.get_func(dog.vfeas[0]), False),
            "loads the config")
        self.assertEqual(counters["comment"], 3)

    def test_a_function_comment_without_a_function_is_a_warning(self):
        """The slot of a port file can name a comment of a slot this one lacks."""
        import ida_funcs
        import pyclassinformer.pci_port as pci_port
        _result, document, _ea = self.source_with_comments()
        img, result = target_of(harness.SI_CLASSES)
        dog_ea = [ea for ea, col in result.items() if col.name == "Dog"][0]
        ida_funcs.del_func(result[dog_ea].vfeas[0])
        counters, out = harness.capture_stdout(
            pci_port.apply_document, document, result)
        self.assertEqual(counters["comment_failed"], 1)
        self.assertIn("there is no function at 0x", out)


class TestTheNamesOfAPdb(unittest.TestCase):
    """The names a PDB gives are knowledge like any other: they travel.

    A PDB names the methods (mangled, or demangled when the database demangles
    them) and it names the vftables of a binary that has no RTTI at all.  The
    port does not care where a name came from -- it moves the string -- so the
    cases that matter are the two spellings, and the database that only a PDB
    describes.
    """

    def mangled_source(self):
        """A database whose methods are named the way a PDB names them."""
        import ida_name
        import pyclassinformer.pci_port as pci_port
        img, _expected = harness.build(harness.SI_CLASSES, x64=True)
        result = harness.quiet(harness.parse, img)
        dog = [col for col in result.values() if col.name == "Dog"][0]
        for ea, name in zip(dog.vfeas, ("?speak@Dog@@UEAAXXZ", "?fetch@Dog@@UEAAXXZ")):
            ida_name.set_name(ea, name, ida_name.SN_FORCE | ida_name.SN_NOCHECK)
        return result, pci_port.collect(result)

    def test_the_signature_of_a_slot_is_in_the_file(self):
        """The part of a mangled name that makes it *that* method (round 121).

        A vftable slot is a position: the same class in two builds can hold
        another overload at the same position, and the slot count does not say
        so.  The signature does -- when there is one.
        """
        _result, document = self.mangled_source()
        dog = [entry for entry in document["vftables"]
               if entry["class"] == "Dog"][0]
        self.assertEqual([slot["signature"] for slot in dog["methods"]],
                         ["@UEAAXXZ", "@UEAAXXZ"])

    def test_a_file_from_before_this_round_still_imports(self):
        """The key is an addition: an older file has no ``signature`` at all."""
        import pyclassinformer.pci_port as pci_port
        _result, document = self.mangled_source()
        for entry in document["vftables"]:
            for slot in entry["methods"]:
                del slot["signature"]
        self.assertEqual("", pci_port.document_problem(document))
        img, result = target_of(harness.SI_CLASSES)
        counters, _out = harness.capture_stdout(
            pci_port.apply_document, document, result)
        self.assertEqual(counters["renamed"], 4)
        self.assertEqual([], [name for name in counters
                              if name == "other_signature"])

    def test_the_plan_says_how_many_slots_hold_another_method(self):
        """Said *before* the write, because it is a fact about the two builds."""
        import ida_name
        import pyclassinformer.pci_port as pci_port
        _result, document = self.mangled_source()
        img, result = target_of(harness.SI_CLASSES)
        dog = [col for col in result.values() if col.name == "Dog"][0]
        ida_name.set_name(dog.vfeas[0], "?speak@Dog@@UEAAXH@Z",
                          ida_name.SN_FORCE | ida_name.SN_NOCHECK)
        answer = pci_port.plan(document, result)
        self.assertEqual(1, answer["other_signature"])
        text = pci_port.format_plan(answer)
        self.assertIn("1 slot holds another method here than in the port file, "
                      "so its name stays", text)
        # ... and the plan still says what can take names
        self.assertIn("can take names", text)

    def test_an_access_change_is_a_different_signature(self):
        """The whole tail is compared, the access specifier included.

        ``U`` and ``M`` are the same method with another access, ``S`` a static
        one; a build that changed either keeps the same code at the same slot
        and gets another tail.  The plugin reports it, because it cannot tell
        "another method" from "the same method, other access" -- the analyst
        reads the two signatures and ``force`` writes (item 68 of
        ``docs/ida-9.5-api-check.md``).
        """
        import pyclassinformer.pci_port as pci_port
        self.assertNotEqual(pci_port.slot_signature("?speak@Dog@@UEAAXXZ"),
                            pci_port.slot_signature("?speak@Dog@@MEAAXXZ"))
        self.assertEqual("@SAXXZ", pci_port.slot_signature("?foo@Dog@@SAXXZ"))

    def test_the_plan_counts_what_the_apply_counts(self):
        """One number said twice: the preview cannot promise another (round 122)."""
        import ida_name
        import pyclassinformer.pci_port as pci_port
        _result, document = self.mangled_source()
        img, result = target_of(harness.SI_CLASSES)
        dog = [col for col in result.values() if col.name == "Dog"][0]
        for ea in dog.vfeas:
            ida_name.set_name(ea, "?speak@Dog@@UEAAXH@Z",
                              ida_name.SN_FORCE | ida_name.SN_NOCHECK)
        answer = pci_port.plan(document, result)
        self.assertEqual(2, answer["other_signature"])
        counters, out = harness.capture_stdout(
            pci_port.apply_document, document, result)
        self.assertEqual(2, counters["other_signature"])
        self.assertIn("2 slots hold another method here than in the port file, "
                      "so their names stay", pci_port.format_plan(answer))
        self.assertEqual(1, out.count("holds a method with the signature"))

    def test_a_forced_write_still_writes(self):
        """The signature is a reason to say, not a veto: ``force`` is the user's."""
        import ida_name
        import ida_funcs
        import pyclassinformer.pci_port as pci_port
        _result, document = self.mangled_source()
        img, result = target_of(harness.SI_CLASSES)
        dog = [col for col in result.values() if col.name == "Dog"][0]
        ida_name.set_name(dog.vfeas[0], "?speak@Dog@@UEAAXH@Z",
                          ida_name.SN_FORCE | ida_name.SN_NOCHECK)
        options = pci_port.port_options()
        options.force = True
        counters, _out = harness.capture_stdout(
            pci_port.apply_document, document, result, options=options)
        self.assertEqual(ida_funcs.get_func_name(dog.vfeas[0]),
                         "?speak@Dog@@UEAAXXZ")
        self.assertEqual(counters["renamed"], 4)

    def test_a_name_that_is_not_mangled_has_no_signature(self):
        import pyclassinformer.pci_port as pci_port
        img, _expected = harness.build(harness.SI_CLASSES, x64=True)
        result = harness.quiet(harness.parse, img)
        document = pci_port.collect(result)
        for entry in document["vftables"]:
            for slot in entry["methods"]:
                self.assertEqual("", slot["signature"], slot)

    def test_slot_signature_takes_apart_what_it_can(self):
        import pyclassinformer.pci_port as pci_port
        self.assertEqual("@UEAAXXZ",
                         pci_port.slot_signature("?speak@Dog@@UEAAXXZ"))
        # a nested class: the "@@" is what ends the class path
        self.assertEqual("@UEAAXXZ",
                         pci_port.slot_signature("?speak@Dog@Outer@@UEAAXXZ"))
        # an operator, a template, an auto name, a demangled name: no signature
        for name in ("??4Dog@@QEAAAEAV0@AEBV0@@Z", "?$foo@VBar@@QAEXXZ",
                     "sub_140001000", "Dog::speak", "", "?speak@Dog@@Z"):
            self.assertEqual("", pci_port.slot_signature(name), name)
        # a static data member is not a function: its tail starts with a digit
        # ("2" public, "1" protected, "0" private), and a vftable slot never
        # holds one -- saying "another method" there would be a wrong sentence
        for name in ("?value@Dog@@2HA", "?count@Dog@@0HA", "?flag@Dog@@1_NA"):
            self.assertEqual("", pci_port.slot_signature(name), name)

    def test_the_mangled_names_are_in_the_file(self):
        _result, document = self.mangled_source()
        rows = {row["class"]: row for row in document["vftables"]}
        self.assertEqual([slot["name"] for slot in rows["Dog"]["methods"]],
                         ["?speak@Dog@@UEAAXXZ", "?fetch@Dog@@UEAAXXZ"])
        self.assertEqual([slot["method"] for slot in rows["Dog"]["methods"]],
                         ["speak", "fetch"])

    def test_the_mangled_names_are_written(self):
        import ida_funcs
        import pyclassinformer.pci_port as pci_port
        _result, document = self.mangled_source()
        img, result = target_of(harness.SI_CLASSES)
        counters, out = harness.capture_stdout(
            pci_port.apply_document, document, result)
        dog = [col for col in result.values() if col.name == "Dog"][0]
        self.assertEqual([ida_funcs.get_func_name(ea) for ea in dog.vfeas],
                         ["?speak@Dog@@UEAAXXZ", "?fetch@Dog@@UEAAXXZ"])
        self.assertEqual(counters["renamed"], 4)

    def test_a_database_that_only_a_pdb_names_is_a_source(self):
        """No RTTI at all: the vftable symbol names the class, and it travels."""
        import ida_funcs
        import pyclassinformer.pci_port as pci_port

        def symbol(img):
            img.add_symbol_vftable("Dog", ["?speak@Dog@@UEAAXXZ", "?fetch@Dog@@UEAAXXZ"])

        img, _expected = harness.build([], x64=True, extra_setup=symbol)
        result = harness.quiet(harness.parse, img)
        self.assertEqual([col.name for col in result.values()], ["Dog"])
        self.assertFalse(result[list(result)[0]].has_rtti)
        document = pci_port.collect(result)
        row = document["vftables"][0]
        self.assertEqual((row["class"], row["slots"], row["complete"]), ("Dog", 2, True))
        # there is no type descriptor in that database, so no mangled class name
        self.assertEqual(row["mangled"], "")
        self.assertEqual(row["bases"], [])
        # ... and the names are the PDB's ones
        self.assertEqual([slot["name"] for slot in row["methods"]],
                         ["?speak@Dog@@UEAAXXZ", "?fetch@Dog@@UEAAXXZ"])
        # applying it to a database that does have the class gives it the names
        img2, target = target_of(harness.SI_CLASSES)
        counters, out = harness.capture_stdout(
            pci_port.apply_document, document, target)
        dog = [col for col in target.values() if col.name == "Dog"][0]
        self.assertEqual([ida_funcs.get_func_name(ea) for ea in dog.vfeas],
                         ["?speak@Dog@@UEAAXXZ", "?fetch@Dog@@UEAAXXZ"])
        self.assertEqual(counters["renamed"], 2)

    def test_a_nested_class_of_a_pdb_travels(self):
        """``??_7Inner@Outer@@6B@``: the symbol's components are the class path."""
        import ida_funcs
        import pyclassinformer.pci_port as pci_port

        def symbol(img):
            img.add_symbol_vftable("Outer::Inner", ["?speak@Inner@Outer@@UEAAXXZ"])

        img, _expected = harness.build([], x64=True, extra_setup=symbol)
        result = harness.quiet(harness.parse, img)
        self.assertEqual([col.name for col in result.values()], ["Outer::Inner"])
        document = pci_port.collect(result)
        self.assertEqual(document["vftables"][0]["class"], "Outer::Inner")
        classes = [{"name": "Outer::Inner", "bases": [], "vftables": [
            {"offset": 0, "methods": ["Outer::Inner::speak"]}]}]
        img2, target = target_of(classes)
        counters, out = harness.capture_stdout(
            pci_port.apply_document, document, target)
        col = list(target.values())[0]
        self.assertEqual([ida_funcs.get_func_name(ea) for ea in col.vfeas],
                         ["?speak@Inner@Outer@@UEAAXXZ"])

    def test_a_demangled_vftable_symbol_names_the_class(self):
        """IDA shows the symbol of a demangled database as ``const Dog::vftable``."""
        import pyclassinformer.pci_port as pci_port

        def symbol(img):
            img.add_symbol_vftable("Dog", ["Dog::speak", "Dog::fetch"], demangled=True)

        img, _expected = harness.build([], x64=True, extra_setup=symbol)
        result = harness.quiet(harness.parse, img)
        self.assertEqual([col.name for col in result.values()], ["Dog"])
        document = pci_port.collect(result)
        self.assertEqual([slot["name"] for slot in document["vftables"][0]["methods"]],
                         ["Dog::speak", "Dog::fetch"])

    def test_a_mangled_name_of_a_subclass_keeps_its_signature(self):
        """The rewrite of the class component, end to end."""
        import ida_funcs
        import pyclassinformer.pci_port as pci_port
        _result, document = self.mangled_source()
        classes = harness.SI_CLASSES + [
            {"name": "Puppy", "bases": ["Dog", "Animal"], "vftables": [
                {"offset": 0, "methods": ["Puppy::speak", "Puppy::fetch"]}]}]
        img, result = target_of(classes)
        counters, out = harness.capture_stdout(
            pci_port.apply_document, document, result)
        puppy = [col for col in result.values() if col.name == "Puppy"][0]
        self.assertEqual([ida_funcs.get_func_name(ea) for ea in puppy.vfeas],
                         ["?speak@Puppy@@UEAAXXZ", "?fetch@Puppy@@UEAAXXZ"])
        dog = [col for col in result.values() if col.name == "Dog"][0]
        self.assertEqual([ida_funcs.get_func_name(ea) for ea in dog.vfeas],
                         ["?speak@Dog@@UEAAXXZ", "?fetch@Dog@@UEAAXXZ"])

    def test_a_pdb_only_source_names_a_subclass_it_never_saw(self):
        """The release build has no RTTI and no sub-class; the new build has both."""
        import pyclassinformer.pci_port as pci_port

        def symbol(img):
            img.add_symbol_vftable("Dog", ["?speak@Dog@@UEAAXXZ", "?fetch@Dog@@UEAAXXZ"])

        img, _expected = harness.build([], x64=True, extra_setup=symbol)
        source = harness.quiet(harness.parse, img)
        document = pci_port.collect(source)
        classes = harness.SI_CLASSES + [
            {"name": "Puppy", "bases": ["Dog", "Animal"], "vftables": [
                {"offset": 0, "methods": ["Puppy::speak", "Puppy::fetch"]}]}]
        img2, target = target_of(classes)
        counters, out = harness.capture_stdout(
            pci_port.apply_document, document, target)
        names = names_of(target)
        self.assertEqual(names["Puppy"],
                         ["?speak@Puppy@@UEAAXXZ", "?fetch@Puppy@@UEAAXXZ"])
        self.assertEqual(names["Dog"], ["?speak@Dog@@UEAAXXZ", "?fetch@Dog@@UEAAXXZ"])
        self.assertEqual(counters["renamed"], 4)
        # the port file has one class, so the class it never saw is left alone
        self.assertEqual(counters["unmatched"], 1)

    def test_a_database_that_only_a_pdb_names_takes_the_names(self):
        """The other direction: the receiving database has no RTTI either."""
        import ida_funcs
        import pyclassinformer.pci_port as pci_port
        _img, _result, document = port_of(harness.SI_CLASSES)

        def symbol(img):
            img.add_symbol_vftable("Dog", ["Dog::speak", "Dog::fetch"])

        img, _expected = harness.build([], x64=True, name_functions=False,
                                       extra_setup=symbol)
        target = harness.quiet(harness.parse, img)
        before = [ida_funcs.get_func_name(ea) for ea in list(target.values())[0].vfeas]
        self.assertTrue(all(pci_port.is_auto_name(name) for name in before), before)
        counters, out = harness.capture_stdout(
            pci_port.apply_document, document, target)
        self.assertEqual(names_of(target), {"Dog": ["Dog::speak", "Dog::fetch"]})
        self.assertEqual(counters["renamed"], 2)
        self.assertEqual(counters["vftables"], 1)

    def test_a_second_run_writes_nothing_over_a_rewritten_name(self):
        """The rewrite is a function of the file: run twice, it is the same name."""
        import pyclassinformer.pci_port as pci_port
        _result, document = self.mangled_source()
        classes = harness.SI_CLASSES + [
            {"name": "Puppy", "bases": ["Dog", "Animal"], "vftables": [
                {"offset": 0, "methods": ["Puppy::speak", "Puppy::fetch"]}]}]
        img, result = target_of(classes)
        first, _out = harness.capture_stdout(
            pci_port.apply_document, document, result)
        names = names_of(result)
        second, _out = harness.capture_stdout(
            pci_port.apply_document, document, result)
        self.assertEqual(first["renamed"], 6)
        self.assertEqual(second, {"vftables": 3, "unmatched": 0, "same": 6})
        self.assertEqual(names_of(result), names)
        self.assertEqual(names["Puppy"],
                         ["?speak@Puppy@@UEAAXXZ", "?fetch@Puppy@@UEAAXXZ"])

    def test_a_pdb_name_of_this_database_is_not_replaced(self):
        """The receiving database's own PDB names are for its own build.

        And the counter says *why* the name stayed (round 121): the slot holds a
        method with the signature of this build -- ``@UEAAXH@Z`` -- while the
        port file has ``@UEAAXXZ`` there, so the name of the file belongs to
        another function and is not counted as "your name was better".
        """
        import ida_name
        import ida_funcs
        import pyclassinformer.pci_port as pci_port
        _result, document = self.mangled_source()
        img, result = target_of(harness.SI_CLASSES)
        dog = [col for col in result.values() if col.name == "Dog"][0]
        ida_name.set_name(dog.vfeas[0], "?speak@Dog@@UEAAXH@Z",
                          ida_name.SN_FORCE | ida_name.SN_NOCHECK)
        counters, out = harness.capture_stdout(
            pci_port.apply_document, document, result)
        self.assertEqual(ida_funcs.get_func_name(dog.vfeas[0]), "?speak@Dog@@UEAAXH@Z")
        self.assertEqual(counters["other_signature"], 1)
        self.assertNotIn("kept", counters)
        self.assertEqual(counters["renamed"], 3)
        self.assertIn("the slot at {:#x} holds a method with the signature "
                      "@UEAAXH@Z here and @UEAAXXZ in the port file, so the "
                      "name ?speak@Dog@@UEAAXXZ belongs to another function and "
                      "the slot keeps its own.".format(dog.vfeas[0]), out)

    def test_a_pdb_that_names_a_vftable_whose_walk_stops_is_still_short(self):
        """The count is the count of the slots, whatever named the class."""
        import pyclassinformer.pci_port as pci_port

        def symbol(img):
            vtable = img.add_symbol_vftable("Dog", ["Dog::speak", "Dog::fetch"])
            slot = vtable + img.ptr_size
            img.img.write_uint(slot, img.text.start_ea + 0x900, img.ptr_size)
            img._define_offset(slot, img.text.start_ea + 0x900)

        img, _expected = harness.build([], x64=True, extra_setup=symbol)
        result = harness.quiet(harness.parse, img)
        document = pci_port.collect(result)
        row = document["vftables"][0]
        self.assertFalse(row["complete"])
        self.assertIsNotNone(row["walk_stopped_at"])


class TestTheMenu(unittest.TestCase):
    """The two menu entries, and the confirmation before anything is written."""

    def setUp(self):
        # the document first: building a database resets the mock (including the
        # menu attachments the registration below writes)
        self.tmpdir = tempfile.mkdtemp(prefix="pci_port_")
        _img, _result, self.document = port_of()
        harness.reset_modules()
        import pyclassinformer.pci_port as pci_port
        self.port = pci_port
        # the file the user picked last is module state: one test's file must
        # not be the default of the next test's dialog (a reset clears it too)
        import pyclassinformer.pci_report as pci_report
        pci_report.LAST_PATH.update({"path": "", "time": None})
        self.port._REGISTER_FAILED.clear()
        self.port.register_port_actions(register=True)

    def tearDown(self):
        self.port.register_port_actions(register=False)
        # one test unloads the plugin, which takes the export actions with it;
        # pci_chooser stays imported, so they have to be put back for whatever
        # runs after this class (nothing else registers them again)
        import pyclassinformer.pci_chooser as pci_chooser
        pci_chooser.register_export_actions(register=True)
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def write_port_file(self):
        path = os.path.join(self.tmpdir, "port.json")
        self.port.write_document_port = None
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(self.document))
        return path

    def test_the_import_entry_takes_a_report(self):
        """The JSON a person has is often the report they exported, not a port file.

        The entry says "from a JSON file" because it takes both: a report is
        converted (`document_from_report`), and what it cannot carry -- the
        analyst's comments -- is said before the plan (round 78, round 92).
        """
        import ida_kernwin
        import ida_funcs
        import pyclassinformer.pci_report as pci_report
        # the source: a database that has the names; the target: another one,
        # with the auto-generated names -- the two databases a report travels
        # between
        named_img, _expected = harness.build(harness.SI_CLASSES, x64=True)
        named = harness.quiet(harness.parse, named_img)
        path = os.path.join(self.tmpdir, "report.json")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(pci_report.build_json(named))
        img, result = target_of(harness.SI_CLASSES)
        # building a database resets the mock, the menu attachments with it
        self.port.register_port_actions(register=True)
        pci_report.remember(result)
        saved = ida_kernwin.FILE_ANSWER["value"]
        ida_kernwin.FILE_ANSWER["value"] = path
        try:
            action = [a for a in ida_kernwin.ACTIONS.values()
                      if a.label.startswith("PyClassInformer: Import")][0]
            _, out = harness.capture_stdout(action.handler.activate, None)
        finally:
            ida_kernwin.FILE_ANSWER["value"] = saved
        self.assertIn("the names of", out.lower())
        self.assertEqual(len(ida_kernwin.ASKED), 1)
        dog = [col for col in result.values() if col.name == "Dog"][0]
        self.assertEqual(ida_funcs.get_func_name(dog.vfeas[0]), "Dog::speak")
        self.assertEqual(os.path.basename(path), self.port._ask_default())

    def test_the_import_dialog_offers_the_report_just_exported(self):
        """One record, shared with pci_report: the JSON this plugin used last.

        The three exports and the import are used one after the other; asking
        for a name the user has to find again in the dialog is a step nobody
        needs (round 92).
        """
        import pyclassinformer.pci_report as pci_report
        path = os.path.join(self.tmpdir, "rtti_test_x64.json")
        pci_report.remember_path(path)
        self.assertEqual("rtti_test_x64.json", self.port._ask_default())

    def test_the_preview_hands_its_file_to_the_import(self):
        """Preview first, then import the same file: no second search."""
        path = self.write_port_file()
        img, result = target_of(harness.SI_CLASSES)
        harness.capture_stdout(self.port.import_port, path=path, result=result,
                               options=self.port.port_options(confirm=False),
                               dry_run=True)
        self.assertEqual(os.path.basename(path), self.port._ask_default())

    def test_the_two_actions_are_registered(self):
        import ida_kernwin
        for name, label, _what in self.port.PORT_ACTIONS:
            self.assertIn(name, ida_kernwin.ACTIONS)
            self.assertEqual(ida_kernwin.ACTIONS[name].label, label)
            self.assertIn(("PyClassInformer/", name), ida_kernwin.MENU_ATTACHMENTS)

    def test_the_entry_is_always_available(self):
        import ida_kernwin
        handler = self.port.port_action_t("apply")
        self.assertEqual(handler.update(None), ida_kernwin.AST_ENABLE_ALWAYS)

    def test_the_labels_say_what_they_do(self):
        self.assertEqual(
            [label for _name, label, _what in self.port.PORT_ACTIONS],
            ["PyClassInformer: Save the RTTI names for another database...",
             "PyClassInformer: Preview the RTTI names of another database...",
             "PyClassInformer: Import the RTTI names from a JSON file..."])

    def test_unregistering_removes_them(self):
        import ida_kernwin
        self.port.register_port_actions(register=False)
        for name, _label, _what in self.port.PORT_ACTIONS:
            self.assertNotIn(name, ida_kernwin.ACTIONS)
            self.assertNotIn(("PyClassInformer/", name), ida_kernwin.MENU_ATTACHMENTS)
        self.port.register_port_actions(register=True)

    def test_a_refused_registration_is_named_once(self):
        import ida_kernwin
        saved = ida_kernwin.register_action
        self.port._REGISTER_FAILED.clear()

        def boom(desc):
            raise ValueError("taken")

        ida_kernwin.register_action = boom
        try:
            _, first = harness.capture_stdout(self.port.register_port_actions, True)
            _, second = harness.capture_stdout(self.port.register_port_actions, True)
        finally:
            ida_kernwin.register_action = saved
            self.port._REGISTER_FAILED.clear()
        self.assertEqual(len([line for line in first.splitlines()
                              if "could not be registered" in line]),
                         len(self.port.PORT_ACTIONS))
        self.assertEqual(second, "")

    def test_the_entries_are_reported_when_the_answer_is_no(self):
        """A menu entry that cannot be added is named, and the action undone.

        ``attach_action_to_menu()`` answers "``\\return`` success"
        (kernwin.hpp:5752, :5754) and the SDK's helper unregisters the action
        when the attach fails (:5821-5827); the answer used to be ignored, so
        the entries were just missing (round 88).
        """
        import ida_kernwin
        saved = ida_kernwin.attach_action_to_menu
        self.port.register_port_actions(register=False)
        self.port._REGISTER_FAILED.clear()
        ida_kernwin.attach_action_to_menu = lambda path, name, flags=0: False
        try:
            _, out = harness.capture_stdout(self.port.register_port_actions, True)
            _, again = harness.capture_stdout(self.port.register_port_actions, True)
            left = [name for name, _label, _what in self.port.PORT_ACTIONS
                    if name in ida_kernwin.ACTIONS]
        finally:
            ida_kernwin.attach_action_to_menu = saved
            self.port._REGISTER_FAILED.clear()
            self.port.register_port_actions(register=True)
        self.assertEqual(len([line for line in out.splitlines()
                              if "could not be registered" in line]),
                         len(self.port.PORT_ACTIONS))
        self.assertIn("its menu entry could not be added", out)
        self.assertEqual(left, [])
        self.assertEqual(again, "")

    def test_a_reload_of_the_module_says_nothing(self):
        """A plugin reload re-executes this module; the entries stay.

        ``_load_port_actions()`` requires (and so reloads) ``pci_port`` every
        time the plugin is loaded, and ``pci_port`` requires ``ida_compat`` in
        turn -- a module-level set came back empty and the three entries were
        reported as somebody else's, in the plugin's own output, on every reload
        (round 89).
        """
        import importlib
        import ida_kernwin
        before = list(ida_kernwin.MENU_ATTACHMENTS)
        _, out = harness.capture_stdout(importlib.reload, self.port)
        self.assertEqual(out, "")
        self.assertEqual(ida_kernwin.MENU_ATTACHMENTS, before)
        for name, _label, _what in self.port.PORT_ACTIONS:
            self.assertIn(name, ida_kernwin.ACTIONS, name)

    def test_save_asks_for_a_path(self):
        import ida_kernwin
        saved = ida_kernwin.ask_file
        path = os.path.join(self.tmpdir, "asked.json")
        try:
            ida_kernwin.ask_file = lambda *args: path
            img, result = target_of(harness.SI_CLASSES)
            action = [a for a in ida_kernwin.ACTIONS.values()
                      if a.label.startswith("PyClassInformer: Save")][0]
            _, out = harness.capture_stdout(action.handler.activate, None)
            self.assertTrue(os.path.isfile(path))
            self.assertIn("saved to", out)
        finally:
            ida_kernwin.ask_file = saved

    def test_the_two_dialogs_say_what_they_are_for(self):
        """``for_saving`` and the ``FILTER `` title, as the plugin passes them.

        "``for_saving`` -- Whether the file will be used for saving"
        (apidoc/ida_kernwin.py:245) and "``prompt`` -- The dialog title, optionally
        prefixed with a filter" (:247).  The model threw all three arguments away,
        so a dialog that said the wrong thing -- a save that opened as a read, a
        title that was a file mask -- could not be seen (round 86).
        """
        import ida_kernwin
        path = os.path.join(self.tmpdir, "asked-by-the-model.json")
        saved = ida_kernwin.FILE_ANSWER["value"]
        ida_kernwin.FILE_ANSWER["value"] = path
        try:
            img, result = target_of(harness.SI_CLASSES)   # the save needs a result
            action = [a for a in ida_kernwin.ACTIONS.values()
                      if a.label.startswith("PyClassInformer: Save")][0]
            harness.capture_stdout(action.handler.activate, None)
            saving = ida_kernwin.ASKED_FILES[-1]
            self.assertTrue(os.path.isfile(path))
            harness.capture_stdout(self.port.import_port, result=result,
                                   options=self.port.port_options(confirm=False))
            reading = ida_kernwin.ASKED_FILES[-1]
        finally:
            ida_kernwin.FILE_ANSWER["value"] = saved
        self.assertEqual(1, saving[0])
        self.assertEqual(0, reading[0])
        for for_saving, defval, prompt in (saving, reading):
            self.assertTrue(prompt.startswith("FILTER "), prompt)
            title = prompt.split("\n", 1)[1]
            self.assertTrue(title, prompt)          # a title, not just a filter
            self.assertTrue(defval, "no file name offered")

    def test_apply_asks_the_file_and_confirms(self):
        import ida_kernwin
        import ida_funcs
        saved_file = ida_kernwin.ask_file
        path = os.path.join(self.tmpdir, "port.json")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(self.document))
        img, result = target_of(harness.SI_CLASSES)
        from pyclassinformer import pci_report
        pci_report.remember(result)
        try:
            ida_kernwin.ask_file = lambda *args: path
            action = [a for a in ida_kernwin.ACTIONS.values()
                      if a.label.startswith("PyClassInformer: Import")][0]
            _, out = harness.capture_stdout(action.handler.activate, None)
        finally:
            ida_kernwin.ask_file = saved_file
        self.assertEqual(len(ida_kernwin.ASKED), 1)
        self.assertIn("Apply the names of 2 vftables from test_x64.exe to this "
                      "database?", ida_kernwin.ASKED[0])
        self.assertEqual(ida_funcs.get_func_name(
            [col for col in result.values() if col.name == "Dog"][0].vfeas[0]),
            "Dog::speak")
        self.assertIn("Ported the names of", out)

    def test_the_preview_entry_writes_nothing(self):
        """The third entry: the same plan, no question, no write."""
        import ida_kernwin
        import ida_funcs
        saved_file = ida_kernwin.ask_file
        path = os.path.join(self.tmpdir, "preview.json")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(self.document))
        img, result = target_of(harness.SI_CLASSES)
        before = {ea: ida_funcs.get_func_name(ea) for ea in result}
        action = [a for a in ida_kernwin.ACTIONS.values()
                  if a.label.startswith("PyClassInformer: Preview")][0]
        try:
            ida_kernwin.ask_file = lambda *args: path
            _, out = harness.capture_stdout(action.handler.activate, None)
        finally:
            ida_kernwin.ask_file = saved_file
        self.assertIn("Would port", out)
        self.assertIn("Port plan:", out)
        self.assertEqual(ida_kernwin.ASKED, [])
        self.assertEqual({ea: ida_funcs.get_func_name(ea) for ea in result}, before)
        self.assertNotIn("Dog::speak", before.values())

    def test_the_preview_says_which_file_and_architecture(self):
        img, result = target_of(harness.SI_CLASSES)
        counters, out = harness.capture_stdout(
            self.port.apply_document, self.document, result, dry_run=True)
        self.assertIn("Port file of test_x64.exe (x64, 2 vftables)", out)
        self.assertNotIn("Warning: the port file was written in", out)
        self.assertEqual(counters["renamed"], 4)

    def test_an_architecture_that_differs_is_said(self):
        document = json.loads(json.dumps(self.document))
        document["architecture"] = "x86"
        img, result = target_of(harness.SI_CLASSES)
        counters, out = harness.capture_stdout(
            self.port.apply_document, document, result, dry_run=True)
        self.assertIn("Warning: the port file was written in an x86 database, "
                      "this one is x64", out)
        # ... and it is a warning, not a refusal: the plan is still there
        self.assertIn("Port plan:", out)

    def test_a_refused_confirmation_writes_nothing(self):
        import ida_kernwin
        path = os.path.join(self.tmpdir, "port.json")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(self.document))
        img, result = target_of(harness.SI_CLASSES)
        from pyclassinformer import pci_report
        pci_report.remember(result)
        ida_kernwin.ASK_YN_ANSWER["value"] = 0
        try:
            counters, out = harness.capture_stdout(self.port.import_port, path)
        finally:
            ida_kernwin.ASK_YN_ANSWER["value"] = 1
        self.assertIsNone(counters)
        self.assertIn("Canceled", out)
        self.assertTrue(all(name.startswith("sub_")
                            for names in names_of(result).values() for name in names))

    def test_a_canceled_file_dialog_does_nothing(self):
        import ida_kernwin
        saved = ida_kernwin.ask_file
        try:
            ida_kernwin.ask_file = lambda *args: None
            counters, out = harness.capture_stdout(self.port.import_port)
        finally:
            ida_kernwin.ask_file = saved
        self.assertIsNone(counters)
        self.assertEqual(out, "")

    def test_a_wrong_file_writes_nothing(self):
        """Neither a port file nor a report: refused, and nothing is parsed."""
        path = os.path.join(self.tmpdir, "wrong.json")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write('{"format": "something-else", "vftables": []}')
        counters, out = harness.capture_stdout(self.port.import_port, path)
        self.assertIsNone(counters)
        self.assertIn("is not a port file", out)
        self.assertIn("not a report of this plugin either", out)

    def test_a_report_of_a_database_without_names_writes_nothing(self):
        """The report is read, the plan runs, and every slot says why it cannot."""
        path = os.path.join(self.tmpdir, "report.json")
        from pyclassinformer import pci_report
        _img, result = target_of(harness.SI_CLASSES)
        pci_report.write(path, result, "json")
        counters, out = harness.capture_stdout(self.port.import_port, path)
        self.assertIsNotNone(counters)
        self.assertIn("is a report of this plugin, not a port file", out)
        self.assertEqual(counters.get("vftables"), 2)
        self.assertEqual(counters.get("renamed", 0), 0)
        self.assertTrue(all(name.startswith("sub_")
                            for names in names_of(result).values() for name in names))

    def test_the_dialogs_have_a_title_and_a_json_filter(self):
        """The third argument of ask_file() is a title that carries the filter.

        A bare ``*.json`` there is a dialog *called* ``*.json`` with no filter at
        all (apidoc/ida_kernwin.py:236, kernwin.hpp:8640), which is what both
        dialogs passed until round 79 -- and the model cannot tell, because it
        ignores the three arguments.
        """
        import ida_kernwin
        asked = []
        saved = ida_kernwin.ask_file
        _img, result, _document = port_of()
        try:
            ida_kernwin.ask_file = lambda *args: (asked.append(args), None)[1]
            harness.capture_stdout(self.port.save_port, result)
            harness.capture_stdout(self.port.import_port)
        finally:
            ida_kernwin.ask_file = saved
        self.assertEqual([args[0] for args in asked], [1, 0])
        for _saving, default, prompt in asked:
            self.assertTrue(default.endswith(".json"), default)
            self.assertTrue(prompt.startswith("FILTER "), prompt)
            description, title = prompt[len("FILTER "):].split("\n", 1)
            self.assertIn("*.json", description)
            self.assertTrue(title and "*" not in title, title)
            # the C++ parameter is a printf format string (kernwin.hpp:8654)
            self.assertNotIn("%", prompt)
        self.assertEqual(asked[0][2], self.port.SAVE_PROMPT)
        self.assertEqual(asked[1][2], self.port.READ_PROMPT)

    def test_the_file_used_last_is_offered_again(self):
        """The preview is followed by the apply; the dialog should not ask twice."""
        import ida_kernwin
        path = os.path.join(self.tmpdir, "saved.json")
        _img, result, _document = port_of()
        self.port.write_document(result, path)
        asked = []
        saved = ida_kernwin.ask_file
        try:
            ida_kernwin.ask_file = lambda *args: (asked.append(args), None)[1]
            counters, _out = harness.capture_stdout(self.port.import_port)
            self.assertIsNone(counters)
            # the first dialog of a session offers a new file name, not a path
            self.assertEqual(asked[0][1], self.port._default_name())
            _counters, _out = harness.capture_stdout(self.port.import_port, path,
                                                     None, None, True)
            _counters, _out = harness.capture_stdout(self.port.import_port)
        finally:
            ida_kernwin.ask_file = saved
        self.assertEqual(self.port.last_path(), path)
        # the documented defval is "the initial file name", not a path
        self.assertEqual(asked[-1][1], os.path.basename(path))
        import pyclassinformer.pci_report as pci_report
        pci_report.LAST_PATH["path"] = ""

    def test_the_plugin_loads_and_unloads_them(self):
        import importlib
        import sys
        import ida_kernwin
        if harness.ROOT not in sys.path:
            sys.path.insert(0, harness.ROOT)
        plugin = importlib.import_module("pyclassinformer_plugin")
        entry = plugin.PLUGIN_ENTRY()
        names = [name for name, _label, _what in self.port.PORT_ACTIONS]
        self.port.register_port_actions(register=False)
        for name in names:
            self.assertNotIn(name, ida_kernwin.ACTIONS)
        entry.init()
        for name in names:
            self.assertIn(name, ida_kernwin.ACTIONS)
        entry.term()
        for name in names:
            self.assertNotIn(name, ida_kernwin.ACTIONS)
            self.assertNotIn(("PyClassInformer/", name), ida_kernwin.MENU_ATTACHMENTS)


class TestARunBelongsToOneDatabase(unittest.TestCase):
    """The result of a run is the RTTI of *one* database (round 139).

    A session can open several databases, and the result the port keeps for its
    export actions used to be the session's: *Save the RTTI names* in a second
    database wrote the first one's classes into a port file for the second.
    """

    def setUp(self):
        harness.reset_modules()

    def _remember_a_run(self):
        import pyclassinformer.pci_report as pci_report
        img, _expected = harness.build(harness.SI_CLASSES, x64=True)
        result = harness.quiet(harness.parse, img)
        pci_report.remember(result)
        return pci_report, result

    def test_a_result_of_another_database_is_not_reused(self):
        import ida_loader
        import pyclassinformer.pci_port as pci_port
        pci_report, result = self._remember_a_run()
        self.assertIs(pci_report.last_result(), result)
        saved = ida_loader.IDB_PATH
        ida_loader.IDB_PATH = "/tmp/another-database.i64"
        try:
            self.assertIsNone(pci_report.last_result())
            _, out = harness.capture_stdout(pci_port._result_for)
        finally:
            ida_loader.IDB_PATH = saved
        # a fresh parse of the database that is open, not the other one's result
        self.assertIn("Parsing the RTTI of this database first", out)
        # and the reason is the other database, not "no earlier run" (round 142)
        self.assertIn("(the last run was in another database)", out)

    def test_a_run_that_found_nothing_says_so(self):
        """``run_pci()`` remembers ``None`` when nothing was found.

        The export actions then have nothing, and a parse here is needed -- but
        "no earlier run" would be wrong: there *was* a run, in this database,
        and it found no RTTI (round 142).
        """
        import pyclassinformer.pci_port as pci_port
        pci_report, _result = self._remember_a_run()
        pci_report.remember(None)
        _, out = harness.capture_stdout(pci_port._result_for)
        self.assertIn("(the last run found no RTTI here)", out)

    def test_no_run_at_all_says_no_earlier_run(self):
        import pyclassinformer.pci_port as pci_port
        _, out = harness.capture_stdout(pci_port._result_for)
        self.assertIn("(no earlier run)", out)

    def test_the_same_database_reuses_its_own_result(self):
        import pyclassinformer.pci_port as pci_port
        pci_report, result = self._remember_a_run()
        _, out = harness.capture_stdout(pci_port._result_for)
        self.assertIs(pci_port._result_for(), result)
        self.assertEqual(out, "")



class TestTheShapesTheParsersWereNeverAsked(unittest.TestCase):
    """The answers of the name parsers that the corpus never asks for.

    Every one of these is a small refusal in a function whose other answers the
    tool reads thousands of times -- an empty tail, a class path that is a
    template, a name with no ``@@``.  §12 of the inventory listed them as lines
    no run executes; a parser takes strings, so each is a line a test can reach
    without a database (round 220).
    """

    def test_an_empty_tail_names_no_method(self):
        import pyclassinformer.pci_port as pci_port
        for tail in (None, "", "   "):
            self.assertEqual("", pci_port._method_from_tail(tail), tail)

    def test_a_class_path_that_is_not_a_class_is_not_rebuilt(self):
        """``?$vector@H@@`` is a template and ``?0?`` a special name."""
        import pyclassinformer.pci_port as pci_port
        self.assertEqual("", pci_port._class_from_rest("?$vector@H@@UAEXXZ"))
        self.assertEqual("", pci_port._class_from_rest("?0?@@X"))
        self.assertEqual("Dog", pci_port._class_from_rest("Dog@@UEAAXXZ"))

    def test_a_demangled_name_without_a_class_is_other(self):
        """``::speak`` has a method and no class, and ``Dog::`` the other way."""
        import pyclassinformer.pci_port as pci_port
        self.assertEqual(("", "", "other"), pci_port.split_name("Dog::"))
        self.assertEqual(("", "", "other"), pci_port.split_name("::speak"))
        self.assertEqual(("", "", "other"), pci_port.split_name("?speak@Animal"))

    def test_a_mangled_name_without_the_double_at_sign_has_no_signature(self):
        import pyclassinformer.pci_port as pci_port
        self.assertEqual("", pci_port.slot_signature("?speak@Animal"))
        self.assertEqual("", pci_port.slot_signature("?@Animal@@UEAAXXZ"))

    def test_a_chain_that_is_not_a_list_is_damage(self):
        """``_paths_damaged()`` reads a port file an editor may have cut."""
        import pyclassinformer.pci_port as pci_port
        self.assertTrue(pci_port._paths_damaged({"hierarchy": "not a list"}))
        self.assertTrue(pci_port._paths_damaged({"hierarchy": [["a"], "b"]}))
        self.assertFalse(pci_port._paths_damaged({"hierarchy": [["a"], []]}))
        self.assertFalse(pci_port._paths_damaged({}))
        self.assertTrue(pci_port._paths_damaged(
            {"all_hierarchy_paths": [{"path": "not a list"}]}))

    def test_two_vftables_that_know_the_same_methods_are_not_ambiguous(self):
        """The same class twice in a file: a name that agrees is not a doubt."""
        import pyclassinformer.pci_port as pci_port

        class Col(object):
            offset = 0
            name = "Dog"

        first = {"class": "Dog", "methods": ["speak"], "offset": 0}
        second = {"class": "Dog", "methods": ["speak"], "offset": 0}
        self.assertEqual((first, ""), pci_port._choose([first, second], Col()))
        second["methods"] = ["bark"]
        chosen, why = pci_port._choose([first, second], Col())
        self.assertIsNone(chosen)
        self.assertIn("ambiguous", why)

    def test_a_base_that_is_the_class_itself_is_skipped(self):
        """A hierarchy that names the class as its own base cannot be walked."""
        import pyclassinformer.pci_port as pci_port
        index = {"Animal": [{"class": "Animal", "slots": 2, "methods": ["speak"]}]}
        records, tier, why = pci_port._candidates(
            index, "Dog", "?Dog@@", 2, ["Dog", "Animal"], [])
        self.assertEqual("Animal", records[0]["class"])
        self.assertEqual("base", tier)
        self.assertEqual("", why)

    def test_a_class_the_file_files_twice_is_said_to_be_unusable(self):
        """A row whose slot count matches but whose list is short says nothing.

        ``_class_candidates()`` answers with a sentence for each way a port
        file's class cannot be used; the last one -- the file has a row with
        this many slots and no complete row among them -- had no coverage
        (round 220).
        """
        import pyclassinformer.pci_port as pci_port
        index = {"Dog": [{"slots": 3, "complete": True},
                         {"slots": 2, "complete": False}]}
        records, why = pci_port._class_candidates(index, "Dog", 2)
        self.assertEqual([], records)
        self.assertEqual("", why)

    def test_the_gate_in_front_of_the_plan_reads_everything_the_plan_reads(self):
        """``document_problem()`` is a superset of ``_unreadable()``.

        Round 221 removed the ``counters is None`` of ``apply_document()``: it
        could not run, because a document that reaches the plan has already been
        refused by ``document_problem()`` if a plan could not read it.  That is
        an argument, so it is a test too -- a document the gate passes must be a
        document the plan can read.
        """
        import pyclassinformer.pci_port as pci_port
        documents = [{}, [], "a string", None,
                     {"format": "not ours", "format_version": 1, "vftables": []},
                     {"format": pci_port.KIND, "format_version": 1, "vftables": "x"},
                     {"format": pci_port.KIND, "format_version": 1, "vftables": [1]},
                     {"format": pci_port.KIND, "format_version": 1, "vftables": []}]
        passed = 0
        for document in documents:
            if pci_port.document_problem(document):
                continue
            passed += 1
            self.assertEqual("", pci_port._unreadable(document), document)
        self.assertEqual(1, passed)

    def test_a_slot_outside_every_function_has_no_comment_to_carry(self):
        """``_method_comment()``'s ``start == BADADDR``, with no reason given.

        ``_function_start()`` answers ``(BADADDR, "")`` for an address no
        function holds -- not a question that failed, an answer that was "no
        function here".  §12 called the line an input the corpus lacks; an
        address outside every function is one a test can ask for (round 221).
        """
        import pyclassinformer.pci_port as pci_port
        harness.build(harness.SI_CLASSES, x64=True)
        self.assertEqual((18446744073709551615, ""),
                         pci_port._function_start(0x140002000))
        self.assertEqual("", pci_port._method_comment(0x140002000, False))
        self.assertEqual("", pci_port._method_comment(0x140002000, True, {}))

    def test_a_function_start_that_cannot_be_asked_says_nothing(self):
        """``_library_flags()``'s ``continue``: the question itself failed.

        §12 called it a refusal of IDA's; it is a refusal the double can make --
        ``ida_compat.func_start()`` raising is a database whose answer never
        comes (round 98's reason for wrapping the call), and the pass skips the
        action instead of ending the menu entry with a traceback (round 221).
        """
        import pyclassinformer.ida_compat as ida_compat
        import pyclassinformer.pci_port as pci_port

        def boom(ea):
            raise ValueError("the database did not answer")

        saved = ida_compat.func_start
        ida_compat.func_start = boom
        try:
            counters = {}
            entry = {"class": "Dog", "actions": [{"ea": 0x140001000, "name": "Dog::speak"}]}
            pci_port._library_flags(entry, counters)
        finally:
            ida_compat.func_start = saved
        self.assertEqual({}, counters)

    def test_a_dry_run_counts_the_hierarchy_it_would_write(self):
        """``apply_plan()``: a plan with a hierarchy comment, previewed.

        The branch is the dry-run half of "write the class hierarchy": nothing
        is written, and the counter says the run would have.  A plan is a dict,
        so a test can hand in the one shape the corpus does not produce (a
        class whose hierarchy differs, in a preview) -- round 222.
        """
        import pyclassinformer.pci_port as pci_port
        harness.build(harness.SI_CLASSES, x64=True)
        answer = {"matched": [{"vftable": 0x140003000, "class": "Dog", "slots": 0,
                               "actions": [], "hierarchy_text": "Animal"}],
                  "unmatched": []}
        options = pci_port.port_options(comments=True)
        counters, out = harness.capture_stdout(
            pci_port.apply_plan, answer, options, dry_run=True)
        self.assertEqual(1, counters["hierarchy"])
        self.assertEqual("", out)

    def test_a_column_with_no_class_name_is_not_a_row(self):
        """``collect()`` leaves out what ``plan()`` would have to call unnamed.

        The parser never produces such a column (a locator without a type
        descriptor name is not a locator), so the guard is asked for here with a
        hand-made one -- in both halves of the tool, because the two answer it
        differently: ``collect()`` writes no row, ``plan()`` says why.
        """
        import pyclassinformer.pci_port as pci_port

        class Col(object):
            name = ""

        img, _expected = harness.build(harness.SI_CLASSES, x64=True)
        document = pci_port.collect({0x140001000: Col()})
        self.assertEqual([], document["vftables"])
        planned = pci_port.plan(document, {0x140001000: Col()})
        self.assertEqual([], planned["matched"])
        self.assertEqual(["the vftable has no class name"],
                         [row["reason"] for row in planned["unmatched"]])

    def test_a_database_without_ask_yn_confirms(self):
        """``_confirm()`` says yes when there is no question to ask.

        A model without ``ask_yn`` is the old API (or a test double narrow
        enough to have forgotten it): there is nobody to ask and nothing to
        undo, so the answer is yes -- the caller that wanted a gate asked for
        one with ``confirm=True``, which is the option this branch is under.
        """
        import ida_kernwin
        import pyclassinformer.pci_port as pci_port
        saved = ida_kernwin.ask_yn
        del ida_kernwin.ask_yn
        try:
            self.assertTrue(pci_port._confirm("write 2 names?"))
        finally:
            ida_kernwin.ask_yn = saved


class TestATemplateClassNameIsWritten(unittest.TestCase):
    """A template class is a class the classifier names -- and ports (round 238).

    The classifier has written ``Box<int>::get`` since round 236, and the port
    tool refused to write the same name into another database: ``can_be_a_class``
    compared every ``::``-part with ``is_identifier``, so ``Box<int>`` was no
    class and every slot of a template class was counted ``not_a_name``.  The
    plugin named a class it could not port.  The rule is now syntax (a template
    whose head and arguments are names is a class) and the *database* still has
    the last word: ``plan()`` asks ``is_ident()`` before it plans the write.
    """

    def _port_file(self):
        """A port file of ``Base`` with one method, from a database that names it."""
        import pyclassinformer.pci_port as pci_port
        classes = [{"name": "Base", "bases": [], "vftables": [
            {"offset": 0, "methods": ["Base::get"]}]}]
        img, _expected = harness.build(classes, x64=True, name_functions=True)
        return pci_port.collect(harness.quiet(harness.parse, img))

    def _target(self):
        classes = [{"name": "Box<int>", "bases": ["Base"], "vftables": [
            {"offset": 0, "methods": ["Box<int>::get"]}]}]
        img, _expected = harness.build(classes, x64=True, name_functions=False)
        return harness.quiet(harness.parse, img)

    def test_a_slot_matched_through_a_base_is_named_under_the_template(self):
        import pyclassinformer.pci_port as pci_port
        answer = pci_port.plan(self._port_file(), self._target())
        self.assertEqual(1, len(answer["matched"]))
        entry = answer["matched"][0]
        self.assertEqual("Box<int>", entry["class"])
        self.assertEqual("base", entry["tier"])
        self.assertEqual([("Box<int>::get", "")],
                         [(action["name"], action["reason"])
                          for action in entry["actions"]])

    def test_the_dry_run_writes_it_and_counts_no_refusal(self):
        import pyclassinformer.pci_port as pci_port
        options = pci_port.port_options(force=False, add_funcs=False,
                                        comments=True, confirm=False)
        counters, out = harness.capture_stdout(pci_port.apply_plan,
                                               pci_port.plan(self._port_file(),
                                                             self._target()),
                                               options, dry_run=True)
        # the name is planned, not refused: one rename and none of the counters
        # a refused or unreadable name goes into
        self.assertEqual({"vftables": 1, "unmatched": 0, "renamed": 1}, counters)
        self.assertEqual("", out)

    def test_the_database_that_cannot_keep_it_says_so_and_which_name(self):
        """A space in the class name is composed and then refused by ida.cfg.

        The rule in :func:`can_be_a_class` is syntax; the characters are the
        database's.  So the tool says the name it would have written, the slot
        keeps its own, and the counter is the one for "a name the file has and
        this tool may not keep" -- not "the file had no name".
        """
        import pyclassinformer.pci_port as pci_port
        classes = [{"name": "Box< int >", "bases": ["Base"], "vftables": [
            {"offset": 0, "methods": ["Box< int >::get"]}]}]
        img, _expected = harness.build(classes, x64=True, name_functions=False)
        target = harness.quiet(harness.parse, img)
        answer = pci_port.plan(self._port_file(), target)
        action = answer["matched"][0]["actions"][0]
        self.assertEqual(("", "not_a_name"), (action["name"], action["reason"]))
        self.assertEqual("Box< int >::get", action["refused"])
        options = pci_port.port_options(force=False, add_funcs=False,
                                        comments=True, confirm=False)
        counters, out = harness.capture_stdout(pci_port.apply_plan, answer,
                                               options, dry_run=True)
        self.assertEqual(1, counters.get("not_a_name"))
        self.assertIn("Box< int >::get would be stored with '_'", out)


class TestANestedTemplateConstructor(unittest.TestCase):
    """The class of a name is in front of its *last* ``::`` outside ``<>`` (round 239).

    A constructor of a nested template is spelled
    ``Box<std::pair<int,int>>::Box<std::pair<int,int>>(void)``, and the last
    ``::`` in that text is the one inside ``std::pair``.  ``rpartition("::")``
    cut there: the class was ``Box<std::pair<int,int>>::Box<std``, the method
    ``pair<int,int>>``, and the kind ``member`` -- so the port file said the
    class had a method called ``pair<int,int>>``, and the counter said "could
    not be named here" where the fact is "the constructor of another class".
    """

    CTOR = "Box<std::pair<int,int>>::Box<std::pair<int,int>>(void)"
    DTOR = "Box<std::pair<int,int>>::~Box<std::pair<int,int>>(void)"

    def test_the_constructor_of_a_nested_template_is_a_constructor(self):
        self.assertEqual(("Box<std::pair<int,int>>", "Box<std::pair<int,int>>",
                          "ctor"), self.port().split_name(self.CTOR))
        self.assertEqual(("Box<std::pair<int,int>>", "~Box<std::pair<int,int>>",
                          "dtor"), self.port().split_name(self.DTOR))

    def test_the_counter_says_constructor_and_not_could_not_be_named(self):
        port = self.port()
        self.assertEqual(("", "ctor"),
                         port.destination_name("Base", "Box<std::pair<int,int>>",
                                               self.CTOR))
        # one counter word for both: a constructor and a destructor are refused
        # for the same reason -- their name *is* the class's -- and the words
        # are "constructor of another class" (`COUNTER_WORDS`)
        self.assertEqual(("", "ctor"),
                         port.destination_name("Base", "Box<std::pair<int,int>>",
                                               self.DTOR))

    def test_the_port_file_says_the_method_of_the_constructor(self):
        """The ``method`` field of a slot is the method's name, not a fragment."""
        import pyclassinformer.pci_port as pci_port
        classes = [{"name": "Box<std::pair<int,int>>", "bases": [], "vftables": [
            {"offset": 0, "methods": [self.CTOR]}]}]
        img, _expected = harness.build(classes, x64=True, name_functions=True)
        document = pci_port.collect(harness.quiet(harness.parse, img))
        self.assertEqual(["Box<std::pair<int,int>>"],
                         [slot["method"] for slot in document["vftables"][0]["methods"]])

    def test_a_name_whose_brackets_do_not_balance_is_cut_as_before(self):
        """A malformed name is no template: it keeps the cut it always had."""
        self.assertEqual(("Dog", "speak", "member"),
                         self.port().split_name("Dog::speak(A<int)"))
        # and a name whose only ``::`` is inside its brackets has no method in
        # it at all: it is a class name, and ``split_name`` answers ``other``
        # instead of reading the scope of the template argument as a class
        self.assertEqual(("", "", "other"),
                         self.port().split_name("Box<std::pair<int,int>>"))
        self.assertIsNone(self.port()._last_scope_cut("Box<std::pair<int,int>>"))
        self.assertEqual(("", "", "other"), self.port().split_name("Box<::"))

    def test_the_mangled_constructor_of_a_template_is_still_a_constructor(self):
        """``??0?$Box@H@@``: the class cannot be rebuilt, the kind can."""
        self.assertEqual(("", "", "ctor"), self.port().split_name("??0?$Box@H@@QAE@XZ"))

    def test_the_plain_names_are_unchanged(self):
        port = self.port()
        self.assertEqual(("Dog", "Dog", "ctor"), port.split_name("Dog::Dog"))
        self.assertEqual(("Dog", "~Dog", "dtor"), port.split_name("Dog::~Dog"))
        self.assertEqual(("Box<int>", "Box<int>", "ctor"),
                         port.split_name("Box<int>::Box<int>(void)"))
        self.assertEqual(("Box<std::pair<int,int>>", "speak", "member"),
                         port.split_name("Box<std::pair<int,int>>::speak(void)"))

    @staticmethod
    def port():
        import pyclassinformer.pci_port as pci_port
        return pci_port


class TestTheArgumentsThePortTakes(unittest.TestCase):
    """The walks of the port that answer whether a caller passes something.

    Round 265 measured §10's half-taken branches: these three are the sides of
    a default nobody had taken, and each is a shape this module says it
    supports -- a caller with its own ``utils``, a caller-provided locator
    object, and a dry run that keeps no set.
    """

    def test_collect_takes_the_utils_it_is_given(self):
        """``collect(result, u=...)`` reads ``u`` instead of asking for one.

        ``pci_port.collect()`` defaults to ``pci_utils.utils.get()``
        (``pci_port.py:1017``) and every caller in the package leaves it out;
        the other side had never run, so a version that ignored the argument
        and read the global anyway would have passed the suite.
        """
        import pyclassinformer.pci_port as pci_port
        import pyclassinformer.pci_utils as pci_utils
        img, result = target_of(harness.SI_CLASSES)
        given = pci_utils.utils.get()
        self.assertEqual(pci_port.collect(result), pci_port.collect(result, u=given))
        self.assertTrue(pci_port.collect(result)["vftables"])

    def test_a_locator_without_an_owner_question_still_has_its_bases(self):
        """``_nearest_first()`` asks who owns the vftable only when it can.

        A caller-provided locator object -- the shape several tests of this
        file build with ``types.SimpleNamespace`` -- has no
        ``get_owner_name()``, and ``pci_port.py:1751`` is the branch for it;
        it had never run, so the order it answers without an owner was untested
        (round 265).
        """
        import types
        import pyclassinformer.pci_port as pci_port
        col = types.SimpleNamespace(name="D")
        self.assertEqual(pci_port._nearest_first(col, "D", ["B", "A"], {}),
                         ["B", "A"])
        # ... and an owner is what comes before them when there is one
        col.get_owner_name = lambda result: "O"
        self.assertEqual(pci_port._nearest_first(col, "D", ["B", "A"], {}),
                         ["O", "B", "A"])

    def test_a_dry_run_without_a_set_counts_every_question(self):
        """``flagged=None`` is the dry run of a caller that keeps no set.

        The run's preview passes the set that makes one function one flag
        (``pci_port.py:2353-2357``); a caller that passes none gets every
        question counted, and that half had never run (round 265).
        """
        import ida_funcs
        import pyclassinformer.pci_port as pci_port
        img, result = target_of(harness.SI_CLASSES)
        dog = [col for col in result.values() if col.name == "Dog"][0]
        start = dog.vfeas[0]
        self.assertFalse(ida_funcs.get_func_flags(start) & ida_funcs.FUNC_LIB)
        counters = {}
        pci_port._library_flag(start, start, counters, dry_run=True, flagged=None)
        self.assertEqual(1, counters["library"])
        # nothing was written: it is a dry run
        self.assertFalse(ida_funcs.get_func_flags(start) & ida_funcs.FUNC_LIB)


if __name__ == "__main__":
    unittest.main()
