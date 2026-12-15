"""Carry the RTTI knowledge of one database into another build of the binary.

Two databases of the same program -- a debug build and a release build, a
patched and an unpatched binary, an old and a new version -- have the same
classes in them, but usually only one of them has the *names*: a PDB, a mangled
symbol table, or an hour of analysis.  This module moves what is known from one
to the other, and nothing else.

The flow is three actions of the plugin's own *PyClassInformer* menu:

1. **Save the RTTI names for another database** -- in the database that knows the
   names, write a port file (a small JSON document): per vftable the class, the
   offset of the vftable in the class, the number of slots, whether the class is
   a library class, the base classes, and the name of every slot.
2. **Preview the RTTI names of another database** -- the same match as the
   action below, printed and counted, with no question and no write.
3. **Import the RTTI names from a JSON file** -- in the database that has the
   auto-generated names, parse its own RTTI, match every vftable it found
   against the port file (or against a report this plugin exported), and give
   the matched functions their name from it.
   Both actions start with what the port file says about itself (its input
   file, architecture, size, version and date), and a file from another
   architecture is called out before the plan.

How a vftable is matched
------------------------
A name may only be written where the *slot* means the same thing in both
databases, so a match needs facts about the binary, not guesses about it:

* the class and the number of slots are the same.  The class is the same when
  its name is, or when the mangled name of its type descriptor is: two databases
  of one binary store the same mangled name, while the demangled one depends on
  the demangler that wrote the name into the database; or
* the class of this database is not in the port file at all, but one of its base
  classes is, that base class has the same number of slots in the port file, and
  the hierarchy of the port file is covered by the hierarchy of this database
  (a sub-class only the newer build has, derived from a class both know);
* the vftable offset in the class agrees when a class has several vftables
  (multiple inheritance): that is what tells the primary vftable of a class from
  the one of a base subobject.

Nothing is matched on a *similar* name.  A class that is called differently, or
that has a different number of slots, or whose method list is not complete (the
walk hit a slot IDA has not made code, or the 8192-slot limit), is left alone and
named in the output together with the reason.  A wrong name is worse than no
name.

What is applied
---------------
* the function names of the matched vftables.  A name IDA did not generate (an
  analyst's name, a symbol) is **not** replaced unless ``force`` is set, and a
  name this tool wrote is not touched again (the second run counts it as
  "already named").  The name is carried as the string the source holds,
  whichever way it got it: what a person typed, what a PDB gave the database
  (mangled ``?speak@Dog@@UEAAXXZ`` or demangled ``Dog::speak``), what a map file
  gave it.  A mangled name is the better one to carry -- it *is* the signature --
  so a slot matched through a base class has the class component of its mangling
  rewritten (``?speak@Puppy@@UEAAXXZ``) instead of being recomposed as
  ``Puppy::speak``; a name that cannot become a name of this class (an operator,
  a lambda invoker, a constructor) is not written at all.
* ``FUNC_LIB`` on those functions when the class is a library class in the port
  file: the answer came from the class name, so it is the same fact in both
  databases.
* the class hierarchy as a *repeatable* comment on the vftable, and only for a
  class whose own hierarchy this database could not read (a vftable only a
  symbol names, a damaged class hierarchy descriptor).  It never replaces a
  comment, and it says which file it came from.
* the comments of the analyst's -- the item comment of a vftable and the two
  function comments of a method -- when the two vftables are the same class.
  The annotations of this plugin do not travel (they describe the RTTI of the
  database they were written in), the text is written without the prefix (so
  that the next annotation run does not replace it), and a comment of this
  database's own analyst is never replaced by one from another database.

Not applied, deliberately: prototypes, structure types and variable names.  A
name is a fact this database can check (the slot points at a function); a
prototype is a claim about the ABI that has to be trusted, and a wrong prototype
silently changes how the decompiler reads the function.  The port file does not
carry them, so a later version cannot apply them by accident either.

The port file
-------------
``{"format": "pyclassinformer-port", "format_version": 1, ...}`` -- see
:func:`collect`.  A file that is neither a port file nor a report of this plugin
(a truncated download, another tool's JSON) is refused with a sentence that says
why: applying names out of the wrong file is worse than doing nothing.

A *report* -- the JSON the plugin already exports for a person or a script
("Export RTTI report as JSON...") -- carries the same per-slot names, so it is a
source too, converted by :func:`document_from_report`.  It carries the class
hierarchy as well, per vftable: the conversion reads ``all_hierarchy_paths``,
the paths of every vftable of the class, which is what the base class array says
in a port file.  It carries less, and the
difference is said before the plan: no comments of the analyst's (a report never
had them), and a method list counts as complete only when neither the walk nor
the end check stopped.  Using the report the old database already exported is
what makes the tool usable after that database is gone.
"""

import codecs
import json
import os
import time

import ida_bytes
import ida_funcs
import ida_idaapi
import ida_kernwin
import ida_name

ida_idaapi.require("pyclassinformer")
ida_idaapi.require("pyclassinformer.ida_compat")
ida_idaapi.require("pyclassinformer.pci_utils")
ida_idaapi.require("pyclassinformer.msvc_rtti")
ida_idaapi.require("pyclassinformer.pci_report")
ida_idaapi.require("pyclassinformer.pci_annotate")
import pyclassinformer.ida_compat as ida_compat
import pyclassinformer.pci_config as pci_config
import pyclassinformer.pci_utils as pci_utils
import pyclassinformer.msvc_rtti as msvc_rtti
import pyclassinformer.pci_report as pci_report
import pyclassinformer.pci_annotate as pci_annotate

#: the marker that tells a port file from any other JSON this plugin writes
KIND = "pyclassinformer-port"

#: the type of every field a row and a slot carry.  A port file comes from
#: somewhere -- a colleague, a download, a run whose file someone edited -- and a
#: field of the wrong type used to be found by whichever code happened to join
#: it first: ``"library": "no"`` is a *string* that is true, so every matched
#: function was marked as library code, and ``"bases": [1]`` raised a TypeError
#: out of the menu action instead of refusing the file (round 93)
ROW_TEXT = ("class", "mangled", "comment")
ROW_NUMBERS = ("vftable", "offset", "slots", "walk_stopped_at",
               "end_check_failed_at")
#: the numbers of a row that are addresses and may be absent: a method list that
#: is whole carries neither of them
ROW_ABSENT = ("walk_stopped_at", "end_check_failed_at")
ROW_FLAGS = ("complete", "library")
SLOT_TEXT = ("name", "method", "signature", "comment", "repeatable")
SLOT_FLAGS = ("pure",)

#: the keys of each object of a port file that this version *reads*.  A key
#: outside them is not damage -- the format is open in both directions, so a
#: field a later version adds is ignored instead of refused (round 122) -- but
#: it is not silent any more: a slot whose ``"signature"`` is spelled
#: ``"siganature"`` is a slot *without* one, and the signature is the one thing
#: that keeps an apply from writing the name of another method into a slot this
#: build gave to it (round 121, round 242)
DOCUMENT_KEYS = ("format", "format_version", "generated", "plugin_version",
                 "input_file", "imagebase", "architecture", "vftables",
                 "converted_from", "converted_from_format_version")
ROW_KEYS = ROW_TEXT + ROW_NUMBERS + ROW_FLAGS + ("methods", "bases")
SLOT_KEYS = SLOT_TEXT + SLOT_FLAGS


def keys_not_read(document):
    """``[(place, kind, keys)]``: what a port file carries and nothing reads.

    ``place`` names where the keys were found (``"slot 2 of vftable entry 0"``)
    so the sentence can be checked against the file, and ``kind`` is one of
    ``"slot"``, ``"vftable"`` and ``"file"`` -- the three objects whose keys this
    version reads, and therefore the three lists :func:`_say_keys_not_read` can
    quote.

    A key nobody reads is not damage: the format is open in both directions, and
    a field a later version adds has to be ignored by this one (round 122).
    What was wrong is that it was ignored *in silence*: ``"siganature"`` for
    ``"signature"`` is a slot with no signature, and the signature is what
    :func:`plan` compares before it writes a name into a slot that holds that
    method (round 121).  A key that is not read is a field the analyst believed
    travelled, and it did not.
    """
    found = []
    if not isinstance(document, dict):
        return found
    unknown = [key for key in document if key not in DOCUMENT_KEYS]
    if unknown:
        found.append(("the port file", "file", unknown))
    rows = document.get("vftables")
    if not isinstance(rows, list):
        return found
    for index, row in enumerate(rows):
        if not isinstance(row, dict):
            continue
        unknown = [key for key in row if key not in ROW_KEYS]
        if unknown:
            found.append(("vftable entry {}".format(index), "vftable", unknown))
        methods = row.get("methods")
        if not isinstance(methods, list):
            continue
        for slot_index, slot in enumerate(methods):
            if not isinstance(slot, dict):
                continue
            unknown = [key for key in slot if key not in SLOT_KEYS]
            if unknown:
                found.append(("slot {} of vftable entry {}".format(slot_index, index),
                              "slot", unknown))
    return found


def _say_keys_not_read(document):
    """One line per place a port file carries a key this version does not read.

    The line names the keys *and* the keys that are read in that object, so a
    reader can see what the file should have said.  Three spellings, one for each
    kind of object (:func:`keys_not_read`), because a slot, a vftable and the
    file itself carry three different lists.
    """
    for place, kind, keys in keys_not_read(document):
        listed = ", ".join(repr(key) for key in keys)
        count = "a key" if len(keys) == 1 else "{} keys".format(len(keys))
        verb = "it is" if len(keys) == 1 else "they are"
        if kind == "slot":
            print("[PyClassInformer] Warning: {} has {} this version does not "
                  "read ({}), so {} not applied; a slot carries name, method, "
                  "signature, comment, repeatable and pure."
                  .format(place, count, listed, verb))
        elif kind == "vftable":
            print("[PyClassInformer] Warning: {} has {} this version does not "
                  "read ({}), so {} not applied; a vftable carries class, "
                  "mangled, comment, vftable, offset, slots, walk_stopped_at, "
                  "end_check_failed_at, complete, library, methods and bases."
                  .format(place, count, listed, verb))
        else:
            print("[PyClassInformer] Warning: {} has {} this version does not "
                  "read ({}), so {} not applied; the file carries format, "
                  "format_version, generated, plugin_version, input_file, "
                  "imagebase, architecture, vftables, converted_from and "
                  "converted_from_format_version."
                  .format(place, count, listed, verb))


#: bumped whenever the layout of the port file changes incompatibly
FORMAT_VERSION = 1

#: the prefixes of a name IDA generates by itself: the list lives in
#: ``ida_compat``, beside the question it stands in for, so that this module and
#: the classifier cannot disagree about it (round 266: they did, three prefixes
#: against seven; ``method_classifier.rename_func`` reads the same tuple)
AUTO_NAME_PREFIXES = ida_compat.AUTO_NAME_PREFIXES

#: the characters that make a "name" a demangled signature instead of a name
_SIGNATURE_CHARS = " \t()"

#: at most this many of one kind of warning is printed, so that a port over
#: hundreds of classes does not flood the output window
MAX_WARNINGS = 5

#: the longest name IDA keeps.  ``MAXNAMELEN`` is 512 "with the trailing zero"
#: (name.hpp:26) in a ``char`` array, so what fits is 511 **bytes** and a longer
#: name cannot be stored by any database -- a demangled C++ template is easily
#: 600.  Bytes and not characters: until round 179 this was compared with
#: ``len(name)``, which is the same number for ASCII and wrong for everything
#: else -- a name of 300 Chinese characters is 900 bytes, and a database with a
#: ``char[512]`` cannot hold it.
MAX_NAME_LENGTH = 511


def name_too_long(name):
    """Would a database have to refuse ``name`` for its length alone?

    The measure is the encoded length, because ``MAXNAMELEN`` bounds a ``char``
    array (name.hpp:26) and not a count of characters: ASCII names measure the
    same either way, and a name outside ASCII measures more.
    """
    return len(name.encode("utf-8", "replace")) > MAX_NAME_LENGTH

#: what the two file dialogs say.  The third argument of
#: ``ida_kernwin.ask_file()`` is the dialog's *title*, and a filter is put in it
#: after a ``FILTER `` prefix and before a newline (apidoc/ida_kernwin.py:236);
#: on the C++ side the parameter is a printf-style title -- "The 'format'
#: parameter can contain a 'FILTER' description" (kernwin.hpp:8639-8650) -- so a
#: ``*.json`` there is a dialog called ``*.json`` and no filter at all.
READ_PROMPT = ("FILTER Port files|*.json\n"
               "Select a PyClassInformer port file (or a report of this plugin)")
SAVE_PROMPT = ("FILTER Port files|*.json\n"
               "Save the RTTI names for another database")

PORT_ACTIONS = (
    ("pyclassinformer:port_save",
     "PyClassInformer: Save the RTTI names for another database...", "save"),
    # the same plan, without a question and without a write: the entry to use
    # first, on a port file that came from somewhere
    ("pyclassinformer:port_check",
     "PyClassInformer: Preview the RTTI names of another database...", "check"),
    # the JSON-in door, next to the three "Export RTTI report ..." entries and
    # under the name a person looks for when the file came from one of them: it
    # takes a port file *or* a report (round 92)
    ("pyclassinformer:port_apply",
     "PyClassInformer: Import the RTTI names from a JSON file...", "apply"),
)

#: the ids whose registration failed (the plugin registers again when it is
#: loaded twice, and the warning must not be repeated; the same rule as
#: :func:`pyclassinformer.pci_chooser.register_export_actions`)
_REGISTER_FAILED = set()

#: where the three entries go: ``attach_action_to_menu()`` takes the menu path
#: and a ``SETMENU_*`` flag (kernwin.hpp:5742-5754); ``SETMENU_APP`` -- "add menu
#: item after the specified path" -- is 0x1 (kernwin.hpp:139)
#: the menu of round 116: this plugin creates it (``ida_compat.create_the_menu()``)
#: instead of attaching into ``Edit/Plugins/``, which IDA documents as not to be
#: changed (kernwin.hpp:5739-5741)
MENU_PATH = ida_compat.MENU_PATH
MENU_FLAGS = getattr(ida_kernwin, "SETMENU_APP", 0x1)


class port_options(object):
    """What :func:`apply_plan` may do; every class attribute is the default."""

    #: replace a name IDA did not generate (the analyst's, a symbol's)
    force = False
    #: create a function for a slot IDA has not analysed as one
    add_funcs = False
    #: write the hierarchy comment of a class whose own hierarchy is unreadable
    comments = True
    #: ask before writing (the menu action does; a script may pass False)
    confirm = True

    def __init__(self, force=False, add_funcs=False, comments=True, confirm=True):
        self.force = force
        self.add_funcs = add_funcs
        self.comments = comments
        self.confirm = confirm


# --------------------------------------------------------------------------
# names
# --------------------------------------------------------------------------
def is_auto_name(name):
    """Is this a name IDA generated (``sub_140001000``, ``nullsub_3``, ...)?"""
    return ida_compat.is_auto_name(name)


def name_is_ida_s_own(ea, name=""):
    """Does this database say the name at ``ea`` is one IDA made?

    The rule of this tool is that only a name IDA generated is replaced without
    asking (``method_classifier.rename_func`` has the same rule).  It used to be
    a test on the first characters of the name, which is wrong in both
    directions (round 83):

    - an analyst's ``sub_parse_header`` looks like IDA's ``sub_140001000``, and
      the port would **overwrite a name somebody wrote**;
    - a name IDA generated with no special prefix is "auto-generated" but carries
      none of the prefixes, and the port would keep it for ever.

    The database knows: ``has_dummy_name()`` is "dummy (auto-generated, with
    special prefix)" (bytes.hpp:927), ``has_auto_name()`` is "auto-generated (no
    special prefix)" (``:933``), ``has_user_name()`` is "user-specified"
    (``:943``).  ``ida_compat.name_kind()`` asks it; a database that cannot be
    asked (an older IDA, the offline harness) falls back to the guess.
    """
    kind = ida_compat.name_kind(ea)
    if kind is not None:
        return kind in ("dummy", "auto")
    return is_auto_name(name)


def is_purecall_name(name):
    """Does this name mean the CRT's pure virtual call stub?"""
    lowered = (name or "").lower()
    return bool(lowered) and any(sym in lowered for sym in msvc_rtti.PURE_VIRTUAL_SYMBOLS)


def _method_from_tail(tail):
    """The method name at the end of a demangled name, without its prototype.

    A demangled name comes in two spellings -- the short form without the
    prototype and the long one with it -- and they differ in ``GN_SHORT`` /
    ``GN_LONG`` only (name.hpp:360-361), where the short form is the flag that
    does not inhibit the types (``MNG_SHORT_FORM`` holds ``MNG_NOTYPE``,
    demangle.hpp:153/201).  So the parameter list, if there is one, is at the
    *end* of the text, and the name ends where it begins -- which is not the
    first ``(`` when the name is the call operator: ``Dog::operator()`` is a
    name whose last two characters are a pair of parentheses, and cutting at
    the first ``(`` left ``operator`` (round 136).  A postfix ``const`` after
    the parameter list goes with it (``MNG_NOPOSTFC`` is "Inhibit postfix
    const", demangle.hpp:160).
    """
    text = (tail or "").strip()
    if not text:
        return ""
    if text.startswith("operator()"):
        # the call operator: its empty parameter list is part of the name, and
        # whatever follows it is the prototype
        return "operator()"
    return text.split("(")[0].strip()


def class_path_kind(pieces):
    """What the class path of a mangled name is: a class, a template, a special
    name, or nothing.

    ``pieces`` are the components between the method and the ``@@`` that ends
    the class path -- ``?speak@Dog@@UEAAXXZ`` gives ``["Dog"]``,
    ``?speak@Inner@Outer@@UEAAXXZ`` gives ``["Inner", "Outer"]``.  The four
    answers mean four different things to the port (round 143):

    * ``"class"``: the path, and :func:`_class_from_rest` rebuilds it
      (``Outer::Inner``);
    * ``"template"``: ``?$vector`` -- a class too, but its readable form cannot
      be rebuilt here (the arguments are mangled in their own way), so the
      *method* is all this tool knows about the name;
    * ``"special"``: a special name -- ``?0?`` in a funclet thunk
      (``?dtor$0@?0???QEAAXZ@4HA``), ``?A0x...`` in an anonymous namespace
      (``?f@?A0x1234abcd@@YAXXZ``).  It is not a class, so the name is not a
      member of one;
    * ``"none"``: nothing before the ``@@`` -- ``?f@@YAXXZ`` is a plain
      function, not a method of anything.
    """
    if not pieces:
        return "none"
    if pieces[0].startswith("?$"):
        return "template"
    if any(piece.startswith("?") for piece in pieces):
        return "special"
    return "class"


def _class_from_rest(text):
    """``Dog@@UEAAXXZ`` -> ``Dog``; ``Inner@Outer@@...`` -> ``Outer::Inner``.

    A template (``?$vector@H``) and a special name (``?0?``, ``?A0x...``) give
    ``""``: the readable class cannot be rebuilt from them
    (:func:`class_path_kind`).
    """
    part = (text or "").split("@@")[0]
    pieces = [piece for piece in part.split("@") if piece]
    if class_path_kind(pieces) != "class":
        return ""
    return "::".join(reversed(pieces))


#: how the two kinds of bracket a name can hold are written, and what closes
#: them -- the one place the four characters live (see :func:`_last_word`)
_BRACKET_CLOSERS = {"<": ">", "(": ")"}


def _last_word(text):
    """The last word of ``text``, where a word may hold spaces inside brackets.

    A demangled name has two kinds of space in it and they mean opposite things.
    One ends a word: the long demangled form carries an access specifier, a
    return type and a calling convention in front of the class
    (``public: virtual void __cdecl Dog::speak(void)``, ``void __cdecl Dog``), so
    the class is the *last* word and not the whole text.  The other belongs to
    the word that holds it: a template argument may be written with a space after
    its comma (``Box<std::pair<int, int> >``, ``std::map<int, std::vector<char> >``)
    and Itanium's anonymous namespace *is* a name with a space in it
    (``(anonymous namespace)::f``).

    What separates them is the brackets, so the scan keeps a stack of the
    closers it is inside: a space at depth zero ends a word, a space inside
    ``<>`` or ``()`` does not.  ``str.split()`` knew neither, and took the class
    of ``Box<std::pair<int, int> >::speak`` for ``>`` (round 243).
    """
    closers = []
    start = 0
    for index, char in enumerate(text):
        if char in _BRACKET_CLOSERS:            # "<" or "("
            closers.append(_BRACKET_CLOSERS[char])
        elif char in _BRACKET_CLOSERS.values():  # ">" or ")"
            if closers and closers[-1] == char:
                closers.pop()
        elif char.isspace() and not closers:
            start = index + 1
    return text[start:].strip()


def split_name(name):
    """``(class, method, kind)`` of a function name, best effort.

    ``kind`` is ``member``, ``ctor``, ``dtor`` or ``other`` (a form this parser
    does not understand).  The spellings that matter are the mangled one
    (``?speak@Dog@@UEAAXXZ``, ``??0Dog@@QEAA@XZ``), the demangled one
    (``Dog::speak``, ``Dog::Dog``, ``Dog::~Dog``, ``Dog::operator()``, or the
    whole prototype with "demangle in place") and IDA's auto-generated one
    (``sub_140001000``), which has no class and no method.

    A demangled name is cut at its *parameter list*, not at its first
    parenthesis, and the name is kept whole: ``Dog::operator()`` is a method
    called ``operator()``, and ``Dog::operator new(unsigned __int64)`` is one
    called ``operator new`` (round 136 -- until then they were ``operator`` and
    ``new``, and a port to another class would write ``Cat::operator`` and
    ``Cat::new``).

    A name whose mangled class path is missing or is a *special* name is
    ``other``: ``?f@@YAXXZ`` is a plain function, ``?f@?A0x1234abcd@@YAXXZ``
    one of an anonymous namespace and ``?dtor$0@?0???QEAAXZ@4HA`` a funclet
    thunk; none of them is a member of a class, and composing ``Cat::f`` from
    one would name a method the class does not have (round 143).  A *template*
    (``?push_back@?$vector@H@@QEAAXAEBH@Z``) is still a member: its class cannot
    be rebuilt, but its method is a method.
    """
    if not name:
        return ("", "", "other")

    if name.startswith("?"):
        for prefix, kind in (("??_G", "dtor"), ("??_E", "dtor"), ("??_D", "dtor"),
                             ("??0", "ctor"), ("??1", "dtor")):
            if name.startswith(prefix):
                klass = _class_from_rest(name[len(prefix):])
                return (klass, (_split_scopes(klass) or [""])[-1] if klass else "",
                        kind)
        if name.startswith("??"):
            # ??_7 (a vftable) and the other special names are not methods
            return ("", "", "other")
        pieces = name[1:].split("@")
        if "" not in pieces:
            return ("", "", "other")
        end = pieces.index("")            # the "@@" in front of the signature
        method = pieces[0]
        classes = pieces[1:end]
        path = class_path_kind(classes)
        if not method or path in ("special", "none"):
            return ("", "", "other")
        klass = "" if path == "template" else "::".join(reversed(classes))
        return (klass, method, "member")

    if "::" in name:
        cut = _last_scope_cut(name)
        if cut is None:
            return ("", "", "other")
        head, tail = cut
        method = _method_from_tail(tail)
        # the class is the last word of the head, and a word may hold a space
        # inside its brackets -- see _last_word() (round 243)
        klass = _last_word(head)
        if not method or not klass:
            return ("", "", "other")
        # "Dog::Dog" is the constructor of Dog in the demangled spelling, and a
        # method cannot have the name of its class; the other class's
        # constructor or destructor is a name this tool may not write (see
        # destination_name)
        short = (_split_scopes(klass) or [""])[-1]
        if method == short:
            return (klass, method, "ctor")
        if method == "~" + short:
            return (klass, method, "dtor")
        return (klass, method, "member")

    return ("", "", "other")


def looks_like_a_name(name):
    """Is this a name IDA accepts, rather than a demangled signature?

    Two things are asked, and the second one is the round 145 fix: a character
    that cannot be printed is not a character of a name either.  The list of
    signature characters catches ``void Dog::speak(int)`` (a demangled
    signature, spaces and parentheses); a *control* character -- a newline from
    a name pasted out of a list, a stray ``\r`` from a file written on another
    system -- was not caught, so ``"speak\nsecond"`` was answered "a name",
    kept *without* its class (``Dog::`` only for the names this tool composes)
    and refused two steps later, by :func:`name_ida_can_keep`, with the name
    printed raw across two lines.  Which characters a name may have is a list
    in ``ida.cfg`` and the authority is `ida_name.is_ident()` (name.hpp:233),
    which :func:`name_ida_can_keep` asks; this function only has to say "this
    is not a name at all", and a character that cannot be printed on one line
    answers that.
    """
    return (bool(name) and name.isprintable()
            and not any(char in name for char in _SIGNATURE_CHARS))


def is_identifier(text):
    """A plain C++ name: ASCII letters, digits and ``_``, not starting with a digit.

    The rule for a *composed* name (one the tool builds itself).  A name that
    came from a compiler is taken as it is; but ``Puppy::<lambda_1>`` or
    ``Puppy::?4Dog`` is not a name, and IDA would store it with the characters it
    does not accept replaced by ``_`` -- a wrong name is worse than none.  The
    letters are ASCII on purpose: ``str.isalnum()`` says yes to ``名前``, and what
    IDA accepts is a list in ``ida.cfg``, not the Unicode tables.
    """
    if not text or text[0] not in _IDENTIFIER_START:
        return False
    return all(char in _IDENTIFIER_CHARS for char in text)


#: what a name this tool composes may be made of (see :func:`is_identifier`)
_IDENTIFIER_CHARS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_"
_IDENTIFIER_START = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_"


def can_be_mangled_class(name):
    """Can ``name`` be written into a *mangled* name this tool composes?

    A plain class path, every part an identifier.  A template cannot: the
    mangling of ``Vector<int>`` is ``?$vector@H``, not ``?speak@Vector<int>@@``,
    so a class with ``<`` in it is refused here and only here (round 238).
    """
    parts = (name or "").split("::")
    return bool(parts) and all(is_identifier(part) for part in parts)


def _split_scopes(text):
    """``text`` split on the ``::`` that are not inside ``<>``, or ``None``.

    ``None`` is a name whose angle brackets do not balance -- ``Vector<int`` --
    which no template could make right.
    """
    parts = []
    depth = 0
    start = 0
    index = 0
    while index < len(text):
        char = text[index]
        if char == "<":
            depth += 1
        elif char == ">":
            depth -= 1
            if depth < 0:
                return None
        elif not depth and text.startswith("::", index):
            parts.append(text[start:index])
            index += len("::")
            start = index
            continue
        index += 1
    if depth != 0:
        return None
    parts.append(text[start:])
    return parts


def _split_arguments(text):
    """The arguments of a template, split on the commas that are not nested."""
    arguments = []
    depth = 0
    start = 0
    for index, char in enumerate(text):
        if char in "<([":
            depth += 1
        elif char in ">)]":
            depth -= 1
        elif char == "," and depth == 0:
            arguments.append(text[start:index])
            start = index + 1
    arguments.append(text[start:])
    return arguments


def _last_scope_cut(text):
    """``(the class, what follows its last ``::``)``, or ``None``.

    The ``::`` is the one outside ``<>``: a constructor of a nested template is
    spelled ``Box<std::pair<int,int>>::Box<std::pair<int,int>>(void)``, and the
    last ``::`` *in the text* is the one inside ``std::pair`` -- a cut there
    answered the class of the ``::``, not of the name (round 239).
    """
    parts = _split_scopes(text)
    if parts is None:
        # the brackets do not balance, so there is no template to read: the name
        # is malformed and is cut where it always was, at its last ``::``.  What
        # follows is refused as a name this tool cannot compose, which is the
        # answer it had before this round too
        head, _, tail = text.rpartition("::")
        return (head, tail) if head and tail else None
    if len(parts) <= 1:
        return None
    return ("::".join(parts[:-1]), parts[-1])


def _is_one_part(part):
    """``Vector``, ``int``, ``Vector<int>`` -- a name, or a template of names."""
    part = part.strip()
    open_at = part.find("<")
    if open_at < 0:
        return is_identifier(part)
    head = part[:open_at].strip()
    if not is_identifier(head) or not part.endswith(">"):
        return False
    inner = part[open_at + 1:-1].strip()
    if not inner:
        return False
    # an argument is a whole name again -- ``std::pair<int, int>`` has a scope
    # of its own -- so the check recurses through the same rule
    return all(can_be_a_class(argument) for argument in _split_arguments(inner))


def can_be_a_class(name):
    """Can ``name`` stand in front of ``::`` in a name this tool composes?

    A template is one: the classifier writes ``Box<int>::get`` since round 236,
    and a port file of that database has to be able to say the same name back.
    What is refused is a part that is not a name at all -- ``<lambda>`` has no
    head, ``?4Dog`` is a mangled fragment, ``Vector<>`` names no argument -- and
    whether the *database* can keep the whole composed name is asked of the
    database, not of this function (``name_ida_can_keep``, round 238).
    """
    scopes = _split_scopes(name or "")
    return bool(scopes) and all(_is_one_part(part) for part in scopes)


#: `is_ident()` is asked once per name, and the answer is the same for all of
#: them: an IDA that cannot answer at all is worth one line per database and not
#: one per slot (rounds 99 and 139)
_IDENT_SAID = ida_compat.SaidOnce()


def name_ida_can_keep(name):
    """Would this database store ``name`` as it is?

    ``ida_name.is_ident()`` -- "Is a valid name? (including ::MangleChars)",
    name.hpp:233 -- answers with the database's own ``ida.cfg``, which is the
    only authority on the characters of a name.  ``SN_NOCHECK`` (name.hpp:57)
    does not check a name: it *replaces* every character the database does not
    accept with ``_``, so a name that comes back with ``_`` in it is a wrong
    name and is better not written at all.  A database whose IDA is too old to
    have the call (or the offline harness) lets the name through: nothing is
    known about its characters, and the port has always written names there.
    """
    check = getattr(ida_name, "is_ident", None)
    if check is None:
        return True
    try:
        return bool(check(name))
    except Exception as e:
        # the check itself failed: the name is written as it is, without
        # `SN_NOCHECK`, so the database still refuses a name it will not keep
        # -- and the refusal is counted by `_write_name()` (round 99)
        if "said" not in _IDENT_SAID:
            _IDENT_SAID.add("said")
            print("[PyClassInformer] Warning: IDA could not answer whether the "
                  "characters of a name are allowed ({}: {}), so every name is "
                  "written and IDA refuses the ones it will not keep."
                  .format(type(e).__name__, e))
        return True


def rewrite_mangled(name, source_class, target_class):
    """``?speak@Dog@@UEAAXXZ`` -> ``?speak@Puppy@@UEAAXXZ``, or ``""``.

    A mangled name carries the class *and* the signature, so for a slot that is
    matched through a base class the same name with another class in it is the
    method of the sub-class -- not a guess: the name of a virtual method that a
    sub-class overrides differs from its base's only in that component.  Only
    the plain member form (``?name@Class@@signature``) is rewritten; an
    operator (``??4Dog@@``), a template (``?$...``) or anything this function
    cannot take apart gives ``""`` and the caller falls back.
    """
    if not name.startswith("?") or name.startswith("??"):
        return ""
    pieces = name[1:].split("@")
    if "" not in pieces:
        return ""
    end = pieces.index("")            # the "@@" in front of the signature
    method = pieces[0]
    classes = pieces[1:end]
    if not classes or not is_identifier(method):
        return ""
    if class_path_kind(classes) != "class":
        # a template or a special name: the class inside the name is not one
        # this tool can read, so it cannot say the rewrite keeps the method
        # (round 143)
        return ""
    if "::".join(reversed(classes)) != source_class:
        return ""
    if not can_be_mangled_class(target_class):
        return ""
    target_parts = target_class.split("::")
    signature = "@".join(pieces[end:])          # "@" + the signature
    return "?" + "@".join([method] + list(reversed(target_parts))) + "@" + signature


def slot_signature(name):
    """The signature of a mangled member name, or ``""`` when it has none.

    ``?speak@Animal@@UEAAXXZ`` is ``method @ class @ @ signature``: the part
    after the ``@@`` is the whole of what makes the name that method and not
    another method of the same class.  A vftable slot carries the *position* of
    a method and nothing else, so two builds whose class kept its slot count can
    still put another method in a slot -- an overload replaced by its sibling, a
    method moved to a base class.  Carrying the signature is what lets the apply
    side ask whether the slot it is about to name is the method the file means
    (round 121).

    Only the plain member form answers: an operator (``??4Dog@@``), a template
    (``?$...``), a data or a vftable symbol, and a name IDA itself generated are
    all ``""`` -- this function says what the name *contains*, not what the slot
    is.
    """
    if not name or not name.startswith("?") or name.startswith(("??", "?$")):
        return ""
    pieces = name[1:].split("@")
    if "" not in pieces:
        return ""
    end = pieces.index("")                 # the empty piece is the "@@" itself
    if end == 0 or not pieces[end:]:
        return ""
    signature = "@".join(pieces[end:])
    # a decorated *function* starts with its access and its calling convention
    # ("UEAA...", "QEAA...", "MEAA..."); a static data member's tail starts with
    # a digit ("2HA" -- public, int), and a vftable slot never holds one.  A
    # digit there means "this is not a function name", not "another method"
    if not signature[1:2].isalpha():
        return ""
    # "@Z" is the terminator of the name and nothing else: a signature that
    # short says nothing, and an empty one has to mean "cannot tell"
    return signature if len(signature) > 3 else ""


def destination_name(source_class, target_class, slot_name, pure=False):
    """``(the name to write, why there is none)`` for one slot.

    The same class keeps the name of the port file as it is (a mangled name is
    what IDA stores, and it carries the class and the signature; a name from a
    PDB and a name a person typed are the same thing here -- the tool does not
    tell them apart).  A slot that is matched through a *base* class cannot keep
    it: the base class's method name would name the wrong class, so a mangled
    name is rewritten to name this database's class (``?speak@Puppy@@...``, the
    same method and signature) and a name that is not mangled is put under the
    class (``Puppy::speak``).  What cannot become a name of this class is
    refused: a constructor or destructor (its name *is* the class name), a
    method name that is not a plain name (``<lambda_1>``, ``operator=``), an
    auto-generated name (it is not knowledge), and a pure slot (the CRT stub
    belongs to no class).  The reason is what the counter prints, so a name the
    file has and this tool may not write is not counted as a missing name.

    This function answers about the *file*; the database has the last word (even
    a name kept as it is must be one this database can store -- see
    :func:`name_ida_can_keep`), which :func:`plan` asks before it plans a write.
    """
    if not slot_name:
        return ("", "no_name")
    if pure or is_purecall_name(slot_name):
        return ("", "pure")
    if is_auto_name(slot_name):
        return ("", "no_name")
    if source_class == target_class and looks_like_a_name(slot_name):
        return (slot_name, "")
    _klass, method, kind = split_name(slot_name)
    if kind in ("ctor", "dtor"):
        return ("", "ctor")
    rewritten = rewrite_mangled(slot_name, source_class, target_class)
    if rewritten:
        return (rewritten, "")
    if not method:
        # the file has a name this parser cannot read as "class::method" (an
        # operator, a vftable symbol, a bare name): it is not a missing name
        return ("", "not_a_name")
    if not is_identifier(method) or not can_be_a_class(target_class):
        # an operator, a lambda invoker or a class that is no name at all is not
        # a name this tool can compose.  The port file *has* a name -- it is this
        # tool that may not write it, so the counter says that and does not
        # blame the file.  A *template* is composed since round 238 and the
        # database has the last word on it: `plan()` asks `name_ida_can_keep()`
        # before it plans the write, and counts the refusal as a name it was
        # given and could not keep
        return ("", "not_a_name")
    return ("{}::{}".format(target_class, method), "")


# --------------------------------------------------------------------------
# the port file
# --------------------------------------------------------------------------
def base_names(col):
    """The class and its base classes, in the order the binary stores them.

    ``col.bases`` is the base class array, so its first entry is the class
    itself.  A vftable without RTTI (a symbol named it) has no array: there the
    type information (a PDB) may know the base classes, and it answers with the
    same string as the report (``hierarchy_from_types``).
    """
    names = []
    try:
        for bcd in getattr(col, "bases", None) or []:
            name = getattr(bcd, "name", "")
            if name and name not in names:
                names.append(name)
    except Exception:
        names = []
    if not names:
        for name in getattr(col, "type_bases", ()) or ():
            if name and name not in names:
                names.append(name)
    return names


def _read_comment(getter, ea, repeatable, counters, what):
    """Read a comment of the analyst's; a raise loses it, and says so once."""
    if counters is None:
        counters = {}
    try:
        return getter(ea, repeatable) or ""
    except Exception as e:
        _failed(counters, "comment_failed",
                "{} at {:#x} could not be read ({}: {}), so it does not travel."
                .format(what, ea, type(e).__name__, e))
        return ""


def analyst_comment(text):
    """The comment when it is the analyst's, ``""`` when it is this plugin's.

    The comments this plugin writes are not knowledge: they describe the RTTI of
    *this* database, and the database that reads the port file has its own RTTI
    to describe.  They are therefore left behind, and only what a person wrote
    travels.
    """
    if not text or not text.strip():
        return ""
    if pci_annotate.is_our_comment(text):
        return ""
    return text


def _get_func_cmt(ea, repeatable):
    """The (repeatable) function comment at ``ea``; ``""`` without a function.

    The version handling (``get_func_cmt_ea`` when the IDA has it, the
    deprecated ``func_t *`` form otherwise) is shared with ``pci_annotate``
    through ``ida_compat.get_func_comment``.
    """
    return ida_compat.get_func_comment(ea, repeatable)


def _set_func_cmt(ea, text, repeatable):
    """Write a function comment; ``False`` when there is no function or IDA says no."""
    return ida_compat.set_func_comment(ea, text, repeatable)


def _method_comment(vfea, repeatable, counters=None):
    """The (repeatable) function comment at ``vfea``, if the analyst wrote it.

    Two calls ask the question -- "is there a function here?"
    (``get_func_start()``) and "what does it say?" (``get_func_cmt_ea()``, or the
    deprecated ``func_t *`` form) -- and each of them can raise instead of
    answering.  A comment that cannot be read does not travel; unlike the read
    paths of the apply side, this one used to end the whole *Save* entry with a
    traceback (round 99), so it now counts and says so once.
    """
    if counters is None:
        counters = {}
    start, why_not = _function_start(vfea)
    if why_not:
        _failed(counters, "comment_failed",
                "whether there is a function at {:#x} could not be asked ({}), "
                "so its comment does not travel.".format(vfea, why_not))
        return ""
    if start == ida_idaapi.BADADDR:
        return ""
    try:
        text = _get_func_cmt(vfea, repeatable)
    except Exception as e:
        _failed(counters, "comment_failed",
                "the comment at {:#x} could not be read ({}: {}), so it does "
                "not travel.".format(vfea, type(e).__name__, e))
        return ""
    return analyst_comment(text)


def vftable_record(col, vtable, u=None, counters=None):
    """One entry of the port file: the class of a vftable and its slot names.

    ``counters`` is the dict a save collects its comment losses in; a caller
    that does not care passes nothing, and the losses of the whole vftable are
    still said once (one dict per record, not one per slot).
    """
    if counters is None:
        counters = {}
    methods = []
    for vfea in getattr(col, "vfeas", None) or []:
        name = msvc_rtti.func_name(vfea) or ""
        methods.append({"name": name,
                        "method": split_name(name)[1],
                        # what makes this name this method: the same class, two
                        # builds, and a slot that holds another overload (round 121)
                        "signature": slot_signature(name),
                        "pure": bool(msvc_rtti.is_pure_virtual(vfea)),
                        # the function comments of the analyst's: the item
                        # comment of a slot is this plugin's one-liner
                        "comment": _method_comment(vfea, False, counters),
                        "repeatable": _method_comment(vfea, True, counters)})
    stopped = msvc_rtti.walk_stopped(vtable, u)
    # a method list is short for two reasons, and the report names both: the walk
    # stopped at a slot IDA has not made code, or the end check raised and the
    # slots after it may belong to the next structure.  This file named only the
    # first, so the *saved* document of a run whose end check raised said
    # ``complete`` about a list nobody had checked, and a list that may run into
    # the next structure was matched -- while the document converted from the
    # report of the same run refused it (round 272)
    unchecked = msvc_rtti.end_check_unchecked(vtable, u)
    return {
        "vftable": vtable,
        "class": getattr(col, "name", "") or "",
        "offset": getattr(col, "offset", 0) or 0,
        "slots": len(methods),
        # a short method list must not match a shorter vftable of another build
        "complete": stopped is None and unchecked is None,
        "walk_stopped_at": stopped["slot"] if stopped else None,
        "end_check_failed_at": unchecked["slot"] if unchecked else None,
        "library": msvc_rtti.library_state(col) == "lib",
        # the type descriptor name: the same in every database of one binary,
        # unlike the demangled class name above (see _index)
        "mangled": _mangled_name(col),
        "bases": base_names(col),
        # the item comment of the analyst's.  The *repeatable* item comment of a
        # vftable is this tool's hierarchy line on both sides (see plan())
        "comment": analyst_comment(_read_comment(
            ida_bytes.get_cmt, vtable, False, counters, "the vftable comment")),
        "methods": methods,
    }


def collect(result, u=None, counters=None):
    """The port document of ``result`` (the parsed RTTI of this database).

    ``counters`` collects what the save could not read (a comment whose
    question raised, round 99); a caller that passes nothing still gets the one
    line per kind that says a comment does not travel, because the dict is
    created here and not per slot.
    """
    if u is None:
        u = pci_utils.utils.get()
    if counters is None:
        counters = {}
    rows = []
    for vtable in sorted(result):
        col = result[vtable]
        if not getattr(col, "name", ""):
            # a row without a class name cannot be matched by a class name, and
            # the parser never produces one (a locator without a type descriptor
            # name is not a locator, a symbol-only vftable is named by its
            # symbol): it is left out instead of writing an entry nobody can use
            continue
        rows.append(vftable_record(col, vtable, u, counters))
    return {
        "format": KIND,
        "format_version": FORMAT_VERSION,
        "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "plugin_version": pci_report.PLUGIN_VERSION,
        # the same three facts, from the same helpers, as the report
        "input_file": pci_report.input_file_name(),
        "imagebase": pci_report.imagebase(),
        "architecture": pci_report.architecture(),
        "vftables": rows,
    }


def document_text(document):
    """A port document as the JSON text of a port file."""
    return json.dumps(document, indent=2, ensure_ascii=False)


def build_document(result):
    """The port file of ``result`` as JSON text."""
    return document_text(collect(result))


#: the rule of a version number, written once for both files that carry one --
#: the options file and the port file (round 194; the sentence that says so was
#: in the port file's own tests a round earlier than this one)
is_a_version = pci_config.is_a_version


def document_problem(document):
    """Why ``document`` is not a port file of this plugin (``""`` when it is).

    The check is the point of the marker: a report, an old port file from a newer
    version or another tool's JSON has to be refused *before* a name is written,
    and the sentence that refuses it has to say what is wrong.
    """
    if not isinstance(document, dict):
        return "the document is not a JSON object"
    if document.get("format") != KIND:
        return "it is not a PyClassInformer port file ({}), it is {}".format(
            KIND, document.get("format") or "a JSON object without a format")
    version = document.get("format_version")
    if not is_a_version(version):
        return "it has no format_version"
    if version > FORMAT_VERSION:
        return "it was written by a newer version (format_version {}, this version " \
               "reads {})".format(version, FORMAT_VERSION)
    rows = document.get("vftables")
    if not isinstance(rows, list):
        return "it has no list of vftables"
    for index, row in enumerate(rows):
        if not isinstance(row, dict):
            return "vftable entry {} is not an object".format(index)
        if not isinstance(row.get("class"), str):
            return "vftable entry {} has no class".format(index)
        slots = row.get("slots")
        methods = row.get("methods")
        if not isinstance(slots, int) or not isinstance(methods, list):
            return "vftable entry {} has no slots".format(index)
        if len(methods) != slots:
            return "vftable entry {} says {} and carries {}".format(
                index, msvc_rtti.plural(slots, "slot"), len(methods))
        if "comment" in row and not isinstance(row["comment"], str):
            return "vftable entry {} has a comment that is not text".format(index)
        for key in ROW_TEXT:
            if key in row and not isinstance(row[key], str):
                return "vftable entry {} has a {} that is not text".format(index, key)
        for key in ROW_NUMBERS:
            # True is an int in Python, and a flag is not an address
            if key in row and (isinstance(row[key], bool)
                               or not isinstance(row[key], int)):
                if key in ROW_ABSENT and row[key] is None:
                    continue
                return "vftable entry {} has a {} that is not a number".format(
                    index, key)
        for key in ROW_FLAGS:
            if key in row and not isinstance(row[key], bool):
                return "vftable entry {} has a {} that is not true or " \
                       "false".format(index, key)
        bases = row.get("bases")
        if bases is not None and (not isinstance(bases, list)
                                  or not all(isinstance(n, str) for n in bases)):
            # base names are joined into the hierarchy comment: a number there
            # is not a class name, and join() says so with a TypeError
            return "vftable entry {} has a bases list that is not a list of " \
                   "class names".format(index)
        for slot in methods:
            if not isinstance(slot, dict) or not isinstance(slot.get("name"), str):
                return "vftable entry {} has a slot without a name".format(index)
            for key in SLOT_TEXT:
                if key in slot and not isinstance(slot[key], str):
                    return "vftable entry {} has a slot whose {} is not " \
                           "text".format(index, key)
            for key in SLOT_FLAGS:
                if key in slot and not isinstance(slot[key], bool):
                    return "vftable entry {} has a slot whose {} is not true " \
                           "or false".format(index, key)
    return ""


#: the tool a report names itself with, and the highest report version this
#: module knows how to read (the report is converted, not trusted field by field)
REPORT_TOOL = "PyClassInformer"


def _report_paths(row):
    """The class and its base classes, from the hierarchy paths of a report.

    ``all_hierarchy_paths`` is the *class's* whole hierarchy -- every path of
    every vftable of the class, grouped by the offset of the subobject and in
    base-class-array order within a path -- which is the list of classes
    :func:`base_names` reads out of the array in a port file.  The per-vftable
    ``hierarchy`` is only the chain of *this* subobject, and using it lost the
    base classes the other subobjects bring: for a class with two vftables the
    row at offset 0 said ``[Derived, Base1]`` where the port file said
    ``[Derived, Base1, Base2]``, so the two files gave two different plans for
    one database (round 94).

    A report of an older version has no ``all_hierarchy_paths``: there the
    vftable's own paths are the best there is.  A record that is not a dict with
    a ``path`` list is skipped like that (a file that is damaged rather than
    old), and when nothing at all is found there the per-vftable chains, then the
    names of the types, are read.  A vftable only the types know
    has neither; there ``hierarchy_from_types`` is used as it is, again
    mirroring :func:`base_names`.
    """
    names = []
    for record in row.get("all_hierarchy_paths") or ():
        path = record.get("path") if isinstance(record, dict) else None
        if not isinstance(path, list):
            continue
        for name in path:
            # a number here is not silently dropped: it reaches the converted
            # document, where document_problem() refuses it by name
            if name and name not in names:
                names.append(name)
    if names:
        return names
    for path in row.get("hierarchy") or ():
        if not isinstance(path, list):
            continue
        for entry in path:
            name = (entry or {}).get("class") if isinstance(entry, dict) else ""
            if name and name not in names:
                names.append(name)
        if names:
            return names
    typed = row.get("hierarchy_from_types")
    # only a list: a dict here would hand its *keys* over as class names, and a
    # string its characters (round 95)
    return [name for name in (typed if isinstance(typed, list) else ()) if name]


def _paths_damaged(row):
    """Whether ``all_hierarchy_paths`` is there but cannot be read.

    A report of an older version has no such key at all: that is the fallback
    :func:`_report_paths` describes, and it is the best such a file has.  A key
    that *is* there and is not the shape the report writes -- a string where a
    list of records belongs, a record without a ``path`` list, a ``hierarchy``
    that is not a list of lists, a ``hierarchy_from_types`` that is not a list --
    is a file damaged under this conversion's feet.  The fallback is then the
    chain of one subobject, the shape that used to lose the base classes another
    vftable brings (round 94), and a ``dict`` in the last place would hand its
    *keys* over as class names.  The conversion still runs, because the names are
    what the analyst came for, but it is said out loud instead of being quietly
    less right than the same database's port file (round 95).
    """
    raw = row.get("all_hierarchy_paths")
    if raw is not None:
        if not isinstance(raw, list):
            return True
        for record in raw:
            if not isinstance(record, dict) or not isinstance(record.get("path"), list):
                return True
    chains = row.get("hierarchy")
    if chains is not None:
        if not isinstance(chains, list):
            return True
        for path in chains:
            if not isinstance(path, list):
                return True
    typed = row.get("hierarchy_from_types")
    return typed is not None and not isinstance(typed, list)


def _report_mangled(row):
    """The mangled name of a report row, or ``""``.

    ``type_descriptor`` is an object in a report of this plugin; anything else is
    a file this conversion does not read, and ``.get`` on it would be the
    AttributeError that ends a menu action (round 93).
    """
    descriptor = row.get("type_descriptor")
    if not isinstance(descriptor, dict):
        return ""
    mangled = descriptor.get("mangled")
    return mangled if isinstance(mangled, str) else ""


def document_from_report(report, notes=None):
    """``(a port document, why not)`` from a JSON report of this plugin.

    The report carries the names of the slots, which is the whole point of a
    port, so it can stand in for a port file when the database that wrote it is
    gone.  It does not carry the comments of the analyst's (a report never had
    them), so those are empty here, and its method list is only *complete* when
    neither the walk nor the end check stopped -- a short list is then refused
    by the match like any other.

    A report from a newer version is refused: its fields may mean something
    else, and this conversion does not re-read the file field by field.

    ``notes`` is a list the caller may pass: a sentence is appended for a
    vftable whose hierarchy is there but cannot be read (see
    :func:`_paths_damaged`), so a conversion that is less right than the port
    file of the same database is not a silent one.
    """
    if not isinstance(report, dict):
        return (None, "it is not a JSON object")
    if report.get("tool") != REPORT_TOOL:
        return (None, "it is not a report of this plugin")
    version = report.get("format_version")
    if not is_a_version(version):
        return (None, "the report has no format_version")
    if version > pci_report.FORMAT_VERSION:
        return (None, "the report was written by a newer version (format_version "
                      "{}, this version reads {})".format(version,
                                                          pci_report.FORMAT_VERSION))
    rows = report.get("vftables")
    if not isinstance(rows, list):
        return (None, "the report has no list of vftables")

    # how many vftables each *named* class has: a class with one cannot lose a
    # base class by falling back to the chain of that vftable, and two vftables
    # only a symbol named are not one class (round 95)
    seen_classes = {}
    for row in rows:
        if isinstance(row, dict):
            name = row.get("class") or ""
            if name:
                seen_classes[name] = seen_classes.get(name, 0) + 1

    entries = []
    for index, row in enumerate(rows):
        if not isinstance(row, dict):
            continue
        # a vftable that only a symbol names may have no class: it is carried
        # like the port file carries it, and the match reports the reason
        class_name = row.get("class") or ""
        methods = []
        for slot in row.get("methods") or ():
            if not isinstance(slot, dict):
                continue
            name = slot.get("name")
            if name is None:
                name = ""
            if not isinstance(name, str):
                # a name is what would be written: a report whose name is not
                # text is not a report this conversion can read (round 93)
                return (None, "a slot of vftable entry {} has a name that is not "
                              "text".format(index))
            methods.append({"name": name, "method": split_name(name)[1],
                            # the signature is read off the name, so a report
                            # carries it as well as a saved port file does
                            # (round 122: the conversion dropped it, and an
                            # imported report then could not tell an overload
                            # from the method the slot holds)
                            "signature": slot_signature(name),
                            "pure": bool(slot.get("pure"))})
        if notes is not None and seen_classes.get(class_name, 0) > 1 \
                and _paths_damaged(row):
            # one vftable is not enough to lose anything: the chain of that
            # vftable is the class's whole hierarchy then
            notes.append("vftable entry {} has hierarchy paths that cannot be "
                         "read, and its class has more than one vftable: the base "
                         "classes this conversion gives it may be fewer than the "
                         "port file of the same database has".format(index))
        stopped = row.get("method_walk_stopped_at")
        if not isinstance(stopped, dict):
            stopped = {}
        unchecked = row.get("end_check_failed_at")
        if not isinstance(unchecked, dict):
            unchecked = {}
        entries.append({
            "vftable": row.get("vftable"),
            "class": class_name,
            "offset": row.get("offset") or 0,
            "slots": len(methods),
            # a report can be short for two reasons: the walk stopped before a
            # slot IDA has not made code, or the end check raised and the tail
            # may belong to the next structure.  A port file knows both
            "complete": not stopped and not unchecked,
            "walk_stopped_at": stopped.get("slot") if stopped else None,
            # the reason, named like the saved file names it, so that the two
            # documents of one database agree field by field (round 272)
            "end_check_failed_at": unchecked.get("slot") if unchecked else None,
            "library": row.get("library_state") == "lib",
            "mangled": _report_mangled(row),
            "bases": _report_paths(row),
            "methods": methods,
        })
    if not entries:
        return (None, "the report has no vftable")
    return ({
        "format": KIND,
        "format_version": FORMAT_VERSION,
        # what this document is, for the header and for anyone reading the file:
        # it was not written by collect(), and the two facts below are why
        "converted_from": "report",
        "converted_from_format_version": version,
        "generated": report.get("generated") or "",
        "plugin_version": report.get("plugin_version") or "",
        "input_file": report.get("input_file") or "",
        "imagebase": report.get("imagebase") or 0,
        "architecture": report.get("architecture") or "",
        "vftables": entries,
    }, "")


#: the byte order marks that say a JSON file is not UTF-8, and the encoding
#: each one means.  The 32-bit marks come first: ``BOM_UTF32_LE`` starts with the
#: bytes of ``BOM_UTF16_LE``, so the shorter one would claim the longer one's
#: file.  A file with no mark is decoded as UTF-8 (``utf-8-sig``: it also takes
#: the UTF-8 mark off), which is what this plugin writes and what RFC 8259 asks
#: for -- so a mark here is the one thing a person's editor adds and a strict
#: reader refuses.
_BOMS = (
    (codecs.BOM_UTF32_LE, "utf-32"),
    (codecs.BOM_UTF32_BE, "utf-32"),
    (codecs.BOM_UTF16_LE, "utf-16"),
    (codecs.BOM_UTF16_BE, "utf-16"),
)


#: no JSON text holds this byte unescaped, so it is how an unmarked UTF-16
#: file gives itself away after being decoded as UTF-8
NUL = chr(0)


def _read_text(path):
    """``(text, problem)``: the text of a JSON file, whatever its byte order mark.

    The bytes are read first, because what says how to decode them is a mark at
    the front of the file and not a fact about its name.  Guessing is what a
    reader must not do with a file of names: it hands half a file to a parser and
    calls the result one.  So a markless file is UTF-8, and if that decode leaves
    bytes a JSON text cannot hold it is named for what it is (an unmarked UTF-16
    or UTF-32) rather than parsed into nonsense; anything that will not decode at
    all is a sentence with the decoder's error, as the caller's other failures
    are (round 96).
    """
    try:
        with open(path, "rb") as handle:
            raw = handle.read()
    except Exception as e:
        return ("", "{}: {}".format(type(e).__name__, e))
    for mark, encoding in _BOMS:
        if raw.startswith(mark):
            break
    else:
        # no mark: UTF-8, with or without its own mark, which ``utf-8-sig``
        # takes off when it is there
        encoding = "utf-8-sig"
    try:
        text = raw.decode(encoding)
    except Exception as e:
        return ("", "{}: {}".format(type(e).__name__, e))
    if NUL in text:
        # a JSON text cannot hold a raw NUL (it is written as an escape of
        # six characters), so what was decoded here is UTF-16 or UTF-32
        # nobody marked, and the parser's own sentence about it --
        # "Expecting property name enclosed in double quotes" -- says
        # nothing a person can act on
        return ("", "it is UTF-16 or UTF-32 without a byte order mark; "
                    "save it as UTF-8")
    return (text, "")


def _object_without_repeats(pairs, repeated):
    """A JSON object from ``pairs``; the key that is there twice goes in ``repeated``.

    ``json`` keeps the last value of a repeated key and says nothing, so a file
    with two ``"bases"`` lists would be applied with one of them chosen by a
    library's silent rule.  The key is recorded instead, and the file refused by
    name: the names in it were written by a person who did not mean both
    (round 96).
    """
    result = {}
    for key, value in pairs:
        if key in result and key not in repeated:
            repeated.append(key)
        result[key] = value
    return result


def read_document(path):
    """Read a port file, or convert a report; ``None`` (and a warning) else.

    The file is read as bytes and decoded by its byte order mark (:func:`_read_text`),
    and an object that names a key twice is refused rather than resolved
    (:func:`_object_without_repeats`): both are ways a JSON file a person saved
    can be *less* than it looks, and neither is a reason to write a name into a
    database (round 96).
    """
    text, problem = _read_text(path)
    if problem:
        print("[PyClassInformer] Warning: {} could not be read as a port file "
              "({}).".format(path, problem))
        return None
    repeated = []
    try:
        document = json.loads(text, object_pairs_hook=lambda pairs:
                              _object_without_repeats(pairs, repeated))
    except Exception as e:
        print("[PyClassInformer] Warning: {} could not be read as a port file "
              "({}: {}).".format(path, type(e).__name__, e))
        return None
    if repeated:
        print("[PyClassInformer] Warning: {} could not be read as a port file "
              "(it names the key '{}' twice, and this reader will not choose "
              "between two values).".format(path, repeated[0]))
        return None
    problem = document_problem(document)
    if not problem:
        return document
    notes = []
    converted, why_not = document_from_report(document, notes)
    if converted is None:
        print("[PyClassInformer] Warning: {} is not a port file this version can "
              "apply: {} (and it is not a report of this plugin either: {})."
              .format(path, problem, why_not))
        return None
    problem = document_problem(converted)
    if problem:
        print("[PyClassInformer] Warning: {} is a report of this plugin, but the "
              "port file it converts to cannot be applied: {}.".format(
                  os.path.basename(path) or path, problem))
        return None
    name = os.path.basename(path) or path
    print("[PyClassInformer] {} is a report of this plugin, not a port file: its "
          "names are used.  What a report does not carry is a comment of the "
          "analyst's; its method lists are whole only when neither the walk nor "
          "the end check stopped, which is the rule the port file's lists follow "
          "too.".format(name))
    # a conversion that is less right than the port file of the same database
    # says so, one warning per damaged vftable (round 95)
    for note in notes:
        print("[PyClassInformer] Warning: {} is a report of this plugin, but {}."
              .format(name, note))
    return converted


def last_path():
    """The JSON file this plugin wrote or read last, or ``""``.

    The record lives in ``pci_report`` -- one place answers "which JSON did we
    use last?" -- so the report the user has just exported is the name the
    import dialog offers, and the preview entry hands the file it read to the
    import entry (round 92).  It is read through the module and not copied at
    import time: a reload of ``pci_report`` gives it a new dict, and a copy made
    here would keep the old one.
    """
    return pci_report.LAST_PATH.get("path") or ""


def _ask_default():
    """The name to offer in the file dialog: the last JSON used, else a new one.

    The ``defval`` of ``ida_kernwin.ask_file()`` is "The initial file name or
    wildcard, or None" (apidoc/ida_kernwin.py:246), so the *name* is what is
    offered and the directory the user picked last stays IDA's to remember.
    """
    path = last_path()
    return os.path.basename(path) if path else _default_name()


def _default_name():
    base = pci_report.input_file_name()
    if base:
        base = os.path.splitext(os.path.basename(base))[0]
    else:
        base = "rtti"
    return "{}_pci_port.json".format(base)


def write_document(result, path, document=None):
    """Write the port file of ``result`` to ``path``.

    ``document`` is the one the caller already collected -- the save prints its
    line about that very document, and collecting again would read every
    comment a second time and could print a different set of warnings than the
    file it says it wrote (round 99).
    """
    if document is None:
        document = collect(result)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(document_text(document))
    return path


def _result_for(result=None):
    """The result to use: the argument, this database's last run, or a parse.

    The sentence says *why* a parse is needed, because the three reasons are
    not the same: nothing has run in this session, the run was in another
    database, or the run here found no RTTI (round 142).
    """
    if result:
        return result
    result = pci_report.last_result()
    if result:
        return result
    why = pci_report.no_result_reason()
    if why == "other_database":
        print("[PyClassInformer] Parsing the RTTI of this database first "
              "(the last run was in another database).")
    elif why == "empty":
        print("[PyClassInformer] Parsing the RTTI of this database first "
              "(the last run found no RTTI here).")
    else:
        print("[PyClassInformer] Parsing the RTTI of this database first "
              "(no earlier run).")
    return msvc_rtti.rtti_parser.run(alldata=False)


def save_port(result=None, path=None):
    """Save the names of this database for another one; the path, or ``None``."""
    result = _result_for(result)
    counters = {}
    document = collect(result, counters=counters) if result else None
    if not document or not document["vftables"]:
        print("[PyClassInformer] Nothing to export: no RTTI data.")
        return None
    if path is None:
        path = _ask_for_file(1, _default_name(), SAVE_PROMPT)
        if not path:
            return None
    try:
        write_document(result, path, document)
    except Exception as e:
        print("[PyClassInformer] Failed to write the port file to {}: {}".format(path, e))
        return None
    print("[PyClassInformer] Names of {} saved to {} (from {}).".format(
        msvc_rtti.plural(len(document["vftables"]), "vftable"), path,
        document["input_file"] or "this database"))
    if counters.get("comment_failed"):
        # the line above is about the names; this one is about the comments
        # that do not travel, so the file is not taken for the whole story
        print("[PyClassInformer] Warning: {} dropped from the file (a comment "
              "could not be read; see the line above)."
              .format(msvc_rtti.plural(counters["comment_failed"], "comment")))
    pci_report.remember_path(path)
    return path


# --------------------------------------------------------------------------
# matching
# --------------------------------------------------------------------------
def _index(document):
    """``{name: [record, ...]}`` for the vftables of a port file.

    A record is filed under its class name *and* under the mangled name of its
    type descriptor: two databases of the same binary store the same mangled
    name, while the demangled one depends on the demangler that wrote the name
    into the database (``Dog`` here, ``class Dog`` there).
    """
    index = {}
    for row in document.get("vftables", ()):
        class_name = row.get("class", "")
        index.setdefault(class_name, []).append(row)
        mangled = row.get("mangled") or ""
        if mangled and mangled != class_name:
            index.setdefault(mangled, []).append(row)
    return index


def _subobjects(result, name):
    """How many vftables of this database are of the class ``name``.

    A class with two base classes has two vftables, and they are two vftables of
    *one* class name -- both subobjects get their name from the same type
    descriptor, so the name alone counts them.  A row of a port file describes
    one of them (the one at its ``offset``), so this number is what makes the
    offset worth asking (round 146).
    """
    return len([other for other in result.values()
                if (getattr(other, "name", "") or "") == name])


def _choose(candidates, col, subobjects=1):
    """``(the record, why not)`` for this vftable, out of the rows that fit.

    ``subobjects`` is how many vftables this database has of the class -- 1 when
    the match went through a *base* class, because then the two offsets name two
    different classes and comparing them would be comparing nothing.  When it is
    more than one, the offset of the row decides which subobject the row is
    about: a row at another offset describes another vftable of the class, and
    its names are the names of *its* methods, not of these.  Until round 146 a
    single fitting row was taken whatever its offset was, so the names of the
    primary subobject were planned onto the secondary one -- on the same class
    name and the same slot count, which is exactly when nothing else can tell
    the two apart.
    """
    offset = getattr(col, "offset", 0) or 0
    same_offset = [row for row in candidates if (row.get("offset") or 0) == offset]
    if subobjects > 1 and not same_offset:
        offsets = ", ".join("offset {:#x}".format(row.get("offset") or 0)
                            for row in candidates)
        return (None, "the port file has {} of {} ({}) and this class has {} "
                      "vftables in this database, so those names belong to "
                      "another subobject; this one is at offset {:#x}".format(
                          msvc_rtti.plural(len(candidates), "vftable"),
                          getattr(col, "name", "") or "", offsets, subobjects,
                          offset))
    if len(same_offset) == 1:
        # the row this subobject is about (several rows can fit one vftable when
        # the class has more than one vftable of the same slot count)
        return (same_offset[0], "")
    if len(candidates) == 1:
        return (candidates[0], "")
    # the same class with the same slots twice in the port file is only
    # ambiguous when the two of them know different names
    first = candidates[0]
    if all(row.get("methods") == first.get("methods") for row in candidates):
        return (first, "")
    return (None, "ambiguous ({} vftables of {} in the port file: {})".format(
        len(candidates), first.get("class", ""),
        ", ".join("offset {:#x}".format(row.get("offset") or 0)
                  for row in candidates)))


def _class_candidates(index, key, slots):
    """``([record, ...], why not)`` of the vftables a port file files under ``key``.

    ``key`` is the class name or the mangled name of the type descriptor: both
    name the same class, so both use this check.  When the class is in the file
    but its answer cannot be used, the sentence says which of the two reasons it
    is instead of leaving the vftable unexplained.
    """
    rows = index.get(key, ())
    same = [row for row in rows
            if row.get("slots") == slots and row.get("complete", True)]
    if same:
        return (same, "")
    if not rows:
        return ([], "the class is not in the port file")
    if not any(row.get("complete", True) for row in rows):
        return ([], _not_whole_text(rows[0]))
    counts = sorted({row.get("slots") for row in rows})
    if slots not in counts:
        return ([], "{} here, {} in the port file".format(
            msvc_rtti.plural(slots, "slot"),
            " or ".join(str(count) for count in counts)))
    return ([], "")


def _candidates(index, tname, mangled, slots, order, hierarchy):
    """``([record, ...], tier, why not)`` for one vftable of this database.

    ``order`` is the sequence of class names to try as the *base* of this
    vftable, nearest first: the class that owns the vftable (the base class of a
    subobject), then the base class array in the order the compiler emitted it
    (the first entry after the class is its first direct base).  The nearest
    base wins, because a class and its parent may have the same number of slots
    and the names of the parent's methods would then name the wrong class.
    ``hierarchy`` is the same array unordered, for the check "is the port file's
    class really an ancestor of this one".  ``mangled`` is the type descriptor
    name of this vftable, which names the class even when the two databases
    demangled it differently.
    """
    same, why = _class_candidates(index, tname, slots)
    if same:
        return (same, "class", "")
    if mangled and mangled != tname:
        same, why_mangled = _class_candidates(index, mangled, slots)
        if same:
            return (same, "mangled", "")
        if not index.get(tname):
            why = why_mangled
    # the class of this database is not in the port file (or not with this many
    # slots), but one of its base classes may be: a sub-class only the newer
    # build has, derived from a class both databases know
    wrong_count = []
    for base in order:
        if base == tname:
            continue
        # the nearest ancestor with this many slots is the one whose layout this
        # vftable starts with; a further ancestor must not be tried after it,
        # because the slots after that point are the nearer class's own
        group = [row for row in index.get(base, ())
                 if row.get("complete", True) and row.get("slots") == slots]
        if not group:
            wrong_count.extend(row for row in index.get(base, ())
                               if row.get("complete", True))
            continue
        if not all(set(row.get("bases") or ()) <= set(hierarchy) for row in group):
            # the port file's base class has a base this database's hierarchy
            # does not: the same name, a different class
            return ([], "base", "the hierarchy of {} in the port file does not "
                                "match this database's".format(base))
        return (group, "base", "")
    if wrong_count:
        return ([], "base", "no base class has {} in the port file ({} has {})"
                .format(msvc_rtti.plural(slots, "slot"),
                        wrong_count[0].get("class"), wrong_count[0].get("slots")))
    if index.get(tname) or (mangled and index.get(mangled)):
        return ([], "class", why)
    return ([], "", "the class is not in the port file")


def _nearest_first(col, tname, hierarchy, result):
    """The base classes of ``col``, nearest first (see :func:`_candidates`).

    The owner of the vftable comes first: for a vftable of a base subobject it
    is that base class, and it is the class whose layout the slots follow.
    """
    order = []
    owner = ""
    get_owner = getattr(col, "get_owner_name", None)
    if get_owner is not None:
        owner = get_owner(result) or ""
    for name in [owner] + list(hierarchy):
        if name and name != tname and name not in order:
            order.append(name)
    return order


def _mangled_name(col):
    """The mangled name of the type descriptor of ``col`` (``""`` when none)."""
    td = getattr(col, "td", None)
    return (getattr(td, "mangled", "") or "") if td is not None else ""


def _address_text(address):
    return "{:#x}".format(address) if address else "an unknown slot"


def _not_whole_text(row):
    """Why the port file cannot answer with this vftable: which of its two reasons.

    A method list of this file is *complete* only when neither the walk nor the
    end check stopped (see :func:`collect`), and the two are not the same news:
    a walk that stopped says the file is short, while a check that raised says
    the slots after it may be another structure's.  The row carries the address
    of each, so the sentence can be the one that fits instead of "it stopped at
    an unknown slot" for a list that did not stop at a slot at all (round 272).
    """
    raised = row.get("end_check_failed_at")
    if raised:
        return ("the method list of the port file may include slots that belong "
                "to the next structure (its end check raised at {})"
                .format(_address_text(raised)))
    return ("the method list of the port file is short (it stopped at {})"
            .format(_address_text(row.get("walk_stopped_at"))))


def _bases_text(names, class_name):
    """The base classes of ``names`` without the class itself, for a sentence.

    ``bases`` starts with the class it describes -- that is the base class
    array, and the whole list is what a hierarchy comment shows -- but a
    sentence that says a class derives from itself is not a sentence an analyst
    can read: "Derived derives from Derived, Base1 in the port file" was what
    the warning about two hierarchies said (round 95).  A class whose list holds
    nothing but itself is a root class here, and is named as one.
    """
    others = [msvc_rtti.shown(name)
              for name in names or () if name != class_name]
    return ", ".join(others) if others else "no class"


def _unreadable(document):
    """Why no row of ``document`` can be read (``""`` when they can).

    Not :func:`document_problem`: a damaged *field* of a row is degraded where a
    plan reads it, and refusing the whole document here would take that answer
    away from a caller that skipped the gate (round 149).  What cannot be read
    is the document's own shape -- not an object, no list of vftables, a row
    that is not an object -- because a plan has nowhere to put such a row.
    """
    if not isinstance(document, dict):
        return "the document is not a JSON object"
    rows = document.get("vftables")
    if not isinstance(rows, list):
        return "it has no list of vftables"
    for index, row in enumerate(rows):
        if not isinstance(row, dict):
            return "vftable entry {} is not an object".format(index)
    return ""


def plan(document, result, u=None):
    """Match every vftable of ``result`` against ``document``.

    The answer is a plan, not an action: ``matched`` has one entry per vftable
    that can take names (with the name of every slot and why a slot has none),
    ``unmatched`` one entry per vftable that cannot, with the reason.  Nothing is
    written yet, so the whole answer can be printed, tested and refused.

    A *field* of a damaged row is degraded where it is read -- a signature that
    is not text is "cannot tell", not a comparison with a number
    (:func:`_choose` and the loop below say why) -- but a document whose *rows*
    cannot be read at all is refused with a sentence: a row that is a number
    where an object belongs raised ``AttributeError`` out of this function, and
    there is no field of a number to degrade (round 149).  Every path that
    writes puts :func:`document_problem` in front of the plan, so a document
    that reaches here is one of those; this is the answer a caller that skipped
    the gate gets instead of an exception.
    """
    problem = _unreadable(document)
    if problem:
        return {"matched": [], "unmatched": [], "problem": problem}
    if u is None:
        u = pci_utils.utils.get()
    index = _index(document)
    source_file = document.get("input_file") or "the port file"
    matched = []
    unmatched = []
    for vtable in sorted(result):
        col = result[vtable]
        tname = getattr(col, "name", "") or ""
        vfeas = list(getattr(col, "vfeas", None) or ())
        slots = len(vfeas)
        if not tname:
            unmatched.append({"vftable": vtable, "class": "", "slots": slots,
                              "reason": "the vftable has no class name"})
            continue
        stopped = msvc_rtti.walk_stopped(vtable, u)
        if stopped is not None:
            unmatched.append({
                "vftable": vtable, "class": tname, "slots": slots,
                "reason": "the method list of this database is short ({}), so the "
                          "slot count is not the class's".format(
                              msvc_rtti.walk_stopped_text(vtable, u))})
            continue
        target_bases = base_names(col) or [tname]
        candidates, tier, why = _candidates(
            index, tname, _mangled_name(col), slots,
            _nearest_first(col, tname, target_bases, result), target_bases)
        if not candidates:
            unmatched.append({"vftable": vtable, "class": tname, "slots": slots,
                              "reason": why or "no vftable of the port file fits"})
            continue
        # the offset of a row says which subobject it is about, and it can only
        # be asked when this database has more than one vftable of the class: a
        # match through a base class compares the offsets of two classes
        subobjects = (_subobjects(result, tname)
                      if tier in ("class", "mangled") else 1)
        record, why = _choose(candidates, col, subobjects)
        if record is None:
            unmatched.append({"vftable": vtable, "class": tname, "slots": slots,
                              "reason": why})
            continue

        # a comment is prose about a class of the other database: it travels
        # only when the two vftables are the vftable of the same class.  For a
        # match through a base class the slot means the same method, but the
        # comment was written about the base class, and putting it under the
        # sub-class would say something the analyst never said
        same_class = tier in ("class", "mangled")
        actions = []
        for i, vfea in enumerate(vfeas):
            slot = record["methods"][i]
            name, reason = destination_name(record.get("class", ""), tname,
                                            slot.get("name", ""),
                                            bool(slot.get("pure")))
            refused = ""
            # the slot is a position, and a position can hold another method in
            # another build.  When both sides carry a mangled name, the
            # signatures say whether it is the same method; a difference means
            # the name of the file belongs to another function, and writing it
            # would give this database a name that is not wrong but *false*
            here = slot_signature(msvc_rtti.func_name(vfea) or "")
            there = slot.get("signature") or ""
            if not isinstance(there, str):
                # document_problem() refuses a signature that is not text before
                # the apply ever runs; a caller of plan() that skips the gate
                # gets "cannot tell" rather than a comparison with a number
                there = ""
            # a difference is *said*, not refused: a forced write is the
            # analyst's decision, and without force a slot that already has a
            # name keeps it anyway.  What the mark buys is the reason -- "your
            # name stays" and "this slot is another method in this build" are
            # two different facts about the same silence
            other_signature = bool(here and there and here != there)
            if name and name_too_long(name):
                # no database can store this one: a name is at most MAXNAMELEN
                # characters with its trailing zero (name.hpp:26), and the file
                # has a longer name than that.  The file has the name; it is
                # this database that cannot keep it, which is what the counter
                # has to say
                refused, name, reason = name, "", "too_long"
            elif name and not name_ida_can_keep(name):
                # this database would store the name with '_' where ida.cfg does
                # not accept a character: the file has a name, this database
                # cannot keep it as it is
                refused, name, reason = name, "", "not_a_name"
            actions.append({"index": i, "ea": vfea, "name": name, "reason": reason,
                            "refused": refused,
                            # the two signatures of a slot that holds another
                            # method here than in the file (round 121)
                            "signature_here": here,
                            "signature_there": there,
                            "other_signature": other_signature,
                            # the function comments of the analyst's, carried with
                            # the slot because the slot is what identifies the
                            # function in the other build
                            "comment": (slot.get("comment") or "") if same_class else "",
                            "repeatable": (slot.get("repeatable") or "")
                            if same_class else ""})

        # a hierarchy the types gave is a hierarchy: a second comment would only
        # repeat what the database already shows
        readable = bool(getattr(col, "bases", None)) \
            or bool(getattr(col, "type_bases", None))
        entry = {
            "vftable": vtable,
            "class": tname,
            "slots": slots,
            "tier": tier,
            "source": {"class": record.get("class", ""),
                       "vftable": record.get("vftable"),
                       "offset": record.get("offset") or 0},
            "library": bool(record.get("library")),
            # the item comment of the analyst's on the vftable of the port file
            "comment": (record.get("comment") or "") if same_class else "",
            "actions": actions,
            # the hierarchy comment: only for a class whose own hierarchy this
            # database could not read, and only when the port file is about the
            # same class (the hierarchy of a base class would be a lie here)
            "hierarchy_text": "",
        }
        if same_class and not readable and len(record.get("bases") or ()) > 1:
            entry["hierarchy_text"] = "hierarchy from {}: {}".format(
                os.path.basename(source_file) or source_file,
                ", ".join(record["bases"][1:]))
        # the same class name with another hierarchy is not necessarily the same
        # class: the names are applied, but the difference is said
        if same_class and readable and record.get("bases") \
                and set(target_bases) != set(record["bases"]):
            entry["hierarchy_differs"] = {"here": list(target_bases),
                                          "port": list(record["bases"])}
        matched.append(entry)
    other = sum(1 for entry in matched
                for action in entry["actions"] if action.get("other_signature"))
    return {"matched": matched, "unmatched": unmatched,
            "other_signature": other}


def format_plan(answer):
    """The plan in one line: what can take names, and how many cannot."""
    problem = answer.get("problem")
    if problem:
        # a plan of a document that cannot be applied: the sentence, not a
        # count of vftables the apply would leave alone
        return "Port plan: nothing can take names: " + problem + "."
    matched = answer.get("matched") or []
    by_class = len([entry for entry in matched if entry["tier"] == "class"])
    by_mangled = len([entry for entry in matched if entry["tier"] == "mangled"])
    by_base = len(matched) - by_class - by_mangled
    parts = []
    if matched:
        how = []
        if by_class:
            how.append("{} by class name".format(by_class))
        if by_mangled:
            how.append("{} by the mangled type name".format(by_mangled))
        if by_base:
            how.append("{} through a base class".format(by_base))
        parts.append("{} can take names ({})".format(
            msvc_rtti.plural(len(matched), "vftable"), ", ".join(how)))
    other = answer.get("other_signature") or 0
    if other:
        parts.append("{} hold{} another method here than in the port file, so "
                     "{}name{} stay{}".format(
                         msvc_rtti.plural(other, "slot"),
                         "s" if other == 1 else "",
                         "its " if other == 1 else "their ",
                         "" if other == 1 else "s",
                         "s" if other == 1 else ""))
    unmatched = answer.get("unmatched") or []
    if unmatched:
        parts.append("{} cannot".format(len(unmatched)))
    if not parts:
        return "No vftable of this database is in the port file."
    return "Port plan: " + "; ".join(parts) + "."


def describe_unmatched(answer, limit=8):
    """``class (0x...): reason`` for the vftables that cannot be matched."""
    lines = []
    unmatched = answer.get("unmatched") or []
    for entry in unmatched[:limit]:
        lines.append("{} ({:#x}): {}".format(entry.get("class") or "a vftable",
                                             entry.get("vftable") or 0,
                                             entry.get("reason", "")))
    if len(unmatched) > limit:
        lines.append("and {} more".format(len(unmatched) - limit))
    return lines


# --------------------------------------------------------------------------
# writing into the database
# --------------------------------------------------------------------------
def _count(counters, key):
    counters[key] = counters.get(key, 0) + 1


def _failed(counters, key, text):
    """Count a failure and say the first one of its kind (see pci_annotate)."""
    _count(counters, key)
    if counters[key] == 1:
        print("[PyClassInformer] Warning: " + text)


def _comment_text(text):
    """The one prefix every comment of the plugin carries (pci_annotate)."""
    return pci_annotate.PREFIX + " " + text


def _set_repeatable_comment(ea, text, counters):
    """Write a repeatable comment, unless a comment is already there.

    A repeatable comment lives next to the non-repeatable one IDA shows, so this
    adds a fact without replacing the description the plugin (or the analyst)
    put on the address.  The rules are those of
    :func:`pyclassinformer.pci_annotate.set_code_comment`: an unreadable comment
    is never overwritten either.
    """
    text = _comment_text(text)
    try:
        old = ida_bytes.get_cmt(ea, True) or ""
    except Exception as e:
        _failed(counters, "hierarchy_failed",
                "the hierarchy comment at {:#x} could not be read ({}: {})."
                .format(ea, type(e).__name__, e))
        return
    if old == text:
        _count(counters, "hierarchy_same")
        return
    if old and not pci_annotate.is_our_comment(old):
        # a repeatable comment of the analyst's: it stays
        _count(counters, "hierarchy_skipped")
        return
    try:
        written = ida_bytes.set_cmt(ea, text, True)
    except Exception as e:
        _failed(counters, "hierarchy_failed",
                "the hierarchy comment at {:#x} could not be written ({}: {})."
                .format(ea, type(e).__name__, e))
        return
    if not written:
        # "\return success" (bytes.hpp:2283, the declaration is :2285): a False
        # is a hierarchy comment the database refused, and the counter must not
        # call it written -- the item comments of this run already read the same
        # answer (round 87)
        _failed(counters, "hierarchy_failed",
                "the hierarchy comment at {:#x} was refused by the database "
                "(set_cmt answered False).".format(ea))
        return
    _count(counters, "hierarchy")


def _has_text(text):
    """Is there something to carry? (a comment of only whitespace is nothing)"""
    return bool((text or "").strip())


def _carry_comment(text, read, write, counters):
    """Write a comment of the analyst's, or say why it stays where it was.

    The four answers are those of :func:`pci_annotate.set_code_comment` plus the
    one this tool needs: the text is written into an empty place, replaced when
    the place holds a comment *of this plugin* (it describes the RTTI of this
    database, which the annotation feature regenerates), and left alone when it
    holds a comment of this database's analyst -- that one is knowledge of this
    database, and a port file must not throw it away.

    The text is written as it is, without the ``[PyClassInformer]`` prefix: a
    prefixed comment would be replaced by the annotation feature of this plugin
    on its next run, which would undo the port.
    """
    if not _has_text(text):
        return
    text = text.strip("\n")
    try:
        old = read() or ""
    except Exception as e:
        _failed(counters, "comment_failed",
                "a comment could not be read ({}: {}).".format(type(e).__name__, e))
        return
    if old == text:
        _count(counters, "comment_same")
        return
    if old and not pci_annotate.is_our_comment(old):
        _count(counters, "comment_kept")
        return
    try:
        written = write(text)
    except Exception as e:
        _failed(counters, "comment_failed",
                "a comment could not be written ({}: {}).".format(
                    type(e).__name__, e))
        return
    if not written:
        _failed(counters, "comment_failed", "IDA refused a comment.")
        return
    _count(counters, "comment_replaced" if old else "comment")


def _port_item_comment(ea, text, repeatable, counters):
    """The item comment of an address (a vftable, a slot)."""
    _carry_comment(text,
                   lambda: ida_bytes.get_cmt(ea, repeatable),
                   lambda value: ida_bytes.set_cmt(ea, value, repeatable),
                   counters)


def _port_func_comment(ea, text, repeatable, counters):
    """The function comment of the function at ``ea`` (nothing without one)."""
    start, why_not = _function_start(ea)
    if why_not:
        # the question itself failed: say which call, and do not keep counting
        # the same address as "no function" (round 98)
        if _has_text(text):
            _failed(counters, "comment_failed",
                    "whether there is a function at {:#x} could not be asked "
                    "({}), so a comment stays where it was."
                    .format(ea, why_not))
        return
    if start == ida_idaapi.BADADDR:
        if _has_text(text):
            _failed(counters, "comment_failed",
                    "there is no function at {:#x} to take a comment.".format(ea))
        return
    _carry_comment(text,
                   lambda: _get_func_cmt(ea, repeatable),
                   lambda value: _set_func_cmt(ea, value, repeatable),
                   counters)


def _write_name(ea, name):
    """Write ``name`` at ``ea``; ``(ok, why, raised)`` -- never a variation of it.

    Two flags this tool must not pass, for the same reason: they write something
    other than the name that was asked for, quietly.

    - ``SN_FORCE`` (name.hpp:81) answers a name another address already holds
      with a variation of it -- a numerical suffix, the header says: a port of
      ``Dog::speak`` would store ``Dog::speak_1`` and the counter would call it
      renamed.  A name nobody asked for is worse than no name, so a duplicate
      stays a failure (``:49``: "retval 0 failure") and is said out loud.
    - ``SN_NOCHECK`` (``:57``) replaces an invalid character with ``_`` the same
      way; the name is checked before it gets here
      (:func:`name_ida_can_keep`), and ``SN_NOWARN`` (``:73``) is what keeps IDA
      from showing a warning per name while this runs over hundreds of slots.

    The name is then read back: whatever the flags did, the database is asked
    what it holds now, which is the fact the counter is about.

    ``raised`` says which of the two failures it was: an exception is not a
    refusal, and the summary line counts them apart ("refused by IDA" is what a
    ``False`` is, "raised an exception" is what a call that threw is) -- the
    difference is the whole point of round 98.
    """
    try:
        written = ida_name.set_name(ea, name, ida_name.SN_NOWARN)
    except Exception as e:
        # an API that *raises* is not a name that was written: the run has to
        # keep going, count it, and say which call failed where (round 98)
        return (False, "IDA raised {}: {} while naming the function at {:#x}."
                .format(type(e).__name__, e, ea), True)
    if not written:
        return (False, "IDA refused the name {} for the function at {:#x}."
                .format(name, ea), False)
    try:
        written = ida_name.get_name(ea) or ""
    except Exception as e:
        return (False, "the name at {:#x} was written but cannot be read back "
                       "({}: {}), so this run does not count it as renamed."
                .format(ea, type(e).__name__, e), True)
    if written == name:
        return (True, "", False)
    return (False, "IDA stored the name {} instead of {} for the function at "
                   "{:#x}.".format(written or "nothing", name, ea), False)


def _function_start(ea):
    """``(start, why the question failed)``; never a traceback out of a menu entry.

    ``ida_compat.func_start()`` is an SDK call like any other, and an SDK call
    that raises in the middle of writing names would end the menu action with a
    traceback and a database half named (round 98).
    """
    try:
        return (ida_compat.func_start(ea), "")
    except Exception as e:
        return (ida_idaapi.BADADDR, "{}: {}".format(type(e).__name__, e))


def _same_item(first, second):
    """Do two addresses name the same item?  A slot may point into a function.

    ``set_name()`` names an *item*, and a vftable slot may point past the start
    of a function chunk (``get_func_flags()`` takes any address in one,
    funcs.hpp:881).  Two addresses are one item when they are one function,
    which is what :func:`_function_start` answers.
    """
    if first == second:
        return True
    here, _why = _function_start(first)
    there, _why = _function_start(second)
    return here != ida_idaapi.BADADDR and here == there


def _name_taken_by(name, ea, would_write=None):
    """The other address that already has ``name``, or ``None``.

    A name is one item's.  Without ``SN_FORCE`` -- which this tool never passes,
    because it answers a duplicate with a variation of the name nobody asked for
    (name.hpp:81) -- ``set_name()`` answers ``0`` when another address holds it
    (``:49``: "retval 0 failure").  So the write was going to fail, and a preview
    that counted it as a rename was promising something the run could not do
    (round 269; the counter ``taken`` says it in both).

    ``would_write`` is the preview's answer for the functions it has already
    named: a dry run writes nothing, so the second slot of two that want one
    name has to see it there.  The run itself needs no such bookkeeping -- it
    wrote the name, and the database answers with it.

    An IDA that raises is "cannot tell": the write will find out, and the
    counters of this run say what it found.
    """
    try:
        holder = ida_name.get_name_ea(ida_idaapi.BADADDR, name)
    except Exception:
        holder = ida_idaapi.BADADDR
    if holder != ida_idaapi.BADADDR and not _same_item(holder, ea):
        # a preview has written nothing, so a function it has already renamed
        # still holds the name it had: the *run* has given that function another
        # name by now, and this one is free for the slot that wants it.  Without
        # this the preview refuses a write the run makes (round 269)
        written = (would_write or {}).get(holder)
        if written is None or written[0] == name:
            return holder
    for other in sorted(would_write or {}):
        entry = would_write[other] or ("", False)
        if entry[0] == name and not _same_item(other, ea):
            return other
    return None


def _taken_sentence(name, holder, ea):
    """Why a name of the port file is not written here: another item has it."""
    return ("the name {} is already the name of the item at {:#x} in this "
            "database, and a name belongs to one item (name.hpp:49: set_name() "
            "answers 0 when another address holds it), so the function at "
            "{:#x} keeps its own.".format(msvc_rtti.shown(name), holder, ea))


def _ida_owns_name(ea, name):
    """``name_is_ida_s_own()`` with the question answered when it raises.

    ``ida_compat.name_kind()`` asks ``ida_bytes`` (``get_full_flags()`` and the
    three name predicates: bytes.hpp:287-289 and :927/:933/:943) and a call like
    any other can raise (rounds 98-102);
    the answer it stands for is a guess the tool already has -- ``is_auto_name()``
    -- and a preview asks the question about names the run *would* have written,
    so the guess has to answer for both.  It is also the fallback for an IDA too
    old to be asked (round 83), which is the same situation: no answer.
    """
    try:
        return name_is_ida_s_own(ea, name)
    except Exception:
        return is_auto_name(name)


def _rename_verdict(current, action, options, ida_own):
    """What a run would do with the name of a slot: one counter word.

    ``current`` is the name at the slot, and ``ida_own`` says whether the
    database calls that name its own -- an argument and not a question, because
    a preview asks about a name the run *would* have written, which is in no
    database yet.  The rules are the import's rules: the file's name is already
    there (``same``), the name there is IDA's own or the run is forced
    (``renamed``), or it is somebody else's and stays (``other_signature`` when
    the slot holds another method, ``kept`` otherwise).

    Round 133: a preview of a function a run would make asked none of this and
    counted a rename, so it promised a write the run does not make -- and, with
    an analyst's name at the address, one the tool is forbidden to make.
    """
    if current == action["name"]:
        return "same"
    if ida_own or options.force:
        return "renamed"
    if action.get("other_signature"):
        return "other_signature"
    return "kept"


def _library_flag(start, ea, counters, dry_run=False, flagged=None):
    """Mark a function as library code; count what the database answered.

    ``get_func_flags()`` is "flags, or 0 if no chunk at ea" (funcs.hpp:884) and
    ``set_func_flags()`` answers ``\\return success`` (funcs.hpp:915): both can
    raise as well as answer, and neither answer may be dropped.

    ``dry_run`` asks the question and writes nothing: the flag a run *would*
    set is counted, because a dry run that says nothing about it is a run that
    hides half of what it would do (round 131).  A dry run cannot see the flag
    it did not set, so ``flagged`` -- a set of function starts, one per run -- is
    how it counts one function once: a function in two vftables, or a slot that
    shares an address with one the run would make, is one function and one flag
    (round 133).
    """
    try:
        flags = ida_funcs.get_func_flags(start)
    except Exception as e:
        _failed(counters, "raised",
                "the flags of the function at {:#x} could not be read ({}: {}), "
                "so it is not marked as library code."
                .format(ea, type(e).__name__, e))
        return
    if flags & ida_funcs.FUNC_LIB:
        return
    if dry_run:
        if flagged is not None:
            if start in flagged:
                return
            flagged.add(start)
        _count(counters, "library")
        return
    try:
        written = ida_funcs.set_func_flags(start, flags | ida_funcs.FUNC_LIB)
    except Exception as e:
        _failed(counters, "raised",
                "IDA raised {}: {} while marking the function at {:#x} as a "
                "library function.".format(type(e).__name__, e, ea))
        return
    if written:
        _count(counters, "library")
    else:
        # the same sentence the classifier prints for the same refusal
        # (method_classifier._flag_refused), so one event reads one way
        # wherever it happens (round 97)
        _failed(counters, "failed",
                "IDA refused to mark the function at {:#x} as a "
                "library function; it is still user code.".format(ea))


def _library_flags(entry, counters, dry_run=False, would_make=(), flagged=None):
    """Mark every function of a library class, named or not.

    The flag says the *function* comes from a library, and a class is library
    code whatever happened to the names of its slots: a slot the port file has
    no name for (or a pure one, whose stub belongs to no class) used to be
    skipped, because the flag was written inside the loop that writes names
    (round 131).  The classifier marks the flag before it looks at the name
    (``rename_func()``), so the two paths said different things about the same
    class.

    A slot with no function at all is not marked, and says nothing here: the
    pass that carries a name has already said what happened to that address --
    except in a dry run that would *make* the function (``would_make``, the
    addresses it would make one at), where the run would mark it right after
    making it, and the preview says so.  ``flagged`` is the memory of the
    function starts this dry run has already counted, so one function is one
    flag however many slots name it (r131's rule for a real run, where the
    database answers).
    """
    for action in entry.get("actions") or []:
        ea = action.get("ea")
        start, why_not = _function_start(ea)
        if why_not:
            continue
        if start == ida_idaapi.BADADDR:
            if dry_run and ea in would_make:
                # the function the run would make starts at ea
                _library_flag(ea, ea, counters, dry_run=True, flagged=flagged)
            continue
        _library_flag(start, ea, counters, dry_run=dry_run, flagged=flagged)


def refusal_sentence(reason, name, ea, signatures=None):
    """Why the function at ``ea`` keeps its own name, in one sentence.

    Three reasons a name in the port file is not written here, and they are not
    the same sentence: the characters (``ida.cfg`` decides which a name may
    have, name.hpp:57), the length (``MAXNAMELEN``, name.hpp:26), and the
    signature of the slot, which says the name belongs to another function in
    this build (round 121).  The third one is not a refusal of the file: the
    slot keeps its own name, and the sentence says which two signatures were
    compared.  A
    ``too_long`` name is refused before ``set_name()`` is called at all, because
    the header fixes the maximum and says nothing about what IDA does past it --
    a truncation or a variation would both be a name nobody asked for, which is
    what round 80 was about.
    """
    if reason == "too_long":
        return ("the name of the function at {:#x} is {} bytes and IDA keeps "
                "at most {}, so it keeps its own."
                .format(ea, len(name.encode("utf-8", "replace")), MAX_NAME_LENGTH))
    if reason == "other_signature":
        here, there = signatures or ("", "")
        return ("the slot at {:#x} holds a method with the signature {} here and "
                "{} in the port file, so the name {} belongs to another function "
                "and the slot keeps its own.".format(
                    ea, here, there, msvc_rtti.shown(name)))
    return ("the name {} would be stored with '_' in it here (ida.cfg decides "
            "which characters a name may have), so the function at {:#x} keeps "
            "its own.".format(msvc_rtti.shown(name), ea))


def apply_plan(answer, options=None, dry_run=False):
    """Write the names of ``answer`` into this database; returns the counters.

    ``dry_run`` counts what it *would* do and writes nothing (the summary says
    "would"), so a caller can show the answer before the database changes.

    A plan that carries a ``problem`` is refused here as well, and with the
    same sentence: this is the function that writes, so it is the one that has
    to say why nothing was written (round 149).
    """
    if options is None:
        options = port_options()
    problem = (answer or {}).get("problem")
    if problem:
        print("[PyClassInformer] Warning: this cannot be applied: {}.".format(
            problem))
        return None
    counters = {"vftables": len(answer.get("matched") or []),
                "unmatched": len(answer.get("unmatched") or [])}
    # one line for the names this database cannot keep, whatever else shares the
    # counter with them (a name the file has and this tool may not compose is
    # counted under the same word)
    said = set()
    # a dry run writes nothing, so it has to remember what it would have
    # written: the name at each function it would name (keyed by the function's
    # start), and the functions whose library flag it has counted.  A slot that
    # shares a function with one already counted -- two slots of a vftable, two
    # vftables of a class, ICF -- sees the name and the flag that run has
    # already given it, not a second function that needs both (round 133)
    would_write = {}
    flagged = set()
    for entry in answer.get("matched") or []:
        if entry.get("hierarchy_differs"):
            _count(counters, "hierarchy_differs")
            if counters["hierarchy_differs"] <= MAX_WARNINGS:
                difference = entry["hierarchy_differs"]
                print("[PyClassInformer] Warning: {} derives from {} in the port file "
                      "and from {} in this database; its names were applied anyway."
                      .format(entry["class"],
                              _bases_text(difference["port"], entry["class"]),
                              _bases_text(difference["here"], entry["class"])))
        for action in entry["actions"]:
            if not action["name"]:
                if action.get("refused"):
                    # the difference between "the port file has no name" and
                    # "it has one this database cannot keep" is worth a line,
                    # and so is the difference between the two reasons a name
                    # cannot be kept: a character and a length (round 82)
                    reason = action.get("reason") or "not_a_name"
                    _count(counters, reason)
                    if reason not in said:
                        said.add(reason)
                        print("[PyClassInformer] Warning: " + refusal_sentence(
                            reason, action["refused"], action["ea"],
                            (action.get("signature_here"),
                             action.get("signature_there"))))
                else:
                    _count(counters, action.get("reason") or "no_name")
                continue
            ea = action["ea"]
            start, why_not = _function_start(ea)
            if why_not:
                _failed(counters, "raised",
                        "the function at {:#x} could not be asked about ({}), so "
                        "its slot keeps its own name.".format(ea, why_not))
                continue
            if start == ida_idaapi.BADADDR and options.add_funcs:
                if dry_run:
                    # making the function is a write (round 132): the address is
                    # counted as the function a run would make -- add_func(ea1,
                    # ea2=BADADDR) is "Add a new function" whose ea1 is the
                    # "start address" (funcs.hpp:1782-1789) -- and the name at
                    # the address is the name the function gets, so the question
                    # the run would ask about it can be asked now (round 133).
                    # Only a name IDA makes for a function that had none is
                    # unknowable here, and a name IDA made is one the run
                    # replaces.
                    if ea in would_write:
                        # a slot that shares the address with one this run has
                        # already counted: the function would exist by now, and
                        # the name is the one the earlier action left there
                        current, ida_own = would_write[ea]
                        verdict = _rename_verdict(current, action, options,
                                                  ida_own)
                    else:
                        current = msvc_rtti.func_name(ea) or ""
                        ida_own = (True if not current
                                   else _ida_owns_name(ea, current))
                        verdict = ("renamed" if not current
                                   else _rename_verdict(current, action, options,
                                                        ida_own))
                        _count(counters, "added")
                    if verdict == "other_signature":
                        _failed(counters, "other_signature",
                                refusal_sentence("other_signature",
                                                 action["name"], ea,
                                                 (action.get("signature_here"),
                                                  action.get("signature_there"))))
                        would_write[ea] = (current, ida_own)
                    elif verdict == "renamed":
                        holder = _name_taken_by(action["name"], ea, would_write)
                        if holder:
                            _failed(counters, "taken",
                                    _taken_sentence(action["name"], holder, ea))
                            would_write[ea] = (current, ida_own)
                        else:
                            _count(counters, "renamed")
                            would_write[ea] = (action["name"], False)
                    else:
                        _count(counters, verdict)
                        would_write[ea] = (current, ida_own)
                    continue
                try:
                    ida_funcs.add_func(ea)
                except Exception as e:
                    _failed(counters, "raised",
                            "IDA raised {}: {} while making a function at {:#x}; "
                            "its slot keeps its own name."
                            .format(type(e).__name__, e, ea))
                    continue
                start, why_not = _function_start(ea)
                if why_not:
                    _failed(counters, "raised",
                            "the function just made at {:#x} could not be asked "
                            "about ({}), so its slot keeps its own name."
                            .format(ea, why_not))
                    continue
                if start != ida_idaapi.BADADDR:
                    # add_func() answers a bool; the function that can be read
                    # back is the fact, and the line says it was added
                    _count(counters, "added")
            if start == ida_idaapi.BADADDR:
                _count(counters, "no_function")
                continue
            current = msvc_rtti.func_name(ea) or ""
            if start in would_write:
                # a function this run has already named (or would name): the
                # database still holds the old name, the run would hold this one
                current, ida_own = would_write[start]
                verdict = _rename_verdict(current, action, options, ida_own)
            else:
                ida_own = _ida_owns_name(start, current)
                verdict = _rename_verdict(current, action, options, ida_own)
            if verdict == "same":
                _count(counters, "same")
            elif verdict == "renamed":
                # a name another item of this database holds is a write that
                # ``set_name()`` answers 0 to, and this is the branch where a
                # preview and a run would otherwise disagree: the preview has
                # written nothing, so it looks in what it would have written
                holder = _name_taken_by(action["name"], start,
                                        would_write if dry_run else None)
                if holder:
                    _failed(counters, "taken",
                            _taken_sentence(action["name"], holder, start))
                    if dry_run:
                        would_write[start] = (current, ida_own)
                elif dry_run:
                    _count(counters, "renamed")
                    would_write[start] = (action["name"], False)
                else:
                    written, why_not, raised = _write_name(start, action["name"])
                    if written:
                        _count(counters, "renamed")
                    else:
                        # a raise and a False are two facts, and the summary
                        # says which this run had
                        _failed(counters, "raised" if raised else "failed", why_not)
            elif verdict == "other_signature":
                # the name of the analyst or of a symbol: it stays.  When the
                # signature of the slot and that of the file disagree, the name
                # stayed for a *reason*, and the counter says which (round 121)
                _failed(counters, "other_signature",
                        refusal_sentence("other_signature", action["name"],
                                         ea, (action.get("signature_here"),
                                              action.get("signature_there"))))
            else:
                _count(counters, "kept")
        if entry.get("library"):
            # funcs.hpp:884/917 -- the address form is the documented one;
            # func_t.flags + update_func() is what 9.5 deprecates
            # (funcs.hpp:326/413).  The address is the function's *start*:
            # get_func_flags() takes "any address in a function chunk" (:881)
            # but set_func_flags() takes "start address of the function chunk"
            # (:913), and a vftable slot may point into the middle of one
            # (round 84).  It is a pass of its own because the flag belongs to
            # the class: a slot with no name is still a function of it, and the
            # names were written first so that a slot `add_funcs` made has one
            # (round 131)
            _library_flags(entry, counters, dry_run=dry_run,
                           would_make=would_write, flagged=flagged)
        if options.comments:
            if _has_text(entry.get("comment")):
                if dry_run:
                    _count(counters, "comment")
                else:
                    _port_item_comment(entry["vftable"], entry["comment"], False,
                                       counters)
            for action in entry["actions"]:
                if dry_run:
                    # one per comment the write would carry: a method may have
                    # both the plain and the repeatable one
                    for text in (action.get("comment"), action.get("repeatable")):
                        if _has_text(text):
                            _count(counters, "comment")
                    continue
                _port_func_comment(action["ea"], action.get("comment"), False, counters)
                _port_func_comment(action["ea"], action.get("repeatable"), True,
                                   counters)
            if entry.get("hierarchy_text") and not dry_run:
                _set_repeatable_comment(entry["vftable"], entry["hierarchy_text"],
                                        counters)
            elif entry.get("hierarchy_text"):
                _count(counters, "hierarchy")
    # the count of the classes with another hierarchy comes after the loop: the
    # number of them is only known then
    extra = counters.get("hierarchy_differs", 0) - MAX_WARNINGS
    if extra > 0:
        print("[PyClassInformer] Warning: and {} more {} with another hierarchy."
              .format(extra, msvc_rtti.plural_word(extra, "class", "classes")))
    return counters


#: the words of the counter line: ``(key, one)`` or ``(key, one, many)``.  A
#: label that is a verb or a status (``renamed``, ``refused by IDA``) is written
#: the same after any number -- the number is the count, not the subject -- and
#: a label that is a noun takes the number with it: "1 pure slot", never
#: "1 pure slots"
COUNTER_WORDS = (
    ("renamed", "renamed"),
    ("same", "already named"),
    ("kept", "kept their name"),
    ("no_function", "not in a function"),
    ("no_name", "had no name in the port file"),
    ("pure", "pure slot", "pure slots"),
    ("ctor", "constructor of another class", "constructors of another class"),
    ("not_a_name", "could not be named here"),
    ("too_long", "too long for IDA"),
    ("failed", "refused by IDA"),
    #: not a failure of IDA's: the name was never this slot's to write, and the
    #: preview could see it (round 269)
    ("taken", "had a name another item holds"),
    ("raised", "raised an exception"),
    ("added", "function added", "functions added"),
    ("library", "marked library"),
    ("hierarchy", "hierarchy comment", "hierarchy comments"),
)


def format_counters(counters, dry_run=False):
    """What the port did (or would do), in one line; only what happened."""
    parts = []
    for entry in COUNTER_WORDS:
        key, singular = entry[0], entry[1]
        many = entry[2] if len(entry) > 2 else singular
        count = counters.get(key)
        if count:
            parts.append("{} {}".format(
                count, msvc_rtti.plural_word(count, singular, many)))
    # a comment and an annotation are counted in words: "1 comments carried"
    # would be a sentence nobody writes
    if counters.get("comment"):
        parts.append("{} carried".format(
            msvc_rtti.plural(counters["comment"], "comment")))
    if counters.get("comment_replaced"):
        parts.append("{} replaced".format(
            msvc_rtti.plural(counters["comment_replaced"], "annotation")))
    for key, text in (("hierarchy_same", "hierarchy comment already there"),
                      ("hierarchy_skipped", "hierarchy comment of the analyst's"),
                      ("hierarchy_failed", "hierarchy comment refused"),
                      ("comment_same", "comment already there"),
                      ("comment_kept", "comment of the analyst's kept"),
                      ("comment_failed", "comment refused")):
        if counters.get(key):
            parts.append("{} ({})".format(counters[key], text))
    if counters.get("hierarchy_differs"):
        parts.append("{} with another hierarchy".format(counters["hierarchy_differs"]))
    if not counters.get("vftables"):
        return "Nothing to apply: no vftable of this database matched the port file."
    if not parts:
        return "Nothing to apply: every slot of the matched vftables is already right."
    head = "Would port" if dry_run else "Ported"
    return "{} the names of {}: {}.".format(
        head, msvc_rtti.plural(counters.get("vftables", 0), "vftable"),
        ", ".join(parts))


# --------------------------------------------------------------------------
# the two entry points
# --------------------------------------------------------------------------
def _ask_for_file(save, default, prompt):
    """Ask for a file; ``None`` (and a sentence) when the dialog cannot open.

    ``ask_file()`` documents its arguments and answers ``None`` for a cancelled
    dialog (apidoc/ida_kernwin.py:236-246); a kernel that cannot show the dialog
    raises instead, and a raise there would end the menu entry before anything
    was read or written -- with a traceback and no sentence (round 99).
    """
    try:
        return ida_kernwin.ask_file(save, default, prompt) or None
    except Exception as e:
        print("[PyClassInformer] Warning: the file dialog could not be opened "
              "({}: {}); nothing was done.".format(type(e).__name__, e))
        return None


def _confirm(text):
    """Ask a yes/no question; ``False`` (and a sentence) when that is impossible.

    The default button is **No**.  ``ask_yn(deflt, prompt)`` documents ``deflt``
    as "the default choice, one of the ASKBTN_ constants" (apidoc/ida_kernwin.py:202)
    and the three answers are `ASKBTN_YES` 1, `ASKBTN_NO` 0, `ASKBTN_CANCEL` -1
    (kernwin.hpp:8359-8361).  This question writes names into the user's
    database, so a stray Enter has to cancel it, not confirm it -- the answer is
    compared with `ASKBTN_YES` because a click on Cancel is not a yes either.
    The model threw ``deflt`` away and always answered yes, so a question whose
    Enter meant Yes looked exactly like one whose Enter meant No (round 86).
    """
    ask = getattr(ida_kernwin, "ask_yn", None)
    if ask is None:
        return True
    try:
        return ask(getattr(ida_kernwin, "ASKBTN_NO", 0), text) \
            == getattr(ida_kernwin, "ASKBTN_YES", 1)
    except Exception as e:
        print("[PyClassInformer] Warning: the confirmation could not be asked ({}: {}); "
              "nothing was written.".format(type(e).__name__, e))
        return False


def header_text(document):
    """What the port file says about itself, in one line.

    A port file is a document from *another* database, and the first thing the
    user has to be able to read is which one: the file, its architecture, how
    many vftables, the version of the tool and the day it was written.  Every
    field is optional (an older file, a file written by hand), so each one has
    an answer that says nothing was there.
    """
    source = document.get("input_file") or ""
    name = os.path.basename(source) or source or "an unnamed input file"
    facts = []
    architecture = document.get("architecture") or ""
    if architecture:
        facts.append(architecture)
    rows = document.get("vftables")
    if isinstance(rows, list):
        facts.append(msvc_rtti.plural(len(rows), "vftable"))
    text = "Port file of " + name
    if facts:
        text += " ({})".format(", ".join(facts))
    version = document.get("plugin_version") or ""
    if version:
        text += ", written by PyClassInformer {}".format(version)
    else:
        text += ", written by an unrecorded version of PyClassInformer"
    generated = document.get("generated") or ""
    if generated:
        text += " on {}".format(generated)
    if document.get("converted_from") == "report":
        # the reader has to know that this is not a port file: what a report
        # cannot carry (the analyst's comments) is why
        text += ", converted from a report"
    return text + "."


def architecture_warning(document):
    """The sentence to print when the port file is from another architecture.

    Two databases of one build always have one architecture; two different ones
    make the match a guess that only the class name and the slot count support,
    so the user has to know before the names go anywhere.
    """
    theirs = (document.get("architecture") or "").strip()
    ours = pci_report.architecture() or ""
    if not theirs or not ours or theirs == ours:
        return ""
    return ("Warning: the port file was written in an {} database, this one is "
            "{}: their classes are not the same build's classes, and only the "
            "name and the slot count can line them up.".format(theirs, ours))


def apply_document(document, result=None, options=None, dry_run=False):
    """Match this database against a port file and write the names.

    Without ``result`` the RTTI of this database is parsed first: the port needs
    *this* database's classes, and must not reuse another database's answer.  The
    plan is printed before anything is written, and the menu action asks before
    writing.
    """
    if options is None:
        options = port_options()
    # ``import_port()`` has already read the file through ``read_document()``,
    # but this function is the one that writes: a caller that hands it a
    # document of its own gets a sentence, not a TypeError from whichever field
    # it happened to touch first (round 93)
    problem = document_problem(document)
    if problem:
        print("[PyClassInformer] Warning: this cannot be applied: {}.".format(problem))
        return None
    # a key this version does not read is a field the analyst thought travelled:
    # the file is still applied (the format is open in both directions), but the
    # line is said here, where its fields are about to be *used* (round 242)
    _say_keys_not_read(document)
    print("[PyClassInformer] " + header_text(document))
    warning = architecture_warning(document)
    if warning:
        print("[PyClassInformer] " + warning)
    # a file without a vftable cannot match anything: say so before this
    # database is parsed (that is the expensive part of the answer)
    rows = document.get("vftables")
    if isinstance(rows, list) and not rows:
        print("[PyClassInformer] Nothing to apply: the port file has no vftable.")
        return None
    result = _result_for(result)
    if not result:
        print("[PyClassInformer] Nothing to apply: no RTTI data in this database.")
        return None
    answer = plan(document, result)
    print("[PyClassInformer] " + format_plan(answer))
    for line in describe_unmatched(answer):
        print("[PyClassInformer]          " + line)
    if options.confirm and not dry_run and answer["matched"]:
        source = document.get("input_file") or "the port file"
        if not _confirm("Apply the names of {} from {} to this database?".format(
                msvc_rtti.plural(len(answer["matched"]), "vftable"),
                os.path.basename(source) or source)):
            print("[PyClassInformer] Canceled")
            return None
    # apply_plan() has one ``None`` answer -- a plan that carries a ``problem``
    # -- and this function checks the same two things a plan checks before it
    # builds one, ``document_problem()`` first (a superset of the ``_unreadable()``
    # that puts the problem into the plan), so the answer is a dict here and the
    # ``counters is None`` that stood here could not run (round 221)
    counters = apply_plan(answer, options, dry_run=dry_run)
    print("[PyClassInformer] " + format_counters(counters, dry_run=dry_run))
    return counters


def import_port(path=None, result=None, options=None, dry_run=False):
    """Ask for a port file and apply it to this database.

    The file is read and checked first; the plan is printed before the
    confirmation (the question is only worth asking once the user can see what
    it would do).
    """
    if path is None:
        path = _ask_for_file(0, _ask_default(), READ_PROMPT)
        if not path:
            return None
    document = read_document(path)
    if document is None:
        return None
    pci_report.remember_path(path)
    return apply_document(document, result=result, options=options, dry_run=dry_run)


# --------------------------------------------------------------------------
# the menu entries
# --------------------------------------------------------------------------
class port_action_t(ida_kernwin.action_handler_t):
    """Save the names for another database, preview them, or import them."""

    def __init__(self, what):
        ida_kernwin.action_handler_t.__init__(self)
        self.what = what

    def activate(self, ctx):
        if self.what == "save":
            save_port()
        elif self.what == "check":
            import_port(dry_run=True)
        else:
            import_port()
        return 1

    def update(self, ctx):
        return ida_kernwin.AST_ENABLE_ALWAYS


def register_port_actions(register=True, only=None):
    """Register (or unregister) the three port actions and their menu entries.

    ``only`` is a set of names (round 113): a repair that knows which entries
    are gone passes it and leaves the rest alone; ``None`` is all three, which
    is what a load does.

    Both SDK calls answer *success* (``kernwin.hpp:5645``, ``:5752``), so the
    answer is read, not only the exception: a ``False`` is an action that is not
    in the menu, and the sentence says which of the two happened (round 88).
    """
    for name, label, what in PORT_ACTIONS:
        if only is not None and name not in only:
            continue
        if not register:
            try:
                ida_compat.unregister_menu_action(name, MENU_PATH)
            except Exception:
                # the action is not there to remove: nothing the user can see
                pass
            _REGISTER_FAILED.discard(name)
            continue
        try:
            ok, why = ida_compat.register_menu_action(
                name, label, port_action_t(what), MENU_PATH, MENU_FLAGS)
        except Exception as e:
            ok, why = False, "{}: {}".format(type(e).__name__, e)
        if ok:
            _REGISTER_FAILED.discard(name)
            continue
        if name in _REGISTER_FAILED:
            continue
        _REGISTER_FAILED.add(name)
        print("[PyClassInformer] Warning: the port action \"{}\" could not be "
              "registered ({}). It is not in the {} menu."
              .format(label, why, ida_compat.MENU_LABEL))


register_port_actions(register=True)
