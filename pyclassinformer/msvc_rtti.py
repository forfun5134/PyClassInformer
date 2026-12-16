"""MSVC RTTI parser for PE binaries (x86, x64, ARM, ARM64).

The parser walks the data sections of a PE file looking for ``vftable``
candidates, validates them through their Complete Object Locator (COL) and
rebuilds the class hierarchy from the Class Hierarchy Descriptor (CHD), the
Base Class Array (BCA) and the Base Class Descriptors (BCD).

The implementation is version agnostic: structure layouts are described by
:mod:`pyclassinformer.ida_compat` and their offsets are computed in Python, so
the parser keeps working even when IDA changes its structure/type API (which
happened in 8.5, 9.0 and - for some helpers - again in 9.5).
"""

import sys

import ida_bytes
import ida_funcs
import ida_ida
import ida_idaapi
import ida_idp
import ida_name
import ida_nalt
import idautils

ida_idaapi.require("pyclassinformer")
ida_idaapi.require("pyclassinformer.ida_compat")
ida_idaapi.require("pyclassinformer.pci_config")
ida_idaapi.require("pyclassinformer.pci_utils")
import pyclassinformer.ida_compat as ida_compat
import pyclassinformer.pci_config as pci_config
import pyclassinformer.pci_utils as pci_utils

u = pci_utils.utils.get()

# --------------------------------------------------------------------------
# RTTI constants
# --------------------------------------------------------------------------
# RTTIClassHierarchyDescriptor::attribute
CHD_MULTINH = 0x01      # multiple inheritance
CHD_VIRTINH = 0x02      # virtual inheritance
CHD_AMBIGUOUS = 0x04    # ambiguous inheritance
CHD_FLAGS = (
    (CHD_MULTINH, "M", "MULTINH"),
    (CHD_VIRTINH, "V", "VIRTINH"),
    (CHD_AMBIGUOUS, "A", "AMBIGUOUS"),
)

# RTTIBaseClassDescriptor::attributes
BCD_NOTVISIBLE = 0x00000001          # class is not visible outside the object file
BCD_AMBIGUOUS = 0x00000002           # class is an ambiguous base class
BCD_PRIVORPROTBASE = 0x00000004      # base class is private or protected
BCD_PRIVORPROTINCOMPOBJ = 0x00000008 # class is a private or protected base of an incomplete object
BCD_VBOFCONTOBJ = 0x00000010         # class is a virtual base class of a complete object
BCD_NONPOLYMORPHIC = 0x00000020      # class is a non-polymorphic base class
BCD_HASPCHD = 0x00000040             # pClassDescriptor field is present
BCD_FLAGS = (
    (BCD_NOTVISIBLE, "N", "NOTVISIBLE"),
    (BCD_AMBIGUOUS, "A", "AMBIGUOUS"),
    (BCD_PRIVORPROTBASE, "P", "PRIVORPROTBASE"),
    (BCD_PRIVORPROTINCOMPOBJ, "C", "PRIVORPROTINCOMPOBJ"),
    (BCD_VBOFCONTOBJ, "V", "VBOFCONTOBJ"),
    (BCD_NONPOLYMORPHIC, "n", "NONPOLYMORPHIC"),
    (BCD_HASPCHD, "h", "HASPCHD"),
)

#: the number of base classes a hierarchy may claim.  MSVC writes a handful; a
#: larger number means the bytes are not a class hierarchy descriptor, and
#: following it would read (and apply a structure type to) megabytes of data.
MAX_BASE_CLASSES = 0x4000

#: names of the CRT helpers that stand for a pure virtual function
PURE_VIRTUAL_SYMBOLS = (
    "_purecall",
    "__cxa_pure_virtual",
    "purecall",
    "_pure_virtual",
    "__purecall",
)

# --------------------------------------------------------------------------
# Structure specifications
# --------------------------------------------------------------------------
TD_NAME = "RTTITypeDescriptor"
CHD_NAME = "RTTIClassHierarchyDescriptor"
BCD_NAME = "RTTIBaseClassDescriptor"
BCA_NAME = "RTTIBaseClassArray"
COL_NAME = "RTTICompleteObjectLocator"

TD_MEMBERS = (
    {"name": "pVFTable", "kind": ida_compat.MEMBER_PTR_FULL},
    {"name": "spare", "kind": ida_compat.MEMBER_PTR_FULL},
    {"name": "name", "kind": ida_compat.MEMBER_STRLIT},
)

CHD_MEMBERS = (
    {"name": "signature", "kind": ida_compat.MEMBER_DWORD},
    {"name": "attribute", "kind": ida_compat.MEMBER_DWORD},
    {"name": "numBaseClasses", "kind": ida_compat.MEMBER_DWORD},
    {"name": "pBaseClassArray", "kind": ida_compat.MEMBER_PTR, "target": BCA_NAME},
)

BCD_MEMBERS = (
    {"name": "pTypeDescriptor", "kind": ida_compat.MEMBER_PTR, "target": TD_NAME},
    {"name": "numContainerBases", "kind": ida_compat.MEMBER_DWORD},
    {"name": "mdisp", "kind": ida_compat.MEMBER_DWORD},
    {"name": "pdisp", "kind": ida_compat.MEMBER_DWORD},
    {"name": "vdisp", "kind": ida_compat.MEMBER_DWORD},
    {"name": "attributes", "kind": ida_compat.MEMBER_DWORD},
    {"name": "pClassDescriptor", "kind": ida_compat.MEMBER_PTR, "target": CHD_NAME},
)

BCA_MEMBERS = (
    {"name": "arrayOfBaseClassDescriptors", "kind": ida_compat.MEMBER_PTR,
     "target": BCD_NAME, "array": True},
)

COL_MEMBERS = [
    {"name": "signature", "kind": ida_compat.MEMBER_DWORD},
    {"name": "offset", "kind": ida_compat.MEMBER_DWORD},
    {"name": "cdOffset", "kind": ida_compat.MEMBER_DWORD},
    {"name": "pTypeDescriptor", "kind": ida_compat.MEMBER_PTR, "target": TD_NAME},
    {"name": "pClassDescriptor", "kind": ida_compat.MEMBER_PTR, "target": CHD_NAME},
]
#: x64 locators carry an extra pointer to themselves
COL_MEMBERS_X64 = COL_MEMBERS + [
    {"name": "pSelf", "kind": ida_compat.MEMBER_PTR, "target": COL_NAME},
]


# --------------------------------------------------------------------------
# Small helpers
# --------------------------------------------------------------------------
def flags_to_short(attributes, table):
    """``MVA`` style short representation of a flag field."""
    return "".join(short for bit, short, _ in table if attributes & bit)


def flags_to_names(attributes, table):
    """``MULTINH|VIRTINH`` style representation of a flag field."""
    return "|".join(name for bit, _, name in table if attributes & bit)


def flags_to_text(attributes, table):
    """Flag names of a field, the raw value only for the bits without a name.

    ``0x1`` and ``MULTINH`` say the same thing; printing both makes a dump
    longer without telling more.  Bits the table does not name are printed as
    a hex value so that nothing is silently dropped: ``0x8|MULTINH``.
    """
    named = 0
    for bit, _, _ in table:
        named |= bit
    names = flags_to_names(attributes, table)
    if attributes & ~named:
        return "{:#x}|{}".format(attributes, names) if names else "{:#x}".format(attributes)
    return names


def rva(ea):
    """``ea`` relative to the image base, None when the file has no image base.

    The RVA is what a PDB, dumpbin or a disassembler shows, so a dump that
    carries it can be matched against another tool without arithmetic.
    """
    try:
        base = ida_nalt.get_imagebase()
    except Exception:
        return None
    if not base or ea < base:
        return None
    return ea - base


def shown(name):
    """``name`` on one line, whatever the database or the file put in it.

    A name is text: the RTTI of a binary holds the bytes a compiler wrote, and a
    port file holds text a tool or a person wrote.  Neither is under the
    plugin's control -- a patched binary, an edited file -- and one control
    character in a name is enough to tear a sentence in two.  The Output window
    then shows what reads like two messages, only the first one prefixed, and a
    search for ``[PyClassInformer] Warning:`` finds half a sentence (round 145).

    In a text report the tear is worse than a lost prefix: a name with a line
    break writes lines of its own, and a name that spells ``CHD 0x...: ...``
    after that break writes what looks like a structure block of another
    vftable (round 147).  A name is data; it cannot make a line.

    A character that cannot be printed is shown the way Python spells it
    (``\\n``, ``\\r``, ``\\x00``), so the sentence stays on one line and the name
    can still be recognised from it.  Everything printable is left alone: a
    space or a non-ASCII letter is what the name has, and hiding it would be a
    lie about the database.

    Only what a person reads is shown this way: the CSV and the JSON carry the
    name the database or the file holds, character for character.
    """
    return "".join(char if char.isprintable()
                   else char.encode("unicode_escape").decode("ascii")
                   for char in name or "")


def _vftable_label(col, vftables=None):
    """``Derived``, ``Derived +0x8, vftable of Base2`` — whose vftable it is."""
    label = col.name
    if col.offset:
        label += " +{:#x}".format(col.offset)
    owner = col.get_owner_name(vftables)
    if owner != col.name:
        label += ", vftable of {}".format(owner)
    return label


def _vftable_facts(col, vtable):
    """``RVA 0x3148, lib, 2 slots, 1 pure, 3 ctors`` — the numbers of a row.

    The words are the ones of the chooser columns, so that a textual dump and
    the list can be read side by side.  A zero is not printed: it is the
    normal case and the reader can tell it from the absence of the word.
    """
    facts = []
    offset = rva(vtable)
    if offset is not None:
        facts.append("RVA {:#x}".format(offset))
    state = library_state(col)
    if state == "lib":
        facts.append("lib")
    elif state != "user":
        # not print nothing: the absence of the word would read as "user"
        facts.append("library state unknown")
    facts.append(plural(len(col.vfeas), "slot"))
    if col.pure_virtual_count:
        facts.append("{} pure".format(col.pure_virtual_count))
    if col.refeas:
        facts.append(plural(len(col.refeas), "ctor"))
    stopped = walk_stopped_short(vtable)
    if stopped:
        # the count above is short: say where the walk ended, or the reader
        # takes one slot for the whole vftable
        facts.append(stopped)
    unchecked = end_check_short(vtable)
    if unchecked:
        # the count above may be *long*: the walk could not tell where the
        # vftable ends, so the slots of the next structure may be in the list
        facts.append(unchecked)
    return ", ".join(facts)


def merge_ranges(ranges):
    """Sort ranges and merge the ones that touch: ``.rdata``+``.data`` is one."""
    merged = []
    for start, end in sorted(ranges):
        if merged and start <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    return [(start, end) for start, end in merged]


# --------------------------------------------------------------------------
# the wording of the individual facts
#
# The textual dump and the database comments (pci_annotate.py) describe the same
# structures.  Each field used to be worded in both modules, and the two copies
# drifted (an attribute that every entry carries was hidden in one and printed
# in the other, an undemanglable name was repeated in one).  Every field is
# worded here, once: a surface only decides which facts it shows and what label
# it puts in front of them.
# --------------------------------------------------------------------------
def plural_word(count, singular, plural=None):
    """``entry`` / ``entries`` — the word on its own."""
    return singular if count == 1 else (plural or singular + "s")


def plural(count, singular, plural=None):
    """``1 entry`` / ``3 entries``."""
    return "{} {}".format(count, plural_word(count, singular, plural))


def pmd_text(bcd):
    """``mdisp 8, pdisp -1, vdisp 0`` — where the base class subobject is."""
    return "mdisp {}, pdisp {}, vdisp {}".format(
        getattr(bcd, "mdisp", 0), getattr(bcd, "pdisp", 0), getattr(bcd, "vdisp", 0))


def contained_text(bcd):
    """``2 contained``, empty for the usual zero."""
    count = getattr(bcd, "nb_cbs", 0) or 0
    return "{} contained".format(count) if count else ""


def attributes_text(bcd):
    """``attributes AMBIGUOUS``, empty for the usual ``HASPCHD`` only.

    ``HASPCHD`` is set on every entry MSVC writes, so it is the one bit that is
    left out: only an unusual attribute is worth the space.
    """
    attributes = getattr(bcd, "attributes", 0) or 0
    extra = attributes & ~BCD_HASPCHD
    return "attributes " + flags_to_text(extra, BCD_FLAGS) if extra else ""


def signature_text(sig, expected):
    """``signature 0x1``, empty for the value MSVC writes."""
    return "" if sig == expected else "signature {:#x}".format(sig)


def cd_offset_text(col):
    """``cdOffset 0x20``, empty for the usual zero."""
    value = getattr(col, "cdOffset", 0) or 0
    return "cdOffset {:#x}".format(value) if value else ""


def self_text(col):
    """``self 0x...`` — only when the pointer does not point at the locator."""
    value = getattr(col, "selfea", ida_idaapi.BADADDR)
    if value in (ida_idaapi.BADADDR, getattr(col, "ea", None)):
        return ""
    return "self {:#x}".format(value)


def mangled_note(name, mangled):
    """`` (.?AVDog@@)`` — the mangled name, unless it says nothing new.

    With no demangler at hand the class name *is* the mangled name, and printing
    both would say the same thing twice.
    """
    if not mangled or mangled == name:
        return ""
    return " ({})".format(mangled)


def _chd_facts(chd):
    """``MULTINH, 3 entries, BCA 0x1400030c8`` — the fields of a CHD."""
    if getattr(chd, "problem", ""):
        # the descriptor was rejected: say why where the structure is described
        return "ignored, {}".format(chd.problem)
    parts = []
    sig = signature_text(chd.sig, 0)
    if sig:
        parts.append(sig)
    text = flags_to_text(chd.attribute, CHD_FLAGS)
    if text:
        parts.append(text)
    parts.append(plural(chd.nb_classes, "entry", "entries"))
    parts.append("BCA {:#x}".format(chd.bcaea))
    return ", ".join(parts)


def _bcd_facts(bcd, col=None):
    """``mdisp 8, pdisp -1, vdisp 0, TD 0x...`` — the fields of a BCD.

    The CHD of an entry is the CHD of the class that owns it, so it is only
    printed when the entry points somewhere else.
    """
    parts = [pmd_text(bcd), "TD {:#x}".format(bcd.tdea)]
    for text in (contained_text(bcd), attributes_text(bcd)):
        if text:
            parts.append(text)
    if col is not None and bcd.chdea != ida_idaapi.BADADDR and bcd.chdea != col.chdea:
        parts.append("CHD {:#x}".format(bcd.chdea))
    return ", ".join(parts)


def strip(name):
    """Return the bare class name of a demangled RTTI type descriptor.

    IDA demangles ``??_R0?AVFoo@@`` into ``class Foo `RTTI Type Descriptor'``.
    """
    if not name:
        return name
    s = name.strip()
    for suffix in (" `RTTI Type Descriptor'", "`RTTI Type Descriptor'",
                   " `RTTI Type Descriptor\""):
        if s.endswith(suffix):
            s = s[:-len(suffix)].strip()
            break
    for prefix in ("class ", "struct ", "union ", "enum "):
        if s.startswith(prefix):
            s = s[len(prefix):].strip()
            break
    return s


def base_names_from_types(class_name):
    """The base classes of ``class_name`` taken from the type information.

    A database with a PDB has the classes as types, and a class type carries its
    base classes, so the hierarchy of a class is still known even when the RTTI
    structures in the binary are damaged or missing.  Returns the bare names, in
    the order of their subobject offsets; an empty list when there is no such
    type, or when it has no base class.
    """
    if not class_name:
        return []
    try:
        tif = ida_compat.get_named_tinfo(class_name)
    except Exception:
        return []
    if tif is None:
        return []
    try:
        names = [name for _, name in ida_compat.base_class_names(tif)]
    except Exception:
        return []
    # the demangled name of a base class type may still carry "class "
    return [strip(name) for name in names if name]


#: what MSVC puts in front of the mangled name of a vftable symbol
VFTABLE_SYMBOL = "??_7"


def class_name_from_vftable_symbol(symbol):
    """The class whose vftable ``symbol`` names, or ``None``.

    Two spellings name a vftable: the mangled ``??_7Dog@@6B@`` (the symbol a
    PDB gives the address) and the demangled ``const Dog::vftable`` (what IDA
    shows once the name is demangled).  A symbol that is not a vftable name,
    or one this parser cannot read (a template name that only a real demangler
    can split), is not guessed at.
    """
    if not symbol:
        return None

    def from_demangled(text):
        text = (text or "").strip()
        for prefix in ("const ", "struct ", "class "):
            if text.startswith(prefix):
                text = text[len(prefix):]
                break
        if text.endswith("::vftable"):
            return text[:-len("::vftable")] or None
        return None

    # already demangled (IDA shows the demangled name when the demangler is on)
    name = from_demangled(symbol)
    if name:
        return name
    if not symbol.startswith(VFTABLE_SYMBOL):
        return None

    # let IDA demangle it: template and nested names need a real demangler
    try:
        name = from_demangled(ida_name.demangle_name(symbol, 0))
    except Exception:
        name = None
    if name:
        return name

    # the mangled form: "??_7" + "@"-separated reversed components + "@@6B@"
    body = symbol[len(VFTABLE_SYMBOL):]
    marker = body.find("@@")
    if marker <= 0 or not body[marker + 2:].startswith("6"):
        return None
    parts = [part for part in body[:marker].split("@") if part]
    if not parts or any(part.startswith("?") for part in parts):
        # a name only a demangler can read (templates, operator names...)
        return None
    parts.reverse()
    return "::".join(parts)


#: how every surface names the hierarchy taken from the type information
FROM_TYPES_LABEL = "hierarchy from types"

#: the label of the dump line that says how many base class array entries could
#: not become a base class, and why
SKIPPED_LABEL = "skipped"

#: the one wording of "there is no RTTI here, a symbol named the class": a
#: reader who has seen it in the dump finds it in the text report too, and the
#: documentation quotes it
NO_RTTI_LABEL = "no RTTI"


def no_rtti_text(symbol=None):
    """The sentence for a vftable that no RTTI describes, with ``symbol``.

    One sentence for the one fact: the dump prints it on the line of the
    vftable, the Method Classifier as the item that explains why its RTTI
    folder is empty.  The words themselves are only written here.
    """
    return "{}: the class is named by a symbol only{}".format(
        NO_RTTI_LABEL, " ({})".format(symbol) if symbol else "")


def note_base_classes_from_types(name, bases, instead=False):
    """The one note that says the base classes came from the types.

    ``instead`` is for a class the binary *describes* but with a hierarchy that
    cannot be read: there the types replace something.  A vftable that only a
    symbol names has no binary hierarchy at all, so nothing is replaced.
    Returns ``''`` when the types know no base class.
    """
    bases = base_names_once(bases)
    if not bases:
        return ""
    return ("[PyClassInformer] Note: the base classes of {} are taken from the type "
            "information{}: {} -> {}.").format(
                name, " instead" if instead else "", name, " -> ".join(bases))


#: the three ways an entry of a base class array is dropped, with the phrase
#: every surface uses for it.  The keys are the JSON's, so a report, the dump
#: and the code cannot drift apart.
BCA_SKIP_REASONS = (
    ("invalid", "invalid pointer"),
    ("unmapped_type_descriptor", "unmapped type descriptor"),
    ("nameless_type_descriptor", "type descriptor names no class"),
)


def skipped_base_classes(col):
    """The base class array entries of ``col`` that were dropped, by reason.

    A damaged array can hold pointers that name no descriptor, descriptors
    whose type descriptor is not mapped, and type descriptors that name no
    class.  None of them can become a base class, so the parser drops them --
    and a row that quietly listed fewer base classes than its descriptor claims
    would look like a class with a smaller hierarchy.  Every surface reads the
    counts from here: the JSON as a dict, the dump and the CSV as one phrase.
    """
    counts = getattr(col, "bca_skipped", None) or {}
    return {key: counts.get(key, 0) for key, _ in BCA_SKIP_REASONS}


def bca_skipped_text(col):
    """``1 entry (invalid pointer)``, empty when nothing was dropped.

    The word "skipped" is added by whoever prints it (the dump prefixes the
    line, the CSV column is called ``BCA Skipped``), so the value itself is the
    count and the reasons.
    """
    counts = skipped_base_classes(col)
    parts = [(counts[key], phrase) for key, phrase in BCA_SKIP_REASONS
             if counts[key]]
    if not parts:
        return ""
    # one reason needs no second number: "5 entries (invalid pointer)"
    reasons = ", ".join(phrase if len(parts) == 1 else "{} {}".format(count, phrase)
                        for count, phrase in parts)
    return "{} ({})".format(
        plural(sum(counts.values()), "entry", "entries"), reasons)


def scanned_ranges(u=None):
    """The ranges the last parse looked at, merged: ``[(start, end)]``.

    The report says where it looked, so it must not list a segment it never
    read: the default search area is ``.rdata`` only, while ``utils.valid_ranges``
    (which answers "is this address inside the database") covers every data
    segment.  ``run()`` records the area it searched; the list is empty when no
    run recorded one (``parse()`` is its inner loop -- called on its own it
    records nothing, and a report of such a result says so by listing nothing).
    """
    if u is None:
        u = pci_utils.utils.get()
    ranges = getattr(u, "scanned_ranges", None)
    if ranges is None:
        return []
    return merge_ranges(ranges)


def walk_stopped_text(vtable, u=None):
    """The Method Classifier item of a method walk that stopped too early.

    ``"method walk stopped at 0x… (the slot holds 0x…, which IDA has not made
    code)"``, or ``""`` when the walk reached the end of the vftable.  The dump
    says the short ``walk stopped at 0x…`` (its first line is a list of numbers)
    and the message channel says the whole sentence; this is the wording of the
    tree, where a user can read the reason next to the short list.
    """
    stopped = walk_stopped(vtable, u)
    if stopped is None:
        return ""
    if stopped.get("reason") == "limit":
        return ("method list cut at {} (the vftable has more)".format(
            plural(stopped["max_entries"], "slot")))
    return ("method walk stopped at {:#x} (the slot holds {:#x}, which IDA has "
            "not made code)".format(stopped["slot"], stopped["value"]))


def walk_stopped(vtable, u=None):
    """Where the method walk of ``vtable`` stopped too early, else ``None``.

    ``{"slot", "value", "reason", "max_entries"}`` (a copy) when the methods
    after that slot were not reported: the list is then short, and a short list
    must not look like the whole vftable.  ``reason`` is ``no_code`` (the slot
    holds an address inside the code segment that IDA has not made code) or
    ``limit`` (the walk hit ``max_entries``, which is then in the dict).
    """
    if u is None:
        u = pci_utils.utils.get()
    stopped = (getattr(u, "truncated_slots", None) or {}).get(vtable)
    return dict(stopped) if stopped is not None else None


def walk_stopped_short(vtable, u=None):
    """The words of the dump's row: ``walk stopped at 0x...`` or ``""``.

    A capped list is not a stop at an address that cannot be a method: it is a
    list cut at the limit, so it says that instead.
    """
    stopped = walk_stopped(vtable, u)
    if stopped is None:
        return ""
    if stopped.get("reason") == "limit":
        return "cut at {}".format(plural(stopped["max_entries"], "slot"))
    return "walk stopped at {:#x}".format(stopped["slot"])


#: what a failed end check means, in one line (the summary prints it, the note
#: of the run says the same thing with the address and the exception)
STRUCTURE_CHECK_FAILED_TEXT = ("a method list may include slots that belong to "
                               "the next structure")


def _end_check_text(u=None):
    """``"ok"``, or how many vftables whose end could not be checked, and why."""
    if u is None:
        u = pci_utils.utils.get()
    records = unchecked_ends(u)
    if not records and not getattr(u, "structure_check_failed", False):
        return "ok"
    # the flag can be true with no record (a record is per vftable, the flag is
    # per run): say that rather than "0 vftables"
    count = len(records)
    if not count:
        return "failed (" + STRUCTURE_CHECK_FAILED_TEXT + ")"
    return "failed ({} could not be checked: {})".format(
        plural(count, "vftable"), STRUCTURE_CHECK_FAILED_TEXT)


def _skipped_symbols_text(u=None):
    """``"0"`` or ``"2 (1 with no readable virtual method, 1 whose build raised)"``.

    The summary counts what the run dropped, with the reasons: the notes name
    each one, and a summary that says ``0`` is a run that dropped nothing.
    """
    dropped = symbol_vftables_skipped(u)
    if not dropped:
        return "0"
    reasons = {"no_readable_method": 0, "read_failed": 0}
    for item in dropped:
        reason = item.get("reason")
        if reason in reasons:
            reasons[reason] += 1
    parts = []
    if reasons["no_readable_method"]:
        parts.append("{} with no readable virtual method".format(
            reasons["no_readable_method"]))
    if reasons["read_failed"]:
        parts.append("{} whose build raised".format(reasons["read_failed"]))
    return "{} ({})".format(len(dropped), ", ".join(parts) or "no reason recorded")


def unchecked_ends(u=None):
    """``[{"vftable", "slot", "error"}]``: the ends the check could not read.

    One entry per vftable whose end-of-vftable check against the structure types
    raised: that vftable's method list may include slots that belong to the next
    structure, so the row itself has to be able to say it.  Empty when every end
    was checked (or when nothing was walked).
    """
    if u is None:
        u = pci_utils.utils.get()
    records = getattr(u, "unchecked_ends", None) or {}
    out = []
    for vtable in sorted(records):
        record = records[vtable] or {}
        out.append({"vftable": vtable, "slot": record.get("slot"),
                    "error": record.get("error") or ""})
    return out


def end_check_unchecked(vtable, u=None):
    """``{"slot", "error"}`` of ``vtable``, or ``None`` when its end was checked.

    A copy: the record of the run belongs to the run, not to the caller.
    """
    if u is None:
        u = pci_utils.utils.get()
    record = (getattr(u, "unchecked_ends", None) or {}).get(vtable)
    if record is None:
        return None
    return {"slot": record.get("slot"), "error": record.get("error") or ""}


def end_check_text(vtable, u=None):
    """The Method Classifier item of a vftable whose end was not checked.

    ``"the end of this vftable was not checked (0x…: ValueError: …): the method
    list may include slots that belong to the next structure"``, or ``""`` when
    the end was checked.  The dump says the short ``end check failed at 0x…``
    (its vftable line is a line of numbers) and the note of the run says the
    whole sentence once.
    """
    record = end_check_unchecked(vtable, u)
    if record is None:
        return ""
    slot = record.get("slot")
    where = "{:#x}".format(slot) if slot else "an unknown slot"
    return ("the end of this vftable was not checked at {} ({}): the method list "
            "may include slots that belong to the next structure"
            .format(where, record.get("error") or "no exception recorded"))


def end_check_short(vtable, u=None):
    """The words of the dump's vftable line: ``end check failed at 0x...`` or ``""``."""
    record = end_check_unchecked(vtable, u)
    if record is None:
        return ""
    slot = record.get("slot")
    return ("end check failed at {:#x}".format(slot) if slot
            else "end check failed")


def method_list_counts(result=None, u=None):
    """``{"no_code": n, "limit": n}``: the vftables whose method list is short.

    Counted over the records of the run (``utils.truncated_slots``), and -- when
    ``result`` is given -- only over the vftables it lists, so a count never
    names a row the report does not have.  The summary prints both numbers: a
    report that lists a cut list has to say how many it cut.
    """
    if u is None:
        u = pci_utils.utils.get()
    records = getattr(u, "truncated_slots", None) or {}
    counts = {"no_code": 0, "limit": 0}
    for vtable, record in records.items():
        if result is not None and vtable not in result:
            continue
        reason = record.get("reason") if record else None
        if reason in counts:
            counts[reason] += 1
    return counts


def symbol_vftables_skipped(u=None):
    """``[{"ea", "class", "symbol", "reason", "error"}]`` of the last run.

    A vftable that only a symbol names is reported when its slots point to code.
    One with no readable virtual method, or one that raised while it was built,
    is dropped; the message channel names it, and this list puts the same names
    (with the address and the symbol) into the report, so that a reader of a
    file can look them up.  ``reason`` is ``"no_readable_method"`` or
    ``"read_failed"`` (then ``error`` says what raised).
    """
    if u is None:
        u = pci_utils.utils.get()
    return [dict(item) for item in (getattr(u, "symbol_vftables_skipped", None) or ())]


def library_state(col):
    """``lib``, ``user`` or ``unknown``: the one wording of the library state.

    ``unknown`` is not ``user``: ``lib_classes_checker.set_libflag`` fills the
    flag, and a run in which that did not happen (the plugin warns when it
    fails) knows nothing about any class -- it does not know that all of them
    are user classes.  Every surface prints this string, so none of them can
    silently read "user" for a class that was never classified.
    """
    flag = getattr(col, "libflag", None)
    if flag == getattr(col, "LIBLIB", 1):
        return "lib"
    if flag == getattr(col, "LIBNOTLIB", 2):
        return "user"
    return "unknown"


def has_rtti(col):
    """Does ``col`` describe RTTI structures (a locator, a type descriptor)?

    One question, one answer: the report, the tree and the comments all ask it
    instead of comparing a structure address with ``BADADDR`` themselves, so a
    new kind of row (a vftable that only a symbol names, today) only has to
    answer it once.  A row that says nothing falls back to "it has a locator".
    """
    answer = getattr(col, "has_rtti", None)
    if answer is not None:
        return bool(answer)
    return getattr(col, "ea", ida_idaapi.BADADDR) != ida_idaapi.BADADDR


def base_names_once(names):
    """``names`` with no empty name and no repeat, in the order they came.

    A class type can hold one base name twice -- a flattened or a hand-written
    structure, two subobjects of one base -- and ``base_class_names()`` answers
    the names of the members, so the repeat is real at that level.  Every
    surface that *shows* the names shows them once: the note, the dump and the
    vftable comment (through :func:`hierarchy_from_types`), the JSON's
    ``hierarchy_from_types`` and the tree's rows.  The port file had dropped the
    repeat since the names it composed were matched against a vftable, so the
    report of one run said ``Dog -> Animal -> Animal -> Beast`` about a class the
    file called ``Dog -> Animal -> Beast`` -- one fact, two answers (round 271).
    ``col.type_bases`` is the record of the type and keeps what the type holds.
    """
    kept = []
    for name in names or ():
        if name and name not in kept:
            kept.append(name)
    return kept


def type_base_names(col):
    """The base class names of ``col`` taken from the types, once each."""
    return base_names_once(getattr(col, "type_bases", ()) or ())


def hierarchy_from_types(col):
    """``Dog -> Animal``: the base classes the types know, or ``''``.

    One function for the one fact: the dump, the vftable comment and the
    comment of a rejected hierarchy descriptor all print this string, so they
    cannot drift apart.
    """
    bases = type_base_names(col)
    if not bases:
        return ""
    name = getattr(col, "name", "") or ""
    return "{} -> {}".format(name, " -> ".join(bases))


def looks_like_vftable_symbol(symbol):
    """Is ``symbol`` meant to name a vftable, readable or not?

    ``class_name_from_vftable_symbol`` answers ``None`` both for a name that is
    not a vftable name at all (``sub_140001000``) and for one that is but that
    this parser cannot read.  The two are told apart here, so that a vftable
    symbol the parser had to skip can be reported instead of being dropped
    quietly (a name only a demangler can split, for example).
    """
    if not symbol:
        return False
    text = symbol.strip()
    if text.startswith(VFTABLE_SYMBOL):
        return True
    for prefix in ("const ", "struct ", "class "):
        if text.startswith(prefix):
            text = text[len(prefix):]
            break
    return len(text) > len("::vftable") and text.endswith("::vftable")


def symbol_vftables():
    """Every vftable symbol of the database, read in one pass.

    A database with a PDB has the vftable symbols of the binary, so the class
    of a vftable can be named even when the binary carries no RTTI at all
    (compiled without it) or when the RTTI structures of a class were damaged.

    Returns ``(named, unreadable)``: ``named`` is ``[(ea, class name, symbol)]``
    sorted by address, ``unreadable`` the sorted symbols that look like vftable
    names but that this parser cannot read -- read once, so that a database with
    hundreds of thousands of names is not walked twice.
    """
    found = {}
    unreadable = set()
    try:
        names = list(idautils.Names())
    except Exception:
        names = []
    for ea, symbol in names:
        name = class_name_from_vftable_symbol(symbol)
        if name:
            found[ea] = (ea, name, symbol)
        elif looks_like_vftable_symbol(symbol):
            unreadable.add(symbol)
    return [found[ea] for ea in sorted(found)], sorted(unreadable)


def iter_vftable_symbols():
    """``[(vftable ea, class name, symbol)]`` of every vftable symbol there is."""
    return symbol_vftables()[0]


def in_ranges(ea, ranges):
    """Is ``ea`` inside one of the ``(start, end)`` ranges (half open)?"""
    if not ranges:
        return True
    try:
        return any(start <= ea < end for start, end in ranges)
    except Exception:
        return False


def find_symbol_vftables(ranges=None):
    """``[(vftable ea, class name)]`` of the vftables that a symbol names.

    Only the named addresses inside ``ranges`` are looked at; the result is
    sorted so that two runs give the same list.
    """
    return [(ea, name) for ea, name, _symbol in iter_vftable_symbols()
            if in_ranges(ea, ranges)]


def demangle_rtti_name(mangled):
    """Demangle the content of an MSVC RTTITypeDescriptor.

    The name stored in the type descriptor is the "type" mangling of the class
    (``.?AVFoo@@``).  IDA can demangle it as a type descriptor symbol
    (``??_R0?AVFoo@@``).  Returns None when the string does not look like a
    MSVC type name at all.
    """
    if not mangled:
        return None

    candidates = []
    if mangled.startswith("."):
        # .?AVFoo@@  ->  ??_R0?AVFoo@@
        candidates.append("??_R0" + mangled[1:])
    candidates.append(mangled)

    for candidate in candidates:
        try:
            demangled = ida_name.demangle_name(candidate, 0)
        except Exception:
            demangled = None
        if demangled:
            return demangled

    # IDA refused to demangle the name (unusual template arguments, unknown
    # compiler version...).  Accept well formed MSVC type names anyway so that
    # the class is not silently dropped.
    if mangled.startswith(".?A"):
        return mangled
    return None


def fallback_type_name(mangled):
    """Best effort class name from a raw MSVC type mangling (``.?AVFoo@Bar@@``)."""
    if not mangled:
        return mangled
    s = mangled
    if s.startswith("."):
        s = s[1:]
    # ?AV = class, ?AU = struct, ?AT = union, ?AW = enum
    if s.startswith("?A") and len(s) > 3:
        s = s[3:]
    if s.endswith("@@"):
        s = s[:-2]
    elif s.endswith("@"):
        s = s[:-1]
    if not s:
        return mangled
    parts = [p for p in s.split("@") if p]
    if parts and parts[0].startswith("?$"):
        # templates cannot be reconstructed reliably here
        return mangled
    parts.reverse()
    return "::".join(parts)


def func_name(ea):
    """Reliable function name for an address."""
    name = None
    try:
        name = ida_funcs.get_func_name(ea)
    except Exception:
        name = None
    if not name:
        try:
            name = ida_name.get_short_name(ea)
        except Exception:
            name = None
    return name


def is_pure_virtual(ea):
    """Return True when the address is one of the CRT's pure call stubs."""
    name = func_name(ea)
    if not name:
        return False
    lowered = name.lower()
    return any(sym in lowered for sym in PURE_VIRTUAL_SYMBOLS)


def signed32(value):
    return u.to_signed32(value)


#: type descriptor cache: ea -> RTTITypeDescriptor.  A type descriptor is
#: shared by every vftable and every base class entry of its class.
_TD_CACHE = {}


# --------------------------------------------------------------------------
# RTTI structures
# --------------------------------------------------------------------------
class RTTIStruc(object):
    """Base class of the RTTI structures.

    The layout (member offsets and size) is computed in Python and is
    therefore always available; applying the layout to the database is a best
    effort step.
    """

    name = None
    tid = ida_idaapi.BADADDR
    size = 0
    offsets = {}
    info = None
    _registered_key = None

    @classmethod
    def get_members(cls):
        raise NotImplementedError

    @classmethod
    def ensure_registered(cls, force=False):
        try:
            key = (ida_nalt.get_input_file_path(), u.x64)
        except Exception:
            key = None
        if (not force and cls.info is not None
                and cls._registered_key is not None
                and cls._registered_key == key):
            return cls.info

        try:
            info = ida_compat.create_struct(cls.name, cls.get_members(), u.x64)
        except Exception as e:
            # Parsing does not depend on the database layout, so fall back to
            # a "layout only" definition and keep going.
            print("[PyClassInformer] Warning: could not create %s (%s)." % (cls.name, e))
            offsets, size = ida_compat.compute_layout(cls.get_members(), u.x64)
            info = ida_compat.StructInfo(cls.name, size, offsets)

        cls.info = info
        cls.tid = info.tid
        cls.size = info.size
        cls.offsets = info.offsets
        cls._registered_key = key if info.applied else None
        return info

    @classmethod
    def moff(cls, member):
        return cls.offsets.get(member, -1)


class RTTITypeDescriptor(RTTIStruc):

    name = TD_NAME

    @classmethod
    def get_members(cls):
        return TD_MEMBERS

    def __init__(self, ea):
        self.class_name = None
        self.demangled = None
        self.mangled = None
        self.ea = ea
        # the name follows the fixed part of the structure
        self.size = type(self).size

        name_off = type(self).moff("name")
        if name_off < 0:
            return

        data = u.get_strlit(ea + name_off)
        if data is None:
            # not a real type descriptor
            return

        # ``errors="replace"`` means the bytes cannot make this fail -- only a
        # bad encoding *name* would, and the name is a literal -- so there is no
        # handler here for a class whose name is not UTF-8 (round 169: the one
        # that stood here could not be entered, and the coverage walk said so)
        mangled = data.decode("utf-8", "replace")
        # the empty check that stood here could not run: get_strlit() answers
        # None where a string is empty, so mangled is never "" -- a name that
        # decodes and does not demangle is the check below (round 222)
        demangled = demangle_rtti_name(mangled)
        if not demangled:
            return

        self.mangled = mangled
        self.demangled = demangled
        self.class_name = strip(demangled)
        if self.class_name == demangled:
            # demangling failed, reconstruct a readable name from the mangling
            fallback = fallback_type_name(mangled)
            if fallback:
                self.class_name = fallback

        self.size = type(self).size + len(data) + 1  # + NULL byte

        # apply the structure to the bytes (cosmetic)
        ida_compat.apply_struct(ea, self.size, type(self).info)


def get_type_descriptor(ea):
    """Return (and cache) the type descriptor at ``ea``."""
    td = _TD_CACHE.get(ea)
    if td is None:
        td = RTTITypeDescriptor(ea)
        _TD_CACHE[ea] = td
    return td


class RTTIClassHierarchyDescriptor(RTTIStruc):

    name = CHD_NAME

    CHD_MULTINH = CHD_MULTINH
    CHD_VIRTINH = CHD_VIRTINH
    CHD_AMBIGUOUS = CHD_AMBIGUOUS

    @classmethod
    def get_members(cls):
        return CHD_MEMBERS

    def __init__(self, ea):
        self.ea = ea
        self.sig = 0
        self.attribute = 0
        self.bcaea = ida_idaapi.BADADDR
        self.nb_classes = 0
        self.flags = ""
        self.flag_names = ""
        self.bca = None
        #: why the hierarchy of this descriptor was ignored, "" when it is fine
        self.problem = ""

        cls = type(self)
        try:
            self.sig = ida_bytes.get_32bit(ea + cls.moff("signature"))
            self.attribute = ida_bytes.get_32bit(ea + cls.moff("attribute"))
            self.nb_classes = ida_bytes.get_32bit(ea + cls.moff("numBaseClasses"))
            self.bcaea = ida_bytes.get_32bit(ea + cls.moff("pBaseClassArray")) + u.x64_imagebase()
        except Exception as e:
            # The bytes are not there: say that, instead of leaving ``problem``
            # empty and letting the caller report "unknown reason" (round 159).
            # The pre-set fields above already say "not there" to every check.
            self.problem = "could not be read ({}: {})".format(type(e).__name__, e)
            return

        self.flags = flags_to_short(self.attribute, CHD_FLAGS)
        self.flag_names = flags_to_names(self.attribute, CHD_FLAGS)

        # sanity checks: CHD::signature is always 0, and a hierarchy with no
        # base class makes no sense.  A rejected descriptor keeps the reason and
        # forgets the count: it is not a number the user should read anywhere.
        if self.sig != 0:
            self.problem = "signature {:#x}".format(self.sig)
        elif not (1 <= self.nb_classes <= MAX_BASE_CLASSES):
            self.problem = plural(self.nb_classes, "entry", "entries")
        elif not u.valid_ptr(self.bcaea):
            self.problem = "base class array {:#x} is not mapped".format(self.bcaea)
        if self.problem:
            self.nb_classes = 0
            return

        ida_compat.apply_struct(ea, cls.size, cls.info)
        self.bca = RTTIBaseClassArray(self.bcaea, self.nb_classes)


class RTTIBaseClassDescriptor(RTTIStruc):

    name = BCD_NAME

    BCD_NOTVISIBLE = BCD_NOTVISIBLE
    BCD_AMBIGUOUS = BCD_AMBIGUOUS
    BCD_PRIVORPROTBASE = BCD_PRIVORPROTBASE
    BCD_PRIVORPROTINCOMPOBJ = BCD_PRIVORPROTINCOMPOBJ
    BCD_VBOFCONTOBJ = BCD_VBOFCONTOBJ
    BCD_NONPOLYMORPHIC = BCD_NONPOLYMORPHIC
    BCD_HASPCHD = BCD_HASPCHD

    @classmethod
    def get_members(cls):
        return BCD_MEMBERS

    def __init__(self, ea):
        self.ea = ea
        self.tdea = ida_idaapi.BADADDR
        self.nb_cbs = 0
        self.mdisp = 0
        self.pdisp = 0
        self.vdisp = 0
        self.attributes = 0
        self.chdea = ida_idaapi.BADADDR
        self.name = None
        self.depth = 0
        self.index = -1
        self.td = None
        self.flag_names = ""

        cls = type(self)
        try:
            self.tdea = ida_bytes.get_32bit(ea + cls.moff("pTypeDescriptor")) + u.x64_imagebase()
            self.nb_cbs = ida_bytes.get_32bit(ea + cls.moff("numContainerBases"))
            self.mdisp = signed32(ida_bytes.get_32bit(ea + cls.moff("mdisp")))
            self.pdisp = signed32(ida_bytes.get_32bit(ea + cls.moff("pdisp")))
            self.vdisp = signed32(ida_bytes.get_32bit(ea + cls.moff("vdisp")))
            self.attributes = ida_bytes.get_32bit(ea + cls.moff("attributes"))
            chdea = ida_bytes.get_32bit(ea + cls.moff("pClassDescriptor")) + u.x64_imagebase()
            self.chdea = chdea if u.valid_ptr(chdea) else ida_idaapi.BADADDR
        except Exception:
            return

        self.flag_names = flags_to_names(self.attributes, BCD_FLAGS)
        ida_compat.apply_struct(ea, cls.size, cls.info)

    @property
    def pmd(self):
        return "({},{},{})".format(self.mdisp, self.pdisp, self.vdisp)


class RTTIBaseClassArray(RTTIStruc):

    name = BCA_NAME

    @classmethod
    def get_members(cls):
        return BCA_MEMBERS

    def __init__(self, ea, nb_classes):
        self.ea = ea
        # the size depends on the number of base classes of the hierarchy
        self.size = 4 * nb_classes
        self.bases = []
        self.paths = {}
        self.depth = 0

        ida_compat.apply_struct(ea, self.size, type(self).info)

    # Sometimes, mdisp value is not included in COLs' offsets.
    # In that case, use either one of the following:
    #   - in the middle of the BCD's mdisp of a path (for MI with multiple vftables)
    #   - least COL's offset (for other cases such as SI and MI with a single vftable)
    def fix_offset(self, col_offs, curr_path, curr_off):
        # for MI with multiple vftables
        if len(col_offs) > 1:
            if curr_path and curr_path[-1].mdisp in col_offs:
                return curr_path[-1].mdisp
            return curr_off
        # for other cases such as SI and MI with a single vftable
        return sorted(col_offs)[0] if col_offs else curr_off

    def virtual_bases(self, col):
        """The entries of the base class array that are virtual bases, in order."""
        bca = getattr(getattr(col, "chd", None), "bca", None)
        return [entry for entry in (getattr(bca, "bases", None) or [])
                if getattr(entry, "pdisp", -1) >= 0]

    def vi_index(self, col, entry):
        """The place of ``entry`` among the virtual bases of the array, or None."""
        for index, known in enumerate(self.virtual_bases(col)):
            # a path holds the entries of this array, so the instance is enough;
            # the address is compared too for a path built from another array
            if known is entry:
                return index
            address = getattr(entry, "ea", None)
            if address is not None and address == getattr(known, "ea", None):
                return index
        return None

    def vi_hop(self, col, path):
        """``(n, k)``: the *deepest* virtual base of ``path`` is the n-th of the ``k``.

        MSVC lays the virtual bases out at the end of the object, in the order
        the base class array lists them, and each of them carries ``pdisp >= 0``
        in that array -- one hop per virtual base.

        The *last* entry of the path was taken until round 276, which is the
        virtual base itself only while it is a leaf.  ``V2 : P`` inside
        ``D : virtual V1, virtual V2`` ends at ``P`` -- a plain entry, whose
        ``mdisp`` is ``V2``'s offset -- and the subobject that reaches the
        vbtable is ``V2``, the deepest hop of the path.

        A path can cross more than one hop (``vi_hop_positions()``); this answers
        for the deepest, which is the one the path ends in.
        """
        hops = self.virtual_bases(col)
        target = None
        for entry in path:
            if getattr(entry, "pdisp", -1) >= 0:
                target = entry
        index = self.vi_index(col, target) if target is not None else None
        return (index if index is not None else 0), len(hops)

    def vi_hop_positions(self, col, path):
        """``[(n, position)]``: every virtual base of the array the path crosses.

        ``n`` is the place of the hop among the virtual bases of the array, which
        is what ``vi_offsets()`` answers for, and ``position`` its place in the
        path.  One path can cross two hops: ``V2 : virtual W`` inside
        ``D : virtual V2`` lists ``[D, V2, W]``, and the vftables of both ``V2``
        -- the subobject the path enters -- and ``W`` -- the subobject it ends in
        -- are on it.  Round 279: only the deepest hop was asked, so ``V2``'s row
        kept no path at all, was filed under the class and the parser warned that
        it was dispatching paths it could not place.
        """
        answer = []
        for position, entry in enumerate(path):
            if getattr(entry, "pdisp", -1) < 0:
                continue
            index = self.vi_index(col, entry)
            if index is not None:
                answer.append((index, position))
        return answer

    def hop_contents(self, col, entry):
        """The entries of the array under ``entry``: the next ``nb_cbs`` ones.

        The base class array is depth first, so the bases of an entry follow it.
        """
        bca = getattr(getattr(col, "chd", None), "bca", None)
        bases = list(getattr(bca, "bases", None) or [])
        for position, known in enumerate(bases):
            if known is entry:
                return bases[position + 1:
                              position + 1 + (getattr(entry, "nb_cbs", 0) or 0)]
        return []

    def vi_starts_with_a_base_of_its_own(self, col, entry):
        """Whether a plain base of the hop starts the hop's own subobject.

        ``V2 : A, B`` in ``D : virtual V2``: ``A`` sits where ``V2``'s subobject
        starts and states that offset itself, so the vftable there is ``A``'s and
        only the paths that end in ``A`` are its (round 277).  A hop with no
        plain base under it starts with itself -- its own vftable, or nothing at
        all -- and then the vftables of the bases inside it are all on the paths
        that cross it (rounds 276, 279).
        """
        return any(getattr(below, "pdisp", -1) < 0
                   for below in self.hop_contents(col, entry))

    def vi_offsets(self, col, col_offs):
        """The offset of each virtual base's own vftable, in the array's order.

        A virtual base's entry never states where its subobject sits -- ``mdisp``
        stays 0 and the displacement lives in the vbtable -- so the array has to
        be read for it:

        * a base *inside* the virtual base does state its offset, and it is a
          vftable of this class (``V2 : A, B`` lists ``A`` at ``+0x18`` and ``B``
          at ``+0x20``), so an entry with ``pdisp`` -1 and a ``mdisp`` that is one
          of the vftable offsets places the vftable of that inner subobject;
        * the virtual base's own vftable is the smallest one of the vftables
          under it (``V2``'s is ``A``'s, because a class's first base starts where
          the class does), and when nothing under it has a vftable it is the
          smallest vftable offset that no entry has claimed yet -- every vftable
          but offset 0, which is the class's own (a class that declares no
          virtual method of its own has none there, and then all of them are
          candidates, round 280).

        The answer is a list with one offset (or ``None``) per hop, in the order
        the array lists the hops, because MSVC lays the virtual bases out at the
        end of the object in that order.  Round 277: a virtual base with two
        vftables of its own took the vftable of the next virtual base, because
        the rule counted one vftable per hop.
        """
        bca = getattr(getattr(col, "chd", None), "bca", None)
        bases = list(getattr(bca, "bases", None) or [])
        offsets = sorted(col_offs)
        #: the vftables an entry of the array states the offset of
        claimed = set()
        for entry in bases:
            if getattr(entry, "pdisp", -1) < 0:
                mdisp = getattr(entry, "mdisp", 0)
                if mdisp in offsets and mdisp > 0:
                    claimed.add(mdisp)
        answer = []
        for entry in bases:
            if getattr(entry, "pdisp", -1) < 0:
                continue
            #: the entries under this hop are the next ``nb_cbs`` of the array,
            #: which is depth first
            below = self.hop_contents(col, entry)
            inner = [getattr(item, "mdisp", 0) for item in below
                     if getattr(item, "pdisp", -1) < 0]
            if inner:
                #: the subobject starts where its first base does, and the hop's
                #: own vftable is the vftable *there* -- which the subobject need
                #: not have: a base with no virtual method of its own sits at the
                #: start and declares no vftable, so the hop has none and the
                #: vftables inside it belong to the bases that declare them
                #: (``V2 : A, B`` with ``A`` empty, round 278)
                start = min(inner)
                spot = start if start in offsets and start > 0 else None
            else:
                #: a hop whose subobject the array does not describe at all (a
                #: class with nothing under its virtual base): the first vftable
                #: no entry has claimed, in the order the class lays them out
                spot = next((offset for offset in offsets
                             if offset and offset not in claimed), None)
            answer.append(spot)
            if spot is not None:
                claimed.add(spot)
        return answer

    def is_path_added(self, curr_path, offset, paths):
        """Whether this path is new at ``offset``, and so has to be added.

        ``paths`` holds the paths this vftable has so far.  The names are
        compared, not the instances: the same base class has a different
        descriptor in the array of each vftable, and a damaged array can list
        one base class twice.
        """
        # if the offset has negative value, the path will not be added
        if offset < 0:
            return False
        for known in paths.get(offset, []):
            if [x.name for x in known] == [x.name for x in curr_path]:
                return False
        return True

    # calc final offset mainly for VI
    def fix_offset_final(self, col_offs, curr_path, curr_off, col):
        """The COL offset this path belongs to, or -1 when no vftable owns it.

        A virtual base is reached through the vbtable of the object, so its entry
        of the base class array carries ``pdisp >= 0`` and no offset of its own
        (``mdisp`` stays 0 even when the subobject sits at +0x10).  Two vftables
        show such a path: the class's own, whose hierarchy holds every virtual
        base of the object, and the vftable of that base subobject.  The array
        says which one is which, so the order the vftables are scanned in cannot
        change the answer.

        The virtual base of a path is the *deepest* entry with a hop, not the
        last one: ``V2 : P`` inside ``D : virtual V1, virtual V2`` ends at ``P``,
        and the subobject that owns the vftable at ``+0x18`` is ``V2`` (round
        276).
        """
        # get first VI class
        found = False
        for bcd in curr_path:
            if bcd.pdisp >= 0:
                found = True
                break

        # for SI and MI
        if len(col_offs) <= 1:
            # one vftable holds every base class of the class -- as long as the
            # vftable is the class's own, at offset 0.  A class whose first base
            # has no vftable of its own has its only vftable at that base's
            # offset instead, and then a path belongs to it only if it sits
            # there: the empty base before it is in none (round 278)
            spot = sorted(col_offs)[0] if col_offs else 0
            if not spot or any(getattr(bcd, "mdisp", 0) == spot for bcd in curr_path):
                return curr_off
            #: the only vftable can be a *virtual base's*: a class that declares
            #: no virtual method of its own has no vftable at 0, so the one its
            #: virtual base's subobject starts with is the only one it has -- and
            #: no entry of the array states that offset, a virtual base's entry
            #: never does (``struct V { virtual void v(); }; struct D : virtual V
            #: { };`` has one vftable, at +0x8, and it is V's, round 280)
            if found:
                spots = self.vi_offsets(col, col_offs)
                for index, position in self.vi_hop_positions(col, curr_path):
                    if index < len(spots) and spots[index] == spot:
                        return curr_off
            return -1
        #: the vftable at 0 is the complete object's, so *every* path stays on it
        #: -- a plain one too, which states no hop and which the rule below
        #: would have kept on its own subobject's row (``D : virtual V, B`` has
        #: vftables at 0, +0x8 and +0x10, and B's path is on the one at 0 as
        #: well, round 283).  A class with no virtual base has no such row, and
        #: one that declares no virtual method of its own has the hops' only:
        #: ``V1`` at +0x8 and ``V2`` at +0x10 in ``D : virtual V1, V2``
        if not col.offset and self.virtual_bases(col):
            return col.offset
        if not found:
            return curr_off

        offsets = sorted(col_offs)

        #: a base that states its own offset carries the vftable there, and
        #: it need not be the leaf of the path: ``D : B1, B2`` where ``B2 :
        #: virtual W`` states ``B2`` at +0x10 and ``W`` at +0x20, so the
        #: vftable at +0x10 is B2's own -- the paths through it are the
        #: hierarchy under B2, which is the row at +0x10 (round 282); until
        #: then only the leaf was asked and the row kept no path at all
        for bcd in curr_path:
            if bcd.pdisp < 0 and bcd.mdisp == col.offset:
                return col.offset

        # where the vftable of this path belongs: the one the virtual base it
        # lives under owns
        hop, hops = self.vi_hop(col, curr_path)
        spots = self.vi_offsets(col, offsets)
        leaf = curr_path[-1]
        if getattr(leaf, "pdisp", -1) < 0:
            #: a base with no vftable of its own sits where the virtual base it
            #: lives under starts, so it joins that base's vftable (round 278)
            #: -- and *only* such a base does: one that states an offset of its
            #: own sits there and nowhere else, so ``V2 : A, B`` keeps the path
            #: of ``B`` off ``V2``'s vftable at ``+0x18`` (round 282).  Until
            #: then the leaf's ``mdisp`` was read only when it was one of the
            #: offsets, and otherwise the hop's spot was taken for it
            spot = None
            if not getattr(leaf, "mdisp", 0):
                spot = spots[hop] if hop < len(spots) else None
            if spot is not None and col.offset == spot:
                return col.offset
            return -1

        #: a path that ends on a virtual base is carried by the vftable of every
        #: hop it crosses, not only by the one it ends in: ``V2 : virtual W``
        #: inside ``D : virtual V2`` states one path, ``[D, V2, W]``, and the
        #: vftables of both hops are on it (round 279).  A hop that starts with a
        #: plain base of its own hands the vftable at its offset to that base,
        #: which states the offset itself, so such a hop carries only the paths
        #: that end in it (round 277)
        for index, position in self.vi_hop_positions(col, curr_path):
            if index >= len(spots) or spots[index] != col.offset:
                continue
            if self.vi_starts_with_a_base_of_its_own(col, curr_path[position]):
                continue
            return col.offset

        # any other vftable does not carry this path.  Until round 275 the
        # answer came from the order the vftables were scanned instead: a
        # per-class table held one path per offset and each vftable handed its
        # paths to the next one, so a class with two virtual bases kept only the
        # first -- ``D : virtual V1, virtual V2`` read ``D: V1`` everywhere and
        # the vftable at +0x18 was named V1
        return -1

    def parse_bca(self, col, col_offs, reported=None):
        ea = col.chd.bca.ea
        nb_classes = col.chd.nb_classes

        # parse bca.  A damaged array can hold many invalid pointers, so they are
        # counted and reported once instead of flooding the Output window.
        #
        # "once" is per array, not per vftable: the two vftables of a class with
        # several vftables share one array, and a second identical warning would
        # read like a second damaged array.  ``reported`` is the set of the array
        # addresses that were already reported in this run.
        first_time = True
        if reported is not None:
            first_time = ea not in reported
            reported.add(ea)
        invalid_bcds = []
        invalid_tds = []
        nameless_tds = []
        for i in range(0, nb_classes):
            bcdoff = ea + i * 4

            # get relevant structures
            bcdea = ida_bytes.get_32bit(bcdoff) + u.x64_imagebase()
            if not u.valid_ptr(bcdea) or (bcdea & 3) != 0:
                invalid_bcds.append(bcdea)
                continue

            bcd = RTTIBaseClassDescriptor(bcdea)
            bcd.index = i
            if not u.valid_ptr(bcd.tdea):
                invalid_tds.append(bcd.tdea)
                continue
            td = get_type_descriptor(bcd.tdea)

            if bcd.chdea != ida_idaapi.BADADDR:
                ida_compat.apply_struct(bcd.chdea, RTTIClassHierarchyDescriptor.size,
                                        RTTIClassHierarchyDescriptor.info)

            # add to result and filter out None entries
            if td.class_name:
                bcd.name = strip(td.class_name)
                bcd.td = td
                self.bases.append(bcd)
            else:
                # the descriptor is mapped but its type descriptor names no
                # class: without a name the entry cannot be placed in a path,
                # so it is dropped here -- and counted, or the row would list
                # fewer base classes than the array claims without a word
                nameless_tds.append(bcd.tdea)

        if invalid_bcds and first_time:
            print("[PyClassInformer] Warning: {} of the {} in the RTTIBaseClassArray at "
                  "{:#x} {} invalid and {} skipped (first: {:#x}).".format(
                      len(invalid_bcds), plural(nb_classes, "entry", "entries"), ea,
                      "is" if len(invalid_bcds) == 1 else "are",
                      "was" if len(invalid_bcds) == 1 else "were", invalid_bcds[0]))
        if invalid_tds and first_time:
            print("[PyClassInformer] Warning: {} in the RTTIBaseClassArray at {:#x} "
                  "{} at a type descriptor that is not mapped (first: {:#x}).".format(
                      plural(len(invalid_tds), "entry", "entries"), ea,
                      "points" if len(invalid_tds) == 1 else "point",
                      invalid_tds[0]))
        if nameless_tds and first_time:
            print("[PyClassInformer] Warning: {} in the RTTIBaseClassArray at {:#x} "
                  "{} at a type descriptor that names no class and {} skipped "
                  "(first: {:#x}).".format(
                      plural(len(nameless_tds), "entry", "entries"), ea,
                      "points" if len(nameless_tds) == 1 else "point",
                      "was" if len(nameless_tds) == 1 else "were", nameless_tds[0]))

        # the counts the surfaces read: a row whose descriptor claims more
        # entries than it lists must be able to say why
        col.bca_skipped = {
            "invalid": len(invalid_bcds),
            "unmapped_type_descriptor": len(invalid_tds),
            "nameless_type_descriptor": len(nameless_tds),
        }

        # parse hierarchy
        result_paths = {}
        curr_path = []
        #: how many entries of the array each entry *of the path* has accounted
        #: for so far: one counter per path entry, kept in step with
        #: ``curr_path``.  The counter belongs to the entry and not to its
        #: ``numContainedBases``: a dictionary keyed by the count gave an
        #: ancestor and one of its bases the same counter, so popping the base
        #: deleted the ancestor's counter too and the update below raised
        #: ``KeyError`` -- the whole hierarchy of the class was then lost and the
        #: row said "parsing the class hierarchy of D at 0x... failed (1)"
        #: (round 285).  Only an array whose counts disagree has two entries with
        #: the same count on one path, which is why the guard around the pop was
        #: not enough (round 283)
        processed = []
        #: the first entry met whose count claims fewer entries than the array
        #: gives it, as ``(name, claimed)``: MSVC writes a count that adds up, so
        #: such an array is damaged and the paths below are read as it stands
        disagreement = None
        curr_off = 0
        for i, bcd in enumerate(self.bases):
            # add BCD to the current path, with nothing accounted for under it
            curr_path.append(bcd)
            processed.append(0)
            curr_depth = len(curr_path) - 1

            # update the offset for paths of base classes
            curr_off = self.fix_offset(col_offs, curr_path, curr_off)

            # find a path to an offset for multiple inheritance
            if bcd.nb_cbs == 0:
                path = curr_path.copy()

                # get the final offset mainly for VI
                offset = self.fix_offset_final(col_offs, path, curr_off, col)

                # append result according to the obtained offset
                if self.is_path_added(path, offset, result_paths):
                    if offset in result_paths:
                        result_paths[offset].append(path)
                    else:
                        result_paths[offset] = [path]

                # rewind current result for next inheritance
                while True:
                    # compare the number of bases to be processed in the current path with the number processed so far.
                    # if they are matched, the base class must have been processed. So remove it.
                    if curr_path and processed[-1] == curr_path[-1].nb_cbs:
                        # forget the counter of the base that is done with, and pop the base itself.
                        prev_bcd = curr_path.pop()
                        processed.pop()

                        # set the number processed so far to the new tail.
                        if processed:
                            processed[-1] += prev_bcd.nb_cbs + 1
                            if processed[-1] > curr_path[-1].nb_cbs and disagreement is None:
                                # more entries under this base than its own count
                                # claims: the counts of this array do not add up
                                disagreement = (curr_path[-1].name,
                                                curr_path[-1].nb_cbs)

                    # quit the loop if finished, or no need to unwind for next bcd.
                    if not curr_path or processed[-1] != curr_path[-1].nb_cbs:
                        break

            yield bcd, curr_depth

            # update the base class depth
            self.bases[i].depth = curr_depth

        self.paths = result_paths
        #: the offsets of every vftable of the class, which is what tells a
        #: virtual base's own vftable from the ones inside it (`vi_offsets()`);
        #: the array is parsed once per vftable, so each holds its class's list
        self.col_offs = sorted(col_offs)

        # an entry that the array gave more entries than its own count claims:
        # MSVC writes counts that add up, so this array is damaged.  Said once per
        # array, like the three warnings above, because a class with several
        # vftables parses its one array once per vftable
        if disagreement is not None and first_time:
            print("[PyClassInformer] Warning: the numContainedBases of {} in the "
                  "RTTIBaseClassArray at {:#x} is {}, but the array gives it more "
                  "entries than that, so the counts of this array are damaged and "
                  "the hierarchy paths of {} are read from the array as it stands; "
                  "a base class may be under the wrong one.".format(
                      disagreement[0], ea, disagreement[1],
                      self.bases[0].name if self.bases else col.name))

        if self.bases and (col.offset not in self.paths or not self.paths[col.offset]):
            print("[PyClassInformer] Warning: Dispatching class hierarchy paths of the BCA at {:#x} "
                  "for {} may be wrong because the paths list for the offset {} is empty. "
                  "The paths will be misclassified as the wrong offset."
                  .format(ea, self.bases[0].name, col.offset))


class RTTICompleteObjectLocator(RTTIStruc):

    name = COL_NAME

    LIBUNK = 0
    LIBLIB = 1
    LIBNOTLIB = 2

    #: every locator describes RTTI structures (see :func:`has_rtti`)
    has_rtti = True

    @classmethod
    def get_members(cls):
        return COL_MEMBERS_X64 if u.x64 else COL_MEMBERS

    def __init__(self, ea, vtable):
        self.ea = ea
        self.name = None
        self.chd = None
        self.td = None
        self.offset = 0
        self.cdOffset = 0
        self.sig = 0
        self.tdea = ida_idaapi.BADADDR
        self.chdea = ida_idaapi.BADADDR
        self.selfea = ida_idaapi.BADADDR
        self.vfeas = []
        self.refeas = []
        #: every instruction/pointer that loads the vftable address
        self.refaddrs = []
        self.pure_virtual_count = 0
        self.libflag = self.LIBUNK
        #: base class names taken from the type information (a PDB) when the
        #: in-binary hierarchy could not be read; empty otherwise
        self.type_bases = []
        #: entries of the base class array the parser had to drop, by reason
        #: (see :func:`skipped_base_classes`); zero when the array was clean
        self.bca_skipped = {}

        cls = type(self)

        # The fields are read before the structure is applied: a candidate that
        # turns out not to be a COL must not modify the database at all.
        try:
            self.sig = ida_bytes.get_32bit(ea + cls.moff("signature"))
            self.offset = ida_bytes.get_32bit(ea + cls.moff("offset"))
            self.cdOffset = ida_bytes.get_32bit(ea + cls.moff("cdOffset"))
            self.tdea = ida_bytes.get_32bit(ea + cls.moff("pTypeDescriptor")) + u.x64_imagebase()
            self.chdea = ida_bytes.get_32bit(ea + cls.moff("pClassDescriptor")) + u.x64_imagebase()
            if u.x64:
                self.selfea = ida_bytes.get_32bit(ea + cls.moff("pSelf")) + u.x64_imagebase()
        except Exception:
            return

        # COL::signature is 0 on x86 and 1 on x64.  Anything else is not a
        # complete object locator.
        if self.sig not in (0, 1) or not u.valid_ptr(self.tdea):
            return

        # get TD to get the class name
        td = get_type_descriptor(self.tdea)
        # validate the COL if the TD has a valid class name or not
        if not td.class_name:
            # if the RTTITypeDescriptor doesn't have a valid name for us to
            # read, then this wasn't a valid RTTICompleteObjectLocator
            return

        if not u.valid_ptr(self.chdea):
            return

        chd = RTTIClassHierarchyDescriptor(self.chdea)

        # this is a valid COL: apply the structure type to the bytes
        ida_compat.apply_struct(ea, cls.size, cls.info)
        self.td = td
        self.chd = chd
        if chd.bca is None:
            # The class name, the locator and the virtual methods are real; only
            # the base classes are unknown, so the vftable is still reported.
            print("[PyClassInformer] Warning: the class hierarchy of {} at {:#x} is "
                  "ignored ({}). The vftable at {:#x} is still reported."
                  .format(strip(td.class_name), chd.ea, chd.problem or "unknown reason",
                          vtable))

        self.vftable = vtable
        self.col_ptr_ea = vtable - u.PTR_SIZE
        self.vfeas = list(pci_utils.get_vtbl_methods(vtable, u=u))
        self.pure_virtual_count = len([x for x in self.vfeas if is_pure_virtual(x)])

        # set class name
        self.name = strip(self.td.class_name)

        # The hierarchy of this class could not be read from the binary.  The
        # type information may know the class (a PDB): then it can still name
        # the base classes, and the report says where they come from.
        if self.chd is not None and self.chd.bca is None:
            self.type_bases = base_names_from_types(self.name)
            note = note_base_classes_from_types(self.name, self.type_bases, instead=True)
            if note:
                print(note)

        # set vftable name
        self.name_vftable(vtable)

    def name_vftable(self, vtable):
        """Give the vftable a readable name (``vtable__ClassName``).

        IDA usually puts the vftable symbol in front of the first method (the
        slot that holds the RTTI pointer); name that one, and fall back to the
        first method slot for databases that follow the other convention.

        The fallback was never reached when the first answer was ``False``: the
        loop broke on the *attempt*.  ``set_name()`` is "retval 0 failure"
        (name.hpp:49) -- a name another address owns, a tail byte, a name too
        long for the database -- and then the second address was left unnamed
        (round 91).
        """
        colptr = vtable - u.PTR_SIZE
        try:
            for ea in (colptr, vtable):
                current = ida_name.get_name(ea)
                if current is None:
                    current = ""
                if current == "" or current.startswith("off_") or current.startswith("unk_") \
                        or current.startswith("dword_") or current.startswith("qword_"):
                    wanted = "vtable__" + self.name
                    if ida_name.set_name(ea, wanted, ida_name.SN_NOWARN) \
                            and (ida_name.get_name(ea) or "") == wanted:
                        break
        except Exception:
            pass

    # ------------------------------------------------------------------
    # information helpers used by the UI and by the report writer
    # ------------------------------------------------------------------
    @property
    def flags(self):
        return self.chd.flags if self.chd else ""

    @property
    def flag_names(self):
        return self.chd.flag_names if self.chd else ""

    @property
    def nb_bases(self):
        return self.chd.nb_classes if self.chd else 0

    @property
    def bcaea(self):
        return self.chd.bcaea if self.chd else ida_idaapi.BADADDR

    @property
    def bases(self):
        return self.chd.bca.bases if (self.chd and self.chd.bca) else []

    @property
    def paths(self):
        return self.chd.bca.paths if (self.chd and self.chd.bca) else {}

    def get_paths_by_offset(self, offset=None):
        """Hierarchy paths that belong to this vftable's COL offset."""
        if offset is None:
            offset = self.offset
        return self.paths.get(offset, [])

    @property
    def is_abstract(self):
        return self.pure_virtual_count > 0

    def get_owner_name(self, vftables=None):
        """Name of the class that owns this vftable.

        The vftable of a base subobject belongs to that base class, the
        vftable of the object itself to the class.  ``vftables`` is the parse
        result: the offsets of all the COLs of the class are needed to tell a
        primary vftable from the one of a subobject.
        """
        if vftables is not None:
            try:
                bases = u.get_col_bases(self, vftables)
            except Exception:
                bases = []
            if bases:
                return bases[0].name
        return self.name

    def get_hierarchy_order(self):
        """``A (0,-1,0) -> B (8,4,4)`` style description of the class paths.

        The triple is the one :attr:`RTTIBaseClassDescriptor.pmd` prints, so the
        two never drift apart.
        """
        result = []
        for path in self.get_paths_by_offset():
            result.append(" -> ".join([x.name + " " + x.pmd for x in path]))
        return ", ".join(result)

    #: ``get_refeas()`` was here until round 191: a method that answered
    #: ``list(self.refeas)``, called by no line of the package, no test and no
    #: documentation -- ``rtti_parser.get_refeas()`` and
    #: ``method_classifier.get_ref_funcs()`` are the two that answer that
    #: question, and both read the COL's ``refeas`` instead.  The call-graph walk
    #: could not see it (it matches a bare name, and three functions have that
    #: one); the walk for definitions no measured line reaches did (§3 of
    #: ``docs/inventory.md``)


class SymbolVftable(object):
    """A vftable of which only a symbol knows the class (no RTTI for it).

    A binary compiled without RTTI still has vftables, and a PDB still names
    them (``??_7Dog@@6B@``).  The name is on the address of the vftable, so the
    class is known, but there is no complete object locator, no type descriptor
    and no hierarchy in front of it: the addresses of those structures are
    ``BADADDR``, :attr:`td` and :attr:`chd` are ``None`` and the hierarchy is
    empty (except for what the type information can add, see :attr:`type_bases`).

    Everything that describes the vftable itself -- its slots, the functions
    that load it -- is real, so the list, the reports and the comments handle
    this object like any other row and only skip what is not there.
    """

    LIBUNK = 0
    LIBLIB = 1
    LIBNOTLIB = 2

    #: tells the surfaces that there are no RTTI structures to show
    has_rtti = False

    def __init__(self, vtable, name):
        self.vftable = vtable
        self.name = name
        self.ea = ida_idaapi.BADADDR            # no complete object locator
        self.tdea = ida_idaapi.BADADDR          # no type descriptor
        self.chdea = ida_idaapi.BADADDR         # no class hierarchy descriptor
        self.td = None
        self.chd = None
        self.sig = None
        self.offset = 0
        self.cdOffset = 0
        self.selfea = ida_idaapi.BADADDR
        self.tid = ida_idaapi.BADADDR
        self.struc = None
        self.offsets = {}
        self.libflag = self.LIBUNK
        # there is no slot in front of this vftable that points at a locator:
        # the address would be somebody else's data, so it is not reported
        self.col_ptr_ea = ida_idaapi.BADADDR
        self.vfeas = list(pci_utils.get_vtbl_methods(vtable, u=u))
        self.pure_virtual_count = len([x for x in self.vfeas if is_pure_virtual(x)])
        # there is no RTTI pointer in front of this vftable, so the slot before
        # it is not ours: a reference to it belongs to another class
        self.refaddrs = rtti_parser.get_ref_addrs(vtable, rtti_pointer=False)
        self.refeas = rtti_parser.get_refeas(vtable, self.refaddrs)
        # the base classes the type information knows (a PDB): there is no
        # binary hierarchy here at all, so they are the only hierarchy there is
        self.type_bases = base_names_from_types(name)
        note = note_base_classes_from_types(name, self.type_bases)
        if note:
            print(note)

    # -- what the surfaces read ------------------------------------------
    @property
    def flags(self):
        return ""

    @property
    def flag_names(self):
        return ""

    @property
    def nb_bases(self):
        return 0

    @property
    def bca_skipped(self):
        """There is no base class array here, so nothing was dropped from one."""
        return {}

    @property
    def bcaea(self):
        return ida_idaapi.BADADDR

    @property
    def bases(self):
        return []

    @property
    def paths(self):
        return {}

    @property
    def is_abstract(self):
        return self.pure_virtual_count > 0

    def get_paths_by_offset(self, offset=None):
        return []

    def get_hierarchy_order(self):
        return ""

    def get_owner_name(self, vftables=None):
        """The class that owns the vftable: the one the symbol names.

        A symbol names the vftable of a class, not of a base subobject; there is
        no locator to read an offset from, so there is nothing to work out.
        """
        return self.name


#: the line about an analysis that did not finish is worth once per run, not
#: once per scanned range: the parser waits on every range (round 101)
_CANCELLED_SAID = []


def _wait_for_analysis():
    """``auto_wait()``, and one line per run when it did not finish.

    ``auto_wait()`` "return false if the user clicked cancel" (auto.hpp:234-238).
    The bytes this parser reads are the ones the cancelled analysis did not
    reach, so it goes on with what is there and says the result may be short --
    once, however many waits and ranges a run has.
    """
    done, why_not = ida_compat.wait_for_analysis()
    if not done and not _CANCELLED_SAID:
        _CANCELLED_SAID.append(True)
        print("[PyClassInformer] Warning: the analysis was not completed ({}), "
              "so the RTTI found in this database may be incomplete."
              .format(why_not))
    return done


def _say_untyped_structures():
    """One line per run about the RTTI structures the database did not take.

    Every ``apply_struct()`` answer used to be thrown away (round 102): the
    structures are typed into the database for the listing, the parse does not
    need them, and a database that refuses them (an item that will not be
    un-defined, a structure ID whose type is gone, a corrupted database) left
    the bytes untyped with nothing said.  The line names the count, the first
    address, and the answer each of the three calls gave, because that is what
    a bug report needs.
    """
    untyped = ida_compat.untyped_structures()
    if not untyped:
        return False
    ea, name, why = untyped[0]
    if len(untyped) == 1:
        print("[PyClassInformer] Warning: 1 RTTI structure could not be typed in "
              "the database ({} at 0x{:X}: {}); the listing shows its bytes "
              "untyped, and the parse itself is unaffected.".format(name, ea, why))
    else:
        print("[PyClassInformer] Warning: {} RTTI structures could not be typed in "
              "the database (the first is {} at 0x{:X}: {}); the listing shows "
              "those bytes untyped, and the parse itself is unaffected."
              .format(len(untyped), name, ea, why))
    return True


class rtti_parser(object):

    platforms = [ida_idp.PLFM_386, ida_idp.PLFM_ARM]
    #: PE only (ida_ida.f_PE)
    formats = [ida_ida.f_PE]

    #: how a supported platform/file format is spelled in a message; the text
    #: below is built from the two lists, so adding a platform cannot leave a
    #: sentence behind that does not mention it
    PLATFORM_NAMES = {ida_idp.PLFM_386: "x86/x64", ida_idp.PLFM_ARM: "ARM/ARM64"}
    FORMAT_NAMES = {ida_ida.f_PE: "PE"}

    # ------------------------------------------------------------------
    @staticmethod
    def prepare():
        """Refresh the per-database context and register the RTTI structures.

        The context is rebuilt on every call -- that is what makes a run after
        a database was rebuilt work -- so the ``force`` parameter this used to
        take could not have meant anything (round 166).
        """
        global u, _TD_CACHE
        u = pci_utils.utils.get(refresh=True)
        _TD_CACHE = {}
        ida_compat.reset_cache()

        structs = (RTTITypeDescriptor, RTTIClassHierarchyDescriptor,
                   RTTIBaseClassDescriptor, RTTIBaseClassArray,
                   RTTICompleteObjectLocator)
        for struc in structs:
            struc.ensure_registered()
        # the pointer types are fixed up in a second pass so that forward
        # references (CHD -> BCA, COL -> CHD...) can be resolved
        for struc in structs:
            try:
                ida_compat.apply_member_types(struc.info, struc.get_members(), u.x64)
            except Exception:
                pass
        return u

    @staticmethod
    def get_ref_addrs(vtable, rtti_pointer=True):
        """Every address that references the vftable (or its RTTI pointer).

        The slot in front of a vftable holds the pointer to the complete object
        locator, and compiler generated code loads *that* address (it stores the
        whole vftable pointer), so both are checked.  A vftable that only a
        symbol names has no RTTI pointer: the slot in front of it belongs to
        whatever comes before (the vftable of another class, padding), so its
        references are not references to this class -- pass
        ``rtti_pointer=False`` and only the vftable itself counts.
        """
        refaddrs = []
        targets = [vtable]
        if rtti_pointer and vtable - u.PTR_SIZE > 0:
            targets.append(vtable - u.PTR_SIZE)
        for target in targets:
            refaddrs.extend(u.get_data_refs_to(target))
        return sorted(set(refaddrs))

    @staticmethod
    def get_refeas(vtable, refaddrs=None):
        """Functions that reference the vftable (possible constructors/dtors).

        Compiler generated code references the *start* of the vftable (the
        RTTI pointer in front of the first method), while PyClassInformer
        reports the address of the first method.  Both addresses are checked so
        that no constructor or destructor is missed.  ``refaddrs`` can pass in
        an already computed :func:`get_ref_addrs` result.
        """
        result = []
        seen = set()
        if refaddrs is None:
            refaddrs = rtti_parser.get_ref_addrs(vtable)
        refeas = refaddrs

        for refea in refeas:
            try:
                start = ida_compat.func_start(refea)
            except Exception:
                start = None
            if start is None or start == ida_idaapi.BADADDR:
                continue
            if start in seen:
                continue
            seen.add(start)
            result.append(start)
        return sorted(result)

    @staticmethod
    def parse(start, end):
        data_size = end - start

        # for RTTI relevant structures creation
        _wait_for_analysis()

        # get COLs with CHDs and TDs
        result = {}
        if data_size <= u.PTR_SIZE:
            return result

        # The scan runs over every pointer slot of the section, so it is the
        # hot loop of the parser: the checks of utils.is_vtable() are inlined
        # here with local bindings (roughly 30-40% faster on large sections),
        # and the slots come a *block* at a time (round 232): one
        # `ida_bytes.get_bytes` per 64 KB instead of one `get_64bit()` per
        # pointer, which is 8,192 slots, and the unpacking is `struct`'s.
        ptr_size = u.PTR_SIZE
        get_ptr = u.get_ptr
        read_block = u.read_block
        block_pointers = u.block_pointers
        within = u.within
        valid_ranges = u.valid_ranges
        has_text = u.text is not None
        text_start = u.text.start_ea if has_text else 0
        text_end = u.text.end_ea if has_text else 0

        last = end - ptr_size
        vtable = start
        while vtable <= last:
            size = min(pci_utils.SCAN_BLOCK, end - vtable)
            size -= size % ptr_size
            slots = block_pointers(read_block(vtable, size) or b"")
            if not slots:
                # a block IDA will not read out whole: one slot at a time, the
                # way every slot used to be read
                slots = [get_ptr(vtable + index * ptr_size)
                         for index in range(size // ptr_size)]
            for index, target in enumerate(slots):
                # is_vtable(): the slot points to code and the slot in front of
                # it points into a data section (that is the RTTI pointer) and
                # is dword aligned -- keep this in sync with utils.is_vtable()
                if u.is_arm32:
                    target &= ~1
                if (text_start <= target < text_end) or not has_text:
                    # the RTTI pointer is the slot *in front of* the vftable,
                    # which the first slot of a block has to read on its own
                    colea = slots[index - 1] if index else get_ptr(vtable - ptr_size)
                    if within(colea, valid_ranges) and (colea & 3) == 0:
                        col = RTTICompleteObjectLocator(colea, vtable + index * ptr_size)
                        # add rcol to the results
                        if col.name is not None:
                            col.refaddrs = rtti_parser.get_ref_addrs(vtable + index * ptr_size)
                            col.refeas = rtti_parser.get_refeas(vtable + index * ptr_size, col.refaddrs)
                            result[vtable + index * ptr_size] = col
            vtable += len(slots) * ptr_size

        # may be this is a bug on IDA.
        # ida fails to apply a structure type to bytes under some conditions, although
        # create_struct returns True.  To avoid that, apply them again.
        _wait_for_analysis()
        rtti_parser.reapply_structs(result)
        _wait_for_analysis()

        # parse BCA.  Which offset a path belongs to is read from the base class
        # array of the vftable (see fix_offset_final), not from the paths of the
        # vftables parsed before it (round 275)
        #: the base class arrays whose problems were already reported: a class
        #: with several vftables parses the same array once per vftable
        reported_bcas = set()
        for vtable in result:
            col = result[vtable]
            try:
                col_offs = u.get_col_offs(col, result)
            except Exception:
                col_offs = [col.offset]

            # get BCDs (a class whose hierarchy descriptor is damaged has none;
            # the parser already reported why)
            if col.chd is None or col.chd.bca is None:
                continue
            try:
                for bcd, depth in col.chd.bca.parse_bca(col, col_offs, reported_bcas):
                    pass
            except Exception as e:
                print("[PyClassInformer] Warning: parsing the class hierarchy of {} "
                      "at {:#x} failed ({}).".format(col.name, vtable, e))

        # may be this is a bug on IDA.
        # ida fails to apply a structure type to bytes under some conditions, although
        # create_struct returns True.  To avoid that, apply them again.
        _wait_for_analysis()
        rtti_parser.reapply_structs(result)
        _wait_for_analysis()
        return result

    # ------------------------------------------------------------------
    @staticmethod
    def collect_struct_eas(result):
        """Map "struct name" -> {ea: size} of every structure found in ``result``."""
        eas = {
            TD_NAME: {},
            CHD_NAME: {},
            BCA_NAME: {},
            BCD_NAME: {},
            COL_NAME: {},
        }
        for vtable, col in result.items():
            eas[COL_NAME][col.ea] = RTTICompleteObjectLocator.size
            if col.td is not None:
                eas[TD_NAME][col.td.ea] = col.td.size
            if col.chd is not None:
                eas[CHD_NAME][col.chd.ea] = RTTIClassHierarchyDescriptor.size
                bca = col.chd.bca
                if bca is not None:
                    eas[BCA_NAME][bca.ea] = bca.size
                    for bcd in bca.bases:
                        eas[BCD_NAME][bcd.ea] = RTTIBaseClassDescriptor.size
                        if bcd.chdea != ida_idaapi.BADADDR:
                            eas[CHD_NAME][bcd.chdea] = RTTIClassHierarchyDescriptor.size
                        if bcd.td is not None:
                            eas[TD_NAME][bcd.td.ea] = bcd.td.size
        return eas

    @staticmethod
    def reapply_structs(result):
        """Work around IDA occasionally failing to apply a type silently."""
        strucs = {
            TD_NAME: RTTITypeDescriptor,
            CHD_NAME: RTTIClassHierarchyDescriptor,
            BCA_NAME: RTTIBaseClassArray,
            BCD_NAME: RTTIBaseClassDescriptor,
            COL_NAME: RTTICompleteObjectLocator,
        }
        eas = rtti_parser.collect_struct_eas(result)
        for name, entries in eas.items():
            if not entries:
                continue
            struc = strucs[name]
            if struc.info is None or not struc.info.applied:
                continue
            # xrefs to a type == instances of the type in the database
            try:
                applied = set(u.get_refs_to(struc.tid))
            except Exception:
                applied = set()
            missing = [ea for ea in entries if ea not in applied]
            if not missing:
                continue
            for ea in missing:
                ida_compat.apply_struct(ea, entries[ea], struc.info, force=True)

    # ------------------------------------------------------------------
    @staticmethod
    def summarize(result, u=None):
        """Return a dictionary of statistics about the parsed RTTI data.

        The class counters count class *names*, not vftables, so a class with
        two vftables (one per base subobject) is counted once.  The two
        method-list counters count vftables, because that is what a short list
        belongs to: how many are short for any reason, and how many of those
        were cut at the slot limit.
        """
        summary = {
            "vftables": 0,
            #: how many of them only a symbol names (a PDB, no RTTI for them)
            "from_symbols": 0,
            "classes": 0,
            "vfuncs": 0,
            "unique_vfuncs": 0,
            "pure_virtual": 0,
            "abstract_classes": 0,
            "ref_funcs": 0,
            "multiple_inheritance": 0,
            "virtual_inheritance": 0,
            "ambiguous_inheritance": 0,
            "library_classes": 0,
            "user_classes": 0,
            #: classes whose library state was never determined (set_libflag
            #: did not run): neither a library nor a user class
            "library_unknown": 0,
            "no_hierarchy": 0,
            #: classes whose base classes came from the type information (a PDB)
            "hierarchy_from_types": 0,
            #: classes whose base class array dropped entries (a damaged array)
            "base_classes_skipped": 0,
            #: vftables whose method list is short (a slot IDA has not made
            #: code, or the slot limit): ``methods`` of such a row is not the
            #: whole vftable
            "method_lists_stopped": 0,
            #: ...of those, the ones cut at the slot limit (a subset)
            "method_lists_capped": 0,
        }
        names = set()
        vfuncs = set()
        refs = set()
        abstract = set()
        mi = set()
        vi = set()
        ambiguous = set()
        libs = set()
        users = set()
        unknown_lib = set()
        no_hierarchy = set()
        from_types = set()
        dropped = set()
        for vtable, col in result.items():
            summary["vftables"] += 1
            if not has_rtti(col):
                summary["from_symbols"] += 1
            names.add(col.name)
            state = library_state(col)
            if state == "lib":
                libs.add(col.name)
            elif state == "user":
                users.add(col.name)
            else:
                # not classified (set_libflag did not run): not a user class
                unknown_lib.add(col.name)
            summary["vfuncs"] += len(col.vfeas)
            summary["pure_virtual"] += col.pure_virtual_count
            if col.pure_virtual_count:
                abstract.add(col.name)
            vfuncs.update(col.vfeas)
            refs.update(col.refeas)

            if getattr(col, "type_bases", None):
                from_types.add(col.name)

            if sum(skipped_base_classes(col).values()):
                dropped.add(col.name)

            if col.chd is None or not col.bases:
                no_hierarchy.add(col.name)
                continue
            if col.chd.attribute & CHD_MULTINH:
                mi.add(col.name)
            if col.chd.attribute & CHD_VIRTINH:
                vi.add(col.name)
            if col.chd.attribute & CHD_AMBIGUOUS:
                ambiguous.add(col.name)

        summary["multiple_inheritance"] = len(mi)
        summary["virtual_inheritance"] = len(vi)
        summary["ambiguous_inheritance"] = len(ambiguous)
        summary["library_classes"] = len(libs)
        summary["user_classes"] = len(users)
        summary["library_unknown"] = len(unknown_lib)
        summary["abstract_classes"] = len(abstract)
        summary["no_hierarchy"] = len(no_hierarchy)
        summary["hierarchy_from_types"] = len(from_types)
        summary["base_classes_skipped"] = len(dropped)
        summary["classes"] = len(names)
        summary["unique_vfuncs"] = len(vfuncs)
        summary["ref_funcs"] = len(refs)
        counts = method_list_counts(result, u)
        summary["method_lists_stopped"] = counts["no_code"] + counts["limit"]
        summary["method_lists_capped"] = counts["limit"]
        return summary

    @staticmethod
    def format_summary(summary):
        """Human readable version of :meth:`summarize`'s result."""
        keys = [
            ("vftables", "vftables"),
            ("from_symbols", "vftables named by a symbol only"),
            ("classes", "classes (unique names)"),
            ("vfuncs", "virtual method slots"),
            ("unique_vfuncs", "unique virtual methods"),
            ("pure_virtual", "pure virtual slots"),
            ("abstract_classes", "abstract classes"),
            ("ref_funcs", "functions referring to vftables"),
            ("user_classes", "user (non library) classes"),
            ("library_classes", "library classes"),
            ("library_unknown", "classes without a library classification"),
            ("multiple_inheritance", "multiple inheritance"),
            ("virtual_inheritance", "virtual inheritance"),
            ("ambiguous_inheritance", "ambiguous inheritance"),
            ("no_hierarchy", "classes without a binary hierarchy"),
            ("hierarchy_from_types", "classes with a hierarchy from the types"),
            # 39 characters: the labels are padded to 42, so a longer one
            # would push its number out of the column (see the summary block)
            ("base_classes_skipped", "classes with a dropped base class entry"),
            ("method_lists_stopped", "vftables with a short method list"),
            ("method_lists_capped", "vftables cut at the slot limit"),
        ]
        return "\n".join("  {:<42} {}".format(label, summary.get(key, 0))
                         for key, label in keys)

    # ------------------------------------------------------------------
    @staticmethod
    def render(result, verbose=False):
        """Return the textual RTTI report (what :meth:`show` prints).

        Every structure is labelled and every field that was read is shown,
        but only where it tells something: the COL signature when it is not
        the one MSVC writes, an offset when it is not zero, attributes when
        they carry a bit beyond the usual ones, a self pointer when it does
        not point at the locator itself.  A plain class is a handful of lines,
        and an unusual one keeps the field that makes it unusual.

        The numbers of a vftable are the ones of the chooser columns, so that
        the dump and the list can be read side by side.
        """
        out = []
        add = out.append
        for vtable in result:
            col = result[vtable]
            add("vftable {:#x} ({}): {}".format(
                vtable, shown(_vftable_label(col, result)),
                _vftable_facts(col, vtable)))

            # a vftable that only a symbol names has no locator to describe.  Say
            # so: without the line the two missing structure blocks read like a
            # parse that stopped, not like a class the binary has no RTTI for
            if not has_rtti(col):
                add("    " + no_rtti_text(shown(ida_name.get_name(vtable))))
            else:
                parts = []
                for text in (signature_text(col.sig, 1 if u.x64 else 0),
                             "offset {:#x}".format(col.offset) if col.offset else "",
                             cd_offset_text(col),
                             "TD {:#x}".format(col.tdea),
                             "CHD {:#x}".format(col.chdea)
                             if col.chdea != ida_idaapi.BADADDR else "",
                             self_text(col)):
                    if text:
                        parts.append(text)
                add("  COL {:#x}: {}".format(col.ea, ", ".join(parts)))

            if col.td is not None:
                # a name is data, not a line of the report (round 147): the
                # text report is read line by line, and a name that holds a
                # line break would write lines the report never meant
                name = col.td.class_name or col.td.demangled
                add("    TD {:#x}: {}{}".format(
                    col.td.ea, shown(name),
                    shown(mangled_note(name, col.td.mangled))))

            if col.chd is not None:
                add("    CHD {:#x}: {}".format(col.chd.ea, _chd_facts(col.chd)))

                # the base class descriptors: one line per entry, indented by depth
                for bcd in col.bases:
                    add("    {}BCD {:#x}: {}, {}".format(
                        " " * bcd.depth * 2, bcd.ea, shown(bcd.name),
                        _bcd_facts(bcd, col)))

                # the entries the array could not use: without this line a
                # row lists fewer base classes than its descriptor claims and
                # nothing on the dump says why
                skipped = bca_skipped_text(col)
                if skipped:
                    add("    {}: {}".format(SKIPPED_LABEL, skipped))

                # how this vftable sits in the hierarchy (only worth a line
                # when the path has a base class in it)
                if any(len(path) > 1 for path in col.get_paths_by_offset()):
                    add("    hierarchy: " + shown(col.get_hierarchy_order()))

            # the base classes the type information knows (a PDB), when the
            # binary has no hierarchy to show
            from_types = hierarchy_from_types(col)
            if from_types:
                add("    {}: {}".format(FROM_TYPES_LABEL, shown(from_types)))

            if not verbose:
                continue

            # virtual methods (the chooser shows a summary of them)
            if col.vfeas:
                add("    virtual methods ({}):".format(len(col.vfeas)))
                for ea in col.vfeas:
                    pure = " [pure]" if is_pure_virtual(ea) else ""
                    add("      {:#x}  {}{}".format(
                        ea, shown(func_name(ea)) or "?", pure))

            if col.refeas:
                add("    functions referring to the vftable ({}):".format(len(col.refeas)))
                for ea in col.refeas:
                    add("      {:#x}  {}".format(ea, shown(func_name(ea)) or "?"))

            # the exact instructions that load the vftable: the comments are
            # written on these, so a report can point at them
            instructions = [ea for ea in col.refaddrs if ea not in col.refeas]
            if instructions:
                add("    instructions loading the vftable ({}):".format(len(instructions)))
                for ea in instructions:
                    add("      {:#x}  {}".format(
                        ea, shown(func_name(ea)) or "?"))

        return "\n".join(out) + ("\n" if out else "")

    @staticmethod
    def show(result, verbose=False):
        """Print the parsed RTTI information to the Output window.

        ``verbose`` also lists the virtual methods, the functions that refer
        to each vftable (possible constructors / destructors) and the exact
        instructions that load it (the addresses the comments are written on).
        """
        text = rtti_parser.render(result, verbose=verbose)
        if text:
            sys.stdout.write(text)
        return text

    @staticmethod
    def render_summary(result, elapsed=None):
        """Return the summary of the parsed RTTI data (what :meth:`show_summary`
        prints)."""
        summary = rtti_parser.summarize(result)
        out = [
            "",
            "=" * 78,
            "PyClassInformer summary",
            "=" * 78,
            "  {:<42} {}".format("architecture", "x64" if u.x64 else "x86"),
            "  {:<42} {}".format("image base", hex(ida_nalt.get_imagebase())),
            "  {:<42} {}".format("scanned ranges", ", ".join(
                "{:#x}-{:#x}".format(s, e) for s, e in scanned_ranges()) or "-"),
            # two facts of the run that no counter of the result can hold: the
            # vftables a symbol named but the parser could not report, and
            # whether the end of every vftable could be checked against the
            # structure types.  A summary that leaves them out reads as a run
            # that dropped nothing and checked everything
            "  {:<42} {}".format("vftable symbols not reported",
                                 _skipped_symbols_text()),
            "  {:<42} {}".format("vftable end check", _end_check_text()),
            rtti_parser.format_summary(summary),
        ]
        if elapsed is not None:
            out.append("  {:<42} {:.2f}s".format("elapsed", elapsed))
        out.append("=" * 78)
        return "\n".join(out) + "\n"

    @staticmethod
    def show_summary(result, elapsed=None):
        text = rtti_parser.render_summary(result, elapsed=elapsed)
        sys.stdout.write(text)
        return text

    @staticmethod
    def supported_names(mapping, ids):
        """``x86/x64, ARM/ARM64`` -- the names of what the parser accepts."""
        return ", ".join(mapping.get(item, hex(item)) for item in ids)

    @staticmethod
    def is_binary_allowed():
        """Does this database hold something the parser can read at all?

        The message is built from :attr:`platforms` and :attr:`formats`, so the
        sentence and the check cannot disagree: adding a platform to the list
        changes what the warning says.
        """
        if ida_idp.ph.id not in rtti_parser.platforms:
            print("[PyClassInformer] Warning: The platform is not supported ({:#x}). "
                  "This only supports {}.".format(
                      ida_idp.ph.id,
                      rtti_parser.supported_names(rtti_parser.PLATFORM_NAMES,
                                                  rtti_parser.platforms)))
            return False
        if ida_ida.inf_get_filetype() not in rtti_parser.formats:
            import ida_loader
            print("[PyClassInformer] Warning: The binary format is not supported ({}). "
                  "This only supports {}.".format(
                      ida_loader.get_file_type_name(),
                      rtti_parser.supported_names(rtti_parser.FORMAT_NAMES,
                                                  rtti_parser.formats)))
            return False
        return True

    @staticmethod
    def add_symbol_vftables(result, ranges=None, limited=False):
        """Add the vftables that a symbol names but no RTTI describes.

        A database with a PDB names the vftable of every class, including the
        classes of a binary that was compiled without RTTI and the classes whose
        locator the parser had to skip.  Such a vftable is worth reporting: its
        class is known, its methods are there and its constructors reference it.
        A vftable the RTTI describes is never overwritten -- the structures are
        the better source -- so this runs after the RTTI scan.

        What is skipped is said out loud, like every other limit of the parser:
        ``limited`` means only a part of the data was searched, so a symbol
        outside it is named; a symbol that looks like a vftable name but cannot
        be read is named too.
        """
        added = []
        outside = []
        dropped = []
        named, unreadable = symbol_vftables()
        for vtable, name, symbol in named:
            if not in_ranges(vtable, ranges):
                outside.append(name)
                continue
            if vtable in result:
                continue
            try:
                col = SymbolVftable(vtable, name)
            except Exception as e:
                # the symbol names a vftable the parser could not even build:
                # dropping it quietly would leave the class out of the report
                dropped.append({"ea": vtable, "class": name, "symbol": symbol,
                                "reason": "read_failed",
                                "error": "{}: {}".format(type(e).__name__, e)})
                continue
            if not col.vfeas:
                # a name on something that holds no readable virtual method: not
                # a vftable, or one whose slots point nowhere.  Either way the
                # reader has to know that a symbol was left out
                dropped.append({"ea": vtable, "class": name, "symbol": symbol,
                                "reason": "no_readable_method", "error": ""})
                continue
            result[vtable] = col
            added.append(col)
        # the report says which ones, with the address and the symbol: a count
        # alone cannot be looked up in the database
        u.symbol_vftables_skipped = dropped
        empty = [item["class"] for item in dropped
                 if item["reason"] == "no_readable_method"]
        failed = ["{} ({})".format(item["class"], item["error"]) for item in dropped
                  if item["reason"] == "read_failed"]

        if added:
            print("[PyClassInformer] Note: {} named by a symbol only (no RTTI "
                  "describes them); the class names are taken from the symbols: {}."
                  .format(plural(len(added), "vftable"),
                          ", ".join(sorted(col.name for col in added))))

        if limited and outside:
            print("[PyClassInformer] Note: {} outside the searched area and {} not "
                  "reported (search \"All data sections\"): {}."
                  .format(plural(len(outside), "vftable symbol"),
                          "was" if len(outside) == 1 else "were",
                          ", ".join(sorted(outside))))

        if unreadable:
            print("[PyClassInformer] Note: {} could not be read and {} not "
                  "reported (a name only a demangler can split): {}."
                  .format(plural(len(unreadable), "vftable symbol"),
                          "was" if len(unreadable) == 1 else "were",
                          ", ".join(unreadable)))

        if empty:
            print("[PyClassInformer] Note: {} no readable virtual method and {} not "
                  "reported (no slot points to code): {}."
                  .format(plural(len(empty), "vftable symbol has",
                                 "vftable symbols have"),
                          "was" if len(empty) == 1 else "were",
                          ", ".join(sorted(empty))))

        if failed:
            print("[PyClassInformer] Note: {} could not be read and {} not reported "
                  "(building it raised): {}."
                  .format(plural(len(failed), "vftable symbol"),
                          "was" if len(failed) == 1 else "were",
                          ", ".join(sorted(failed))))
        return added

    @staticmethod
    def run(alldata=False, config=None):
        """Parse the database and return ``{vftable_ea: record}``.

        There was an ``icon`` parameter here, and no line of this function read
        it: the icon belongs to the chooser and the tree, which
        ``pyclassinformer.run_pci()`` hands it to directly (round 166).
        """
        result = {}
        # one run, one line about an analysis that did not finish
        del _CANCELLED_SAID[:]

        # check if the binary you loaded is valid or not.
        if not rtti_parser.is_binary_allowed():
            return result

        # refresh the per database context and the RTTI structure definitions
        rtti_parser.prepare()

        # find vftables with relevant structures
        if u.rdata and not alldata:
            ranges = [(u.rdata.start_ea, u.rdata.end_ea)]
        # if .rdata was not found, try multiple data segments
        else:
            # expand ranges to check to all data
            u.update_valid_ranges()
            ranges = [(seg.start_ea, seg.end_ea)
                      for seg in pci_utils.utils.get_data_segments()]

        # what this run looks at, for the report (which used to print every data
        # range, i.e. more than the default ".rdata only" search reads)
        u.scanned_ranges = list(ranges)

        for (start, end) in ranges:
            result.update(rtti_parser.parse(start, end))

        # vftables that only a symbol describes (a PDB, RTTI disabled at compile
        # time, or a locator the parser had to skip): added last, so that the
        # RTTI structures always win over a name
        if config is None:
            config = pci_config.pci_config()
        if getattr(config, "pdbsyms", True):
            rtti_parser.add_symbol_vftables(
                result, ranges, limited=bool(u.rdata and not alldata))
        # last, so that it is the line left on the screen: typing the RTTI
        # structures is a nicety, and a database that refused them looks
        # exactly like one that took them unless it is said (round 102)
        _say_untyped_structures()
        return result
