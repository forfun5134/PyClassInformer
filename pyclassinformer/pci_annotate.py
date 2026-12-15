"""Annotate the database with the parsed RTTI information.

Renaming the vftable and the virtual methods already helps, but the most useful
place for this information is right where it is used:

- the vftable pointer slot and every virtual method slot get a comment, so the
  ``.rdata`` view explains itself;
- the RTTI structures get an item comment that names the class they belong to
  and the fields that tell something: the locator, the type descriptor (with
  its mangled name), the class hierarchy descriptor (with its base class
  array), the array itself and every base class descriptor - so the ``.rdata``
  entry of a structure explains itself even when the structure was not
  created;
- the instructions that reference a vftable (the possible constructors and
  destructors) get a comment, which Hex-Rays shows inside the pseudocode of the
  function;
- the functions that reference a vftable get a function comment, and so do the
  virtual methods ("virtual method of Foo"), which Hex-Rays shows above the
  pseudocode.  These comments carry the inheritance information too, e.g.
  "virtual method of Derived (Derived: Base1, Base2; subobject: Base2 at +0x8)".
  The CRT's pure call stub is skipped: it belongs to every abstract class, so a
  comment listing all of them would be useless and huge;
- the five RTTI structures get a type comment, so they are documented in the
  Local Types view.

Comments created by the user are never overwritten: a comment is only replaced
when it already starts with :data:`PREFIX` (which makes repeated runs
idempotent).

:func:`annotate` is a loop over the vftables that calls one helper per comment
kind - :func:`comment_locator`, :func:`comment_rtti_structures`,
:func:`comment_vftable`, :func:`comment_slots` and
:func:`collect_roles`/:func:`write_function_comments` (:func:`in_a_function`
tells a reference from code, a constructor candidate, from a pointer stored in
data) - so every kind can be produced, tested and read on its own.
"""

import ida_bytes
import ida_idaapi

ida_idaapi.require("pyclassinformer.ida_compat")
ida_idaapi.require("pyclassinformer.msvc_rtti")
ida_idaapi.require("pyclassinformer.pci_utils")
import pyclassinformer.ida_compat as ida_compat
import pyclassinformer.msvc_rtti as msvc_rtti
import pyclassinformer.pci_utils as pci_utils

#: every comment this module creates starts with this prefix
PREFIX = "[PyClassInformer]"

#: how many classes a function comment lists before it says "and N more"
MAX_ROLES = 3

#: documentation of the RTTI structures (put in the Local Types view)
TYPE_COMMENTS = (
    ("RTTITypeDescriptor",
     "MSVC RTTI type descriptor (pVFTable, spare, name). The name is the "
     "mangled type of the class, e.g. .?AVFoo@@."),
    ("RTTIClassHierarchyDescriptor",
     "MSVC RTTI class hierarchy descriptor (signature, attributes, number of "
     "base classes, pointer to the base class array). The attributes say "
     "whether the hierarchy uses multiple/virtual/ambiguous inheritance."),
    ("RTTIBaseClassDescriptor",
     "MSVC RTTI base class descriptor (type descriptor, number of contained "
     "bases, mdisp/pdisp/vdisp, attributes, class hierarchy descriptor). "
     "mdisp/pdisp/vdisp describe the position of the base class subobject."),
    ("RTTIBaseClassArray",
     "MSVC RTTI base class array: one pointer per base class, in the order "
     "the compiler emitted them, one entry per subobject (image base relative "
     "on x64)."),
    ("RTTICompleteObjectLocator",
     "MSVC RTTI complete object locator (signature, offset, cdOffset, type "
     "descriptor, class hierarchy descriptor, self pointer on x64). One "
     "locator exists per vftable; 'offset' is the position of the vftable in "
     "the class."),
)


# --------------------------------------------------------------------------
def _compose(text):
    return PREFIX + " " + text


def is_our_comment(text):
    return bool(text) and text.startswith(PREFIX)


#: the wording of a count lives with the other shared facts (msvc_rtti), so the
#: comment and the text dump cannot say "1 hierarchy entry" and "1 entries"
_plural = msvc_rtti.plural


def _count(counters, key):
    counters[key] = counters.get(key, 0) + 1


def _failed(counters, key, what, reason):
    """Count a comment IDA did not write, and say the first one of each kind.

    A write that raises used to leave nothing behind: the run printed "added 18
    data comments" and the difference between what it tried and what it wrote
    was invisible.  The count is per kind (``comments_failed``,
    ``func_comments_failed``, ``type_comments_failed``) and the summary line
    names it; the warning is printed once per kind, because a broken database
    would otherwise flood the output window with the same sentence per comment.
    """
    counters[key] = counters.get(key, 0) + 1
    if counters[key] == 1:
        print("[PyClassInformer] Warning: the {} could not be written ({}). It is "
              "not in the count below.".format(what, reason))


# --------------------------------------------------------------------------
# inheritance information (the same data as the Hierarchy column)
# --------------------------------------------------------------------------
def hierarchy_names(col, unique=True):
    """The complete hierarchy of ``col``: ``['Derived', 'Base1', 'Base2']``.

    ``col.bases`` is the base class array of the class hierarchy descriptor, so
    the first entry is the class itself and the rest are its base classes, in
    the order IDA/MSVC stores them (the same order as the "Hierarchy" column).
    With ``unique=False`` repeated names are kept, because the base class array
    contains one entry per subobject even when the class repeats (diamond).
    """
    names = []
    try:
        bases = getattr(col, "bases", None) or []
    except Exception:
        bases = []
    for bcd in bases:
        name = getattr(bcd, "name", None)
        if name and (not unique or name not in names):
            names.append(name)
    if not names and getattr(col, "name", None):
        names.append(col.name)
    return names


def _subobject_owner(path, offset, col=None):
    """The class of the subobject at ``offset``: the shallowest entry that sits there.

    A path runs from the complete object down to the deepest base, and the
    offset of a subobject accumulates down the chain: in a diamond both ``R``
    (at +0x8) and the ``Top`` inside it (also at +0x8) sit at ``+0x8``, and the
    vftable there belongs to ``R``.  The *last* entry was used until round 274,
    which names the same class on a path two deep (a class with one base, the
    only shape the fixtures had) and the wrong class as soon as a base class has
    a base of its own -- the comment said ``subobject: Top at +0x8`` about a
    vftable the dump, the Hierarchy column, the CSV's ``Owner``, the JSON's
    ``owner`` and the tree's row (``vtable__D for R (+0x8)``) all gave to ``R``.

    A *virtual* base is the case where no entry names the offset at all: MSVC
    keeps its displacement in the vbtable, so its ``mdisp`` stays 0 however deep
    in the object it sits.  The path ends at it while it is a leaf -- the hop is
    the last entry -- and there the last entry is the base that owns the vftable
    (``D +0x18`` is ``V2``'s in ``harness.VI_CLASSES``, round 275).  A virtual
    base with a base class of its own is the other case: ``V2 : P`` ends the path
    at ``P``, and ``P``'s ``mdisp`` *is* ``V2``'s offset, so the shallowest-entry
    rule below answers the base inside the base (round 276, see the comment).
    """
    # A virtual base names no offset at all, and the entry that *does* name the
    # offset can be a base inside it: ``V2 : P`` in ``D : virtual V2`` lists
    # ``P`` with ``mdisp`` == ``V2``'s offset, so the shallowest-entry rule
    # below answers ``P`` about a vftable that is ``V2``'s.  The class whose
    # subobject starts at the offset is ``V2`` -- the deepest hop of the path,
    # whose own vftable is the first of the class that carries a path through it
    # (the class's own vftable at 0 carries them all).  Round 276.
    virtual = [position for position, bcd in enumerate(path)
               if getattr(bcd, "pdisp", -1) >= 0]
    if virtual and col is not None:
        #: where each virtual base's own vftable is, from the array itself --
        #: and, separately, which hops the path crosses: two readings, so one of
        #: them failing does not take the other with it
        bca = None
        spots, crosses = [], []
        try:
            bca = col.chd.bca
            offsets = (getattr(bca, "col_offs", None)
                       or sorted(getattr(col, "paths", None) or {}))
            spots = bca.vi_offsets(col, offsets)
        except Exception:
            pass
        hops_of = getattr(bca, "vi_hop_positions", None)
        if hops_of is not None:
            try:
                crosses = hops_of(col, path)
            except Exception:
                crosses = []
        #: a virtual base inside a virtual base puts two hops on one path, so
        #: the vftable is the one of the deepest hop that sits at the offset
        #: (round 279)
        owner = None
        for index, position in crosses:
            if index < len(spots) and spots[index] == offset:
                owner = position
        if owner is not None:
            return path[owner].name
        if not crosses:
            try:
                index, count = bca.vi_hop(col, path)
            except Exception:
                index, count = 0, 0
            if count and index < len(spots) and spots[index] == offset:
                return path[virtual[-1]].name
    for bcd in path[1:]:
        if getattr(bcd, "mdisp", None) == offset:
            return bcd.name
    # no entry names the offset: a virtual base (see above), or a damaged array
    # the parser built a path for anyway -- the deepest name is what is left
    return path[-1].name


def subobject_name(col):
    """``'Base2 at +0x8'`` when the vftable belongs to a base subobject."""
    offset = getattr(col, "offset", 0) or 0
    if not offset:
        return ""
    name = getattr(col, "name", "")
    paths = []
    try:
        paths = col.get_paths_by_offset()
    except Exception:
        pass
    if paths and paths[0]:
        name = _subobject_owner(paths[0], offset, col)
    return "{} at +{:#x}".format(name, offset)


def hierarchy_text(col):
    """``'Derived: Base1, Base2'``, or what the type information knows.

    A class whose binary hierarchy cannot be read (a symbol named the vftable,
    the descriptor was damaged) still has a hierarchy when a PDB brought the
    type in; the text then says where it comes from instead of saying nothing.
    """
    names = hierarchy_names(col)
    head = names[0] if names else getattr(col, "name", "")
    rest = names[1:]
    if rest:
        return "{}: {}".format(head, ", ".join(rest))
    from_types = msvc_rtti.hierarchy_from_types(col)
    if from_types:
        return "{}: {}".format(msvc_rtti.FROM_TYPES_LABEL, from_types)
    return ""


def _note(col, *prefixes, subobject=True):
    """``' (Derived: Base1, Base2; subobject: Base2 at +0x8)'`` or ``''``.

    ``prefixes`` are put in front ("2 virtual methods", ...) so that a comment
    never contains nested parentheses.  ``subobject=False`` drops the last part:
    which subobject's vftable a *function* sits in is a fact about the vftable,
    and the vftable's own comment says it (round 267 -- see
    :func:`collect_roles`).
    """
    parts = list(prefixes) + [hierarchy_text(col)]
    if subobject:
        name = subobject_name(col)
        if name:
            parts.append("subobject: " + name)
    text = "; ".join([part for part in parts if part])
    return " (" + text + ")" if text else ""


# --------------------------------------------------------------------------
# low level helpers
# --------------------------------------------------------------------------
def set_code_comment(ea, text, counters=None):
    """Set a comment on the item at ``ea`` (shown in the disassembly/pseudocode).

    Returns False when a comment of the user is already there, and when the
    database refuses the write: ``ida_bytes.set_cmt()`` answers "success"
    (``bytes.hpp:2283``), so a False is an answer and not something to swallow
    (round 87).
    """
    if counters is None:
        counters = {}
    cmt = _compose(text)
    try:
        old = ida_bytes.get_cmt(ea, False) or ""
    except Exception as e:
        # the existing comment cannot be read, so it cannot be known whether
        # ours would replace the analyst's: nothing is written, and the run
        # says why instead of counting a comment it did not write
        _failed(counters, "comments_failed", "comment at {:#x}".format(ea),
                "the existing comment could not be read, {}: {}".format(
                    type(e).__name__, e))
        return False
    if old == cmt:
        return True
    if old and not is_our_comment(old):
        _count(counters, "skipped")
        return False
    try:
        written = ida_bytes.set_cmt(ea, cmt, False)
    except Exception as e:
        _failed(counters, "comments_failed", "comment at {:#x}".format(ea),
                "{}: {}".format(type(e).__name__, e))
        return False
    if not written:
        # set_cmt() answers "success" (bytes.hpp:2283, the declaration is
        # :2285), and a False is a comment the database refused -- counting it
        # would make the line say "1 data comment" about a place that has none
        # (round 87)
        _failed(counters, "comments_failed", "comment at {:#x}".format(ea),
                "the database refused it (set_cmt answered False)")
        return False
    _count(counters, "comments")
    return True


def set_func_comment(funcea, text, counters=None):
    """Set the non repeatable comment of a function (shown above its pseudocode).

    ``ida_compat.set_func_comment()`` answers whether the comment was written
    (``set_func_cmt_ea()`` is "``\\return`` success", ``funcs.hpp:966``), and
    that answer is what this returns (round 87).
    """
    if counters is None:
        counters = {}
    cmt = _compose(text)
    try:
        in_func = ida_compat.func_start(funcea) != ida_idaapi.BADADDR
    except Exception as e:
        _failed(counters, "func_comments_failed",
                "function comment of {:#x}".format(funcea),
                "the function could not be looked up, {}: {}".format(
                    type(e).__name__, e))
        return False
    if not in_func:
        _failed(counters, "func_comments_failed",
                "function comment of {:#x}".format(funcea),
                "the address is not in a function")
        return False
    try:
        old = ida_compat.get_func_comment(funcea, False)
    except Exception as e:
        _failed(counters, "func_comments_failed",
                "function comment of {:#x}".format(funcea),
                "the existing comment could not be read, {}: {}".format(
                    type(e).__name__, e))
        return False
    if old == cmt:
        return True
    if old and not is_our_comment(old):
        _count(counters, "skipped")
        return False
    try:
        written = ida_compat.set_func_comment(funcea, cmt, False)
    except Exception as e:
        _failed(counters, "func_comments_failed",
                "function comment of {:#x}".format(funcea),
                "{}: {}".format(type(e).__name__, e))
        return False
    if not written:
        # the same answer as above, one API over: set_func_cmt_ea() is
        # "\return success" too (funcs.hpp:966, the declaration is :968), and
        # ida_compat.set_func_comment() passes that bool through (round 87)
        _failed(counters, "func_comments_failed",
                "function comment of {:#x}".format(funcea),
                "the database refused it (set_func_cmt answered False)")
        return False
    _count(counters, "func_comments")
    return True


def set_type_comment(name, text, counters=None):
    """Set the comment of the named type ``name`` (Local Types view)."""
    if counters is None:
        counters = {}
    cmt = _compose(text)
    tif = ida_compat.get_named_tinfo(name)
    if tif is None:
        _failed(counters, "type_comments_failed",
                "type comment of {}".format(name),
                "the type is not in the database")
        return False
    try:
        old = tif.get_type_cmt() or ""
    except Exception as e:
        _failed(counters, "type_comments_failed",
                "type comment of {}".format(name),
                "the existing comment could not be read, {}: {}".format(
                    type(e).__name__, e))
        return False
    if old == cmt:
        return True
    if old and not is_our_comment(old):
        _count(counters, "skipped")
        return False
    try:
        # set_type_cmt() returns a tinfo_code_t (TERR_OK is 0, not False)
        if not ida_compat.terr_ok(tif.set_type_cmt(cmt)):
            _failed(counters, "type_comments_failed",
                    "type comment of {}".format(name),
                    "the type refused it (set_type_cmt)")
            return False
        # persist it (set_type_cmt only changes the in memory type)
        if not ida_compat.save_type(tif, name):
            _failed(counters, "type_comments_failed",
                    "type comment of {}".format(name),
                    "the type could not be saved (save_type)")
            return False
    except Exception as e:
        _failed(counters, "type_comments_failed",
                "type comment of {}".format(name),
                "{}: {}".format(type(e).__name__, e))
        return False
    _count(counters, "type_comments")
    return True


# --------------------------------------------------------------------------
# the individual comments (one helper per kind, annotate() runs them)
# --------------------------------------------------------------------------
def comment_locator(col, counters=None):
    """Comment the complete object locator and the type descriptor of ``col``.

    The fields MSVC always writes (``sig``, a ``cdOffset`` of zero, a self
    pointer that points at the locator) are only named when they deviate, the
    same rule as the text dump.  A vftable that only a symbol names has no
    locator and no type descriptor: there is nothing to comment.
    """
    if not msvc_rtti.has_rtti(col):
        return
    names = hierarchy_names(col)
    hierarchy = ", ".join(names) if len(names) > 1 else ""
    parts = [text for text in (
        msvc_rtti.signature_text(col.sig, 1 if pci_utils.utils.get().x64 else 0),
        "offset {:#x}".format(col.offset),
        msvc_rtti.cd_offset_text(col),
        msvc_rtti.self_text(col)) if text]
    flags = (getattr(col, "flag_names", "") or "").strip()
    if flags:
        parts.append("flags: " + flags)
    if hierarchy:
        parts.append("hierarchy: " + hierarchy)
    set_code_comment(col.ea, "complete object locator of {} ({})".format(
        col.name, ", ".join(parts)), counters)

    if col.tdea != ida_idaapi.BADADDR:
        # the type descriptor stores one thing: the mangled type of the class,
        # so the comment carries it (it is the only handle on a name IDA could
        # not demangle)
        mangled = ""
        td = getattr(col, "td", None)
        if td is not None:
            mangled = getattr(td, "mangled", "") or ""
        set_code_comment(col.tdea, "type descriptor of {}{}".format(
            col.name, msvc_rtti.mangled_note(col.name, mangled)), counters)


def comment_rtti_structures(col, counters=None):
    """Comment the class hierarchy descriptor, the base class array and the base
    class descriptors of ``col`` (the items of the "RTTI" folder and of the
    "hierarchy" folders of the Method Classifier point here)."""
    names = hierarchy_names(col)
    owner = names[0] if names else col.name
    flags = (getattr(col, "flag_names", "") or "").strip()
    # a COL without a class hierarchy descriptor has no further structures to
    # describe (the parser skips such candidates)
    if getattr(col, "chd", None) is None:
        return
    # a descriptor the parser had to reject: say why, and invent neither a
    # count nor a base class array (the array was not read, so its address may
    # not be a structure at all)
    problem = getattr(getattr(col, "chd", None), "problem", "") or ""
    if col.chdea != ida_idaapi.BADADDR:
        if problem:
            details = ["ignored, " + problem]
        else:
            # numBaseClasses counts the entries of the base class array (the
            # class itself included), which is what the tree shows
            count = getattr(col, "nb_bases", 0) or len(names)
            details = [_plural(count, "hierarchy entry", "hierarchy entries")]
            if col.bcaea != ida_idaapi.BADADDR:
                details.append("BCA {:#x}".format(col.bcaea))
            if flags:
                details.append("flags: " + flags)
        from_types = msvc_rtti.hierarchy_from_types(col)
        if from_types:
            details.append("{}: {}".format(msvc_rtti.FROM_TYPES_LABEL, from_types))
        set_code_comment(col.chdea,
                         "class hierarchy descriptor of {} ({})".format(
                             owner, ", ".join(details)), counters)
    if col.bcaea != ida_idaapi.BADADDR and not problem:
        # the array has one entry per subobject: keep the duplicates
        text = "base class array of {}: {}".format(
            owner, ", ".join(hierarchy_names(col, unique=False)))
        # the entries the array could not give belong to this comment: the
        # names above are fewer than the descriptor's count, and nothing else in
        # the database says why
        skipped = msvc_rtti.bca_skipped_text(col)
        if skipped:
            text += "; skipped: " + skipped
        set_code_comment(col.bcaea, text, counters)
    try:
        bcds = list(col.bases)
    except Exception:
        bcds = []
    for bcd in bcds:
        ea = getattr(bcd, "ea", ida_idaapi.BADADDR)
        if ea == ida_idaapi.BADADDR or ea is None:
            continue
        details = [msvc_rtti.pmd_text(bcd)]
        for text in (msvc_rtti.contained_text(bcd), msvc_rtti.attributes_text(bcd)):
            if text:
                details.append(text)
        if getattr(bcd, "chdea", ida_idaapi.BADADDR) not in (
                ida_idaapi.BADADDR, col.chdea):
            details.append("CHD {:#x}".format(bcd.chdea))
        if getattr(bcd, "name", None) == owner:
            text = "class hierarchy entry of {} ({})".format(owner, ", ".join(details))
        else:
            text = "base class {} of {} ({})".format(bcd.name, owner, ", ".join(details))
        set_code_comment(ea, text, counters)


def in_a_function(ea):
    """True when ``ea`` is inside a function (a reference from code)."""
    try:
        return ida_compat.func_start(ea) != ida_idaapi.BADADDR
    except Exception:
        return True


def comment_vftable(col, counters=None):
    """Comment the RTTI pointer in front of the vftable and every instruction
    that loads the vftable address (the possible constructors/destructors).

    A reference from data is not a constructor: it is a pointer that happens to
    hold the vftable address (a static object, a table), and the comment says
    so.  The structures of the class itself are never overwritten by a
    reference comment.
    """
    methods = _plural(len(col.vfeas), "virtual method")
    pure = getattr(col, "pure_virtual_count", 0) or 0
    if pure:
        methods += ", {} pure".format(pure)
    # a vftable that only a symbol names has no RTTI pointer in front of it:
    # the address would either be something else or the first slot, whose own
    # comment names the class already -- so nothing is invented here
    if msvc_rtti.has_rtti(col):
        set_code_comment(col.col_ptr_ea, "vftable of {}{}".format(
            col.name, _note(col, methods)), counters)

    # the addresses of this class' own structures: a reference comment must not
    # replace the description of a structure
    structures = {getattr(col, "ea", None), getattr(col, "tdea", None),
                  getattr(col, "chdea", None), getattr(col, "bcaea", None)}
    try:
        structures.update(bcd.ea for bcd in col.bases)
    except Exception:
        pass

    for refea in getattr(col, "refaddrs", []):
        if refea in structures:
            continue
        if in_a_function(refea):
            text = "vftable of {}{}".format(
                col.name, _note(col, "possible constructor/destructor"))
        else:
            text = "pointer to the vftable of {}{}".format(col.name, _note(col))
        set_code_comment(refea, text, counters)


def comment_slots(vtable, col, ptr_size, counters=None):
    """Comment every virtual method slot of ``vtable``."""
    # a class with several vftables (multiple inheritance) has one vftable per
    # base subobject: name the offset so that the slots of the two vftables can
    # be told apart
    offset = getattr(col, "offset", 0) or 0
    whose = "{} vtable".format(col.name)
    if offset:
        whose += " (+{:#x})".format(offset)
    for i, vfea in enumerate(col.vfeas):
        pure = " [pure]" if msvc_rtti.is_pure_virtual(vfea) else ""
        set_code_comment(vtable + i * ptr_size, "{} slot {}: {}{}".format(
            whose, i, msvc_rtti.func_name(vfea) or hex(vfea), pure), counters)


def collect_roles(col, roles):
    """Remember the function comments ``col`` needs.

    They are written once at the end, because a function can be a virtual
    method of one class and a constructor candidate of another one: one comment
    lists both roles.

    A role is a *class*, not a subobject.  The note of a class's own vftable
    carries "subobject: Base2 at +0x8" so that the two vftables of a
    many-inheritance class can be told apart -- and a function can be the slot of
    both of them (one implementation, two subobjects), which wrote the class into
    the same comment twice: "virtual method of Derived (...); virtual method of
    Derived (...; subobject: Base2 at +0x8)".  Two things were wrong with that.
    The second line adds nothing a reader did not just read, and the roles are
    what :data:`MAX_ROLES` counts, so a class with three subobjects could spend
    the whole comment on one name and push a *different* class into "and N more"
    -- a comment that hides a class it had room for (round 267, found by taking
    the "already listed" side of the guard below, which no run had taken).
    """
    for vfea in col.vfeas:
        if msvc_rtti.is_pure_virtual(vfea):
            # the CRT's pure call stub is shared by every abstract class: a
            # comment listing all of them is useless (and would be huge), the
            # slot comment already marks it
            continue
        text = "virtual method of {}{}".format(col.name,
                                              _note(col, subobject=False))
        roles.setdefault(vfea, [])
        if text not in roles[vfea]:
            roles[vfea].append(text)
    for refea in col.refeas:
        text = "possible constructor/destructor of {}{}".format(
            col.name, _note(col, subobject=False))
        roles.setdefault(refea, [])
        if text not in roles[refea]:
            roles[refea].append(text)


def write_function_comments(roles, counters=None):
    """Write the function comments collected by :func:`collect_roles`."""
    for funcea, texts in roles.items():
        if len(texts) > MAX_ROLES:
            # a shared MFC/STL method would otherwise produce hundreds of names
            texts = texts[:MAX_ROLES] + ["and {} more".format(len(texts) - MAX_ROLES)]
        set_func_comment(funcea, "; ".join(texts), counters)


# --------------------------------------------------------------------------
# the annotation itself
# --------------------------------------------------------------------------
def annotate(result, funcs=True, code=True, slots=True, types=True):
    """Annotate the database for the parsed RTTI data in ``result``.

    ``funcs`` adds function comments, ``code`` adds item comments (vftable
    pointer, locator, type descriptor, vftable reference), ``slots`` adds a
    comment per virtual method slot and ``types`` documents the RTTI
    structures.  Returns a dictionary of counters.
    """
    counters = {}
    if not result:
        return counters

    u = pci_utils.utils.get()
    roles = {}

    for vtable, col in result.items():
        if not getattr(col, "name", None):
            continue            # a candidate without a class name: nothing to say
        if code:
            comment_locator(col, counters)
            comment_rtti_structures(col, counters)
            comment_vftable(col, counters)
        if slots:
            comment_slots(vtable, col, u.PTR_SIZE, counters)
        if funcs:
            collect_roles(col, roles)

    if funcs:
        write_function_comments(roles, counters)
    if types:
        for name, text in TYPE_COMMENTS:
            set_type_comment(name, text, counters)

    return counters


def format_counters(counters):
    """Human readable one line summary of an :func:`annotate` result.

    What is zero is left out: a run that skipped nothing does not mention
    skipping, and a run that only wrote function comments does not say that it
    wrote no data comments.  A comment IDA refused to write is named
    (``2 comments could not be written``), and a run that wrote nothing because
    every write was refused says only that -- it must not read like a run with
    nothing to do.
    """
    if not counters:
        return ""
    parts = []
    for key, label in (("comments", "data comments"),
                       ("func_comments", "function comments"),
                       ("type_comments", "type comments")):
        if counters.get(key):
            parts.append("{} {}".format(counters[key], label))
    # a write that was refused is not part of "added": say it, or the line
    # claims a run that wrote less than it tried to
    failed = sum(counters.get(key, 0) for key in
                 ("comments_failed", "func_comments_failed",
                  "type_comments_failed"))
    if not parts and not failed:
        return ""
    text = "added " + ", ".join(parts) if parts else ""
    skipped = counters.get("skipped", 0)
    if skipped:
        text += ("; " if text else "") + "{} left untouched".format(
            _plural(skipped, "existing comment"))
    if failed:
        text += ("; " if text else "") + "{} could not be written".format(
            _plural(failed, "comment"))
    return text
