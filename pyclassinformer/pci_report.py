"""Machine readable and human readable exports of the parsed RTTI data.

Everything in this module is UI independent (except for the file dialog in
:func:`export`), so it can be used from scripts::

    import pyclassinformer.pyclassinformer as pci
    result = pci.run_pci(config=None)          # or use rtti_parser.run()
    pyclassinformer.pci_report.export(result, "/tmp/report.json")

The JSON/CSV layouts are described in the README.
"""

import csv
import io
import json
import os
import time

import ida_idaapi
import ida_name
import ida_nalt

ida_idaapi.require("pyclassinformer")
ida_idaapi.require("pyclassinformer.pci_utils")
ida_idaapi.require("pyclassinformer.msvc_rtti")
import pyclassinformer.pci_utils as pci_utils
import pyclassinformer.ida_compat as ida_compat
import pyclassinformer.msvc_rtti as msvc_rtti
import pyclassinformer.pci_config as pci_config

#: bumped whenever the JSON/CSV layout changes incompatibly
#: 2: ``summary.class_names`` was removed (it always equalled ``classes``),
#:    ``scanned_ranges`` was added (the ranges the text summary prints) and the
#:    misspelled key ``referers`` became ``referrers``
#: 3: ``col``, ``col_ptr``, ``signature`` and ``type_descriptor.ea`` are
#:    ``null`` for a vftable that only a symbol names (the binary has no RTTI
#:    for it), and ``hierarchy_from_types`` was added (the base classes a PDB
#:    knows when the binary has no hierarchy)
#: 4: ``summary.from_symbols`` counts the vftables of such rows
#: 5: ``summary.hierarchy_from_types`` counts the classes whose base classes
#:    came from the type information
#: 6: ``library_state`` (the JSON's answer to "is this a library class?" used
#: to be a boolean that said "no" for a class that was never classified)
#: 7: ``class_hierarchy_descriptor.problem`` (why a hierarchy was ignored) and
#:    ``base_class_array_problems`` (the base classes an array could not give)
#: 8: ``scanned_ranges`` is what the run looked at; it used to list every data
#:    range, which is more than the default ".rdata only" search reads
#: 9: ``symbol_vftables_skipped`` counts the vftables that only a symbol named
#:    and that the run had to drop (no readable method, or it raised); the
#:    message channel names them and nothing else said the list was short
#: 10: the same list now carries the address, the class and the symbol of each
#:    dropped vftable (a count cannot be looked up), and
#:    ``structure_check_failed`` says that the method lists may be too long
#: 11: ``method_walk_stopped_at`` says *why* it stopped (``reason``: a slot IDA
#:    has not made code, or the 8192-slot limit, with ``max_entries``): a capped
#:    list used to be message-only, so a report could not tell it from a
#:    complete one
#: 12: every surface says it: the CSV appends ``Walk Stop Reason`` (the same
#:    two words as the JSON's ``reason``), and the summary counts the short
#:    method lists (``method_lists_stopped``, ``method_lists_capped``).  The
#:    text summary also names the two facts of the run that no counter of the
#:    result can hold: the vftables a symbol named that were not reported, and
#:    whether the end of every vftable could be checked against the types
#: 13: the end check that failed can be looked up: ``end_check_failed_at`` per
#:    row (slot and exception) and ``End Check Problem`` in the CSV, because
#:    the run-level ``structure_check_failed`` of version 10 said only that one
#:    row *somewhere* may have a method list that is too long
FORMAT_VERSION = 13

#: version of the plugin, reported in the JSON export
PLUGIN_VERSION = "1.1"

#: the result of the last run, used by the export actions, with the database it
#: belongs to: ``database_key()`` of the session at the time of the run
#: (round 139)
LAST_RESULT = {"result": None, "time": None, "database": None}

#: the JSON file this plugin wrote or read last, and when.  The import entry
#: offers its name in the file dialog, so the report that was just exported is
#: one Enter away instead of a file to find again (round 92).  ``pci_port``
#: shares this record -- it is one question ("which JSON did we use last?"),
#: not two, and its own ``LAST_PATH`` is this same dictionary.
LAST_PATH = {"path": "", "time": None}


def remember_path(path):
    """Record the JSON file the plugin just wrote or read."""
    LAST_PATH["path"] = path
    LAST_PATH["time"] = time.time()

#: Columns of the main chooser.  ``chcol`` is the ida_kernwin.Choose.CHCOL_*
#: suffix used by the chooser; the same order is used for the CSV export.
COLUMNS = (
    {"key": "vftable", "title": "Vftable", "width": 10, "chcol": "EA"},
    {"key": "symbol", "title": "Symbol", "width": 24, "chcol": "PLAIN"},
    {"key": "methods", "title": "Methods", "width": 4, "chcol": "DEC"},
    {"key": "flags", "title": "Flags", "width": 4, "chcol": "PLAIN"},
    {"key": "type", "title": "Type", "width": 30, "chcol": "PLAIN"},
    {"key": "hierarchy", "title": "Hierarchy", "width": 40, "chcol": "PLAIN"},
    {"key": "offset", "title": "Offset", "width": 4, "chcol": "HEX"},
    {"key": "hierarchy_order", "title": "Hierarchy Order", "width": 40, "chcol": "PLAIN"},
    {"key": "bases", "title": "Entries", "width": 7, "chcol": "DEC"},
    {"key": "pure", "title": "Pure", "width": 4, "chcol": "DEC"},
    {"key": "refs", "title": "Ctors", "width": 4, "chcol": "DEC"},
    {"key": "lib", "title": "Lib", "width": 7, "chcol": "PLAIN"},
    {"key": "col", "title": "COL", "width": 10, "chcol": "EA"},
    {"key": "td", "title": "TD", "width": 10, "chcol": "EA"},
    {"key": "chd", "title": "CHD", "width": 10, "chcol": "EA"},
    #: the base class array is the last address of the hierarchy: COL -> CHD ->
    #: BCA -> BCD.  Appended (not inserted) so that the index of every older
    #: column, and therefore every existing CSV reader, stays valid.
    {"key": "bca", "title": "BCA", "width": 10, "chcol": "EA"},
    #: where the method walk stopped too early: the "Methods" cell is then short
    #: and this cell is the only thing in the list that says so (empty when the
    #: list is complete).  Appended after `BCA` -- the index of every older
    #: column stays valid
    {"key": "walk_stopped", "title": "Walk Stopped At", "width": 14, "chcol": "EA"},
)

#: Facts the CSV export adds after the columns of the list.  The list is a
#: narrow view that is read one row at a time; a file is read by a script, so it
#: also carries the facts that would otherwise have to be recomputed (the RVA
#: needs the image base), looked up in the JSON (the owning class of a
#: subobject vftable, the mangled type descriptor) or cannot be seen at all (the
#: COL signature, the cdOffset, the base classes that came from a PDB).
#:
#: They are *appended*: every column of the list keeps its index, so a script
#: that reads the CSV by position keeps working and only gains fields at the
#: end.  ``abstract`` is not among them: it is ``pure > 0`` (msvc_rtti's
#: ``is_abstract``), and the ``Pure`` column already says that.
CSV_EXTRA_COLUMNS = (
    {"key": "rva", "title": "RVA", "width": 10},
    {"key": "owner", "title": "Owner", "width": 24},
    {"key": "mangled", "title": "Mangled", "width": 30},
    {"key": "signature", "title": "Signature", "width": 4},
    {"key": "cd_offset", "title": "CD Offset", "width": 8},
    {"key": "hier_from_types", "title": "Hier. From Types", "width": 30},
    {"key": "chd_problem", "title": "CHD Problem", "width": 24},
    {"key": "bca_skipped", "title": "BCA Skipped", "width": 30},
    #: why the "Walk Stopped At" cell of the row is filled, in the words of the
    #: JSON (``no_code`` or ``limit``): the cell is an address either way, so a
    #: script that reads the file could not tell a cut list from a stopped walk
    {"key": "walk_stop_reason", "title": "Walk Stop Reason", "width": 8},
    #: where the end-of-vftable check raised for this row (the slot and the
    #: exception): the method list of the row may then include slots that belong
    #: to the next structure, which is the one way a list can be too *long*
    {"key": "end_check_problem", "title": "End Check Problem", "width": 30},
)

#: the header of the CSV export, in order
CSV_COLUMNS = COLUMNS + CSV_EXTRA_COLUMNS


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------
def get_utils():
    return pci_utils.utils.get()


def _flag_names(attributes, table):
    """Flag names of a field as a list (the JSON form of ``MULTINH|VIRTINH``)."""
    text = msvc_rtti.flags_to_names(attributes, table)
    return text.split("|") if text else []


def _addr(ea):
    """``0x140003000``, or an empty cell when there is no such structure.

    ``hex()`` writes the same number whatever the pointer width of the
    database is, which is why the ``u`` this used to take was never read
    (round 166).
    """
    if ea is None or ea == ida_idaapi.BADADDR:
        return ""
    return hex(ea)


def _owner_name(col, data):
    """The class that owns the vftable: the one the locator names.

    The same call the JSON makes, so the two exports cannot disagree about it.
    """
    return col.get_owner_name(data)


def _hex(value):
    """``0x1234``, or an empty cell when ``value`` is None or unknown."""
    if value is None or value == ida_idaapi.BADADDR:
        return ""
    return hex(value)


def sorted_vftables(result):
    """Deterministic iteration order: by class name, then by vftable address."""
    return [ea for ea, _ in sorted(result.items(), key=lambda kv: (kv[1].name or "", kv[0]))]


def hierarchy_summary(col, data, u=None):
    """``Dog: Animal, NS::Base`` style description of the base classes.

    The entries are the classes that share this vftable: the class itself
    first, except for the vftable of a base subobject (multiple inheritance),
    where the owning base class comes first.  Both cases are handled.
    """
    if u is None:
        u = get_utils()
    try:
        bases = u.get_col_bases(col, data)
    except Exception:
        bases = []

    names = [b.name for b in bases]
    head = col.name
    if names and names[0] != head:
        head = names[0]
    rest = names[1:]

    if not rest:
        return head
    return "{}: {}".format(head, ", ".join(rest))


def hierarchy_order(col):
    """``A (0,-1,0) -> B (0,0,0)`` style description of the hierarchy paths.

    The chooser column, the text report and the annotation all show the paths
    the parser built, so the description is taken from the COL itself instead
    of being formatted a second time here.
    """
    try:
        return col.get_hierarchy_order()
    except Exception:
        return ""


def row_values(col, data, u=None, vftable=None, columns=None):
    """Return the display strings of one vftable, in ``columns`` order.

    ``columns`` defaults to :data:`COLUMNS` (the list); the CSV export passes
    :data:`CSV_COLUMNS`, which appends the facts only a file needs.
    """
    if u is None:
        u = get_utils()
    if columns is None:
        columns = COLUMNS
    has_rtti = msvc_rtti.has_rtti(col)
    values = {
        "vftable": hex(vftable) if vftable is not None else "",
        # the name IDA shows for the vftable: the same string as the JSON's
        # "symbol", so a spreadsheet row can be found in the disassembly
        "symbol": (ida_name.get_name(vftable) or "") if vftable is not None else "",
        "methods": "{}".format(len(col.vfeas)),
        "flags": col.flags,
        "type": col.name,
        "hierarchy": hierarchy_summary(col, data, u),
        "offset": hex(col.offset),
        "hierarchy_order": hierarchy_order(col),
        "bases": "{}".format(col.nb_bases),
        "pure": "{}".format(col.pure_virtual_count),
        "refs": "{}".format(len(col.refeas)),
        # lib / user / unknown, the same three words as the JSON's library_state
        "lib": msvc_rtti.library_state(col),
        # a vftable that only a symbol names has no structures: no address is
        # invented for them, the cells stay empty like the word is absent
        "col": _addr(col.ea),
        "td": _addr(col.tdea),
        "chd": _addr(col.chdea),
        # the base class array is the last address of the hierarchy.  A reported
        # COL always has a hierarchy descriptor, and a CHD always reads a
        # pBaseClassArray (a COL with a NULL one is not reported at all), so this
        # is never empty -- like CHD, the address is shown even when the array
        # itself turned out not to be mapped
        "bca": _addr(col.bcaea),
        # ---- the appended CSV-only columns ----
        # the vftable relative to the image base: the number a PDB, dumpbin or
        # another disassembler prints, so a row can be matched without arithmetic
        "rva": _hex(msvc_rtti.rva(vftable)) if vftable is not None else "",
        # the class that owns the vftable: the class itself, or the base class
        # of a subobject (the "Type" cell is the complete object)
        "owner": _owner_name(col, data),
        # the type descriptor's mangled name: the string the binary (and a PDB)
        # uses, which the demangled class name cannot be turned back into
        "mangled": (col.td.mangled or "") if col.td else "",
        # the COL fields: empty for a vftable that only a symbol names, because
        # there is no locator to read them from
        "signature": "{}".format(col.sig) if has_rtti else "",
        "cd_offset": _hex(getattr(col, "cdOffset", 0)) if has_rtti else "",
        # the base classes the type information (a PDB) knows, when the binary
        # has no readable hierarchy: the same string the dump prints
        "hier_from_types": msvc_rtti.hierarchy_from_types(col),
        # why the binary's class hierarchy descriptor was ignored ("" when it
        # was read): the dump prints the same words after "ignored, "
        "chd_problem": getattr(col.chd, "problem", "") if col.chd else "",
        # the base class array entries that could not become a base class, with
        # the reason -- the row would otherwise list fewer base classes than
        # "Entries" claims without saying why
        "bca_skipped": msvc_rtti.bca_skipped_text(col),
        "walk_stopped": _addr((msvc_rtti.walk_stopped(vftable, u) or {}).get("slot")),
        # the same two words as the JSON's reason: "" when the list is complete
        "walk_stop_reason": (msvc_rtti.walk_stopped(vftable, u) or {}).get("reason") or "",
        # the one way a method list can be too long: the end could not be
        # checked, so the walk may have run into the next structure.  The note
        # of the run says it once; a file has to say it at the row
        "end_check_problem": _end_check_problem(vftable, u),
    }
    return [values[c["key"]] for c in columns]


# --------------------------------------------------------------------------
# JSON
# --------------------------------------------------------------------------
def vftable_to_dict(col, vtable, data, u=None):
    if u is None:
        u = get_utils()

    d = {
        "vftable": vtable,
        "rva": msvc_rtti.rva(vtable),
        "class": col.name,
        # the class that owns the vftable: the class itself, or the base class
        # of a subobject (the "class" of the COL is the complete object)
        "owner": col.get_owner_name(data),
        # the symbol IDA shows for the vftable (PyClassInformer names it
        # ``vtable__ClassName`` when the database has no name for it)
        "symbol": ida_name.get_name(vtable) or None,
        # the slot in front of the vftable that points at the COL
        "col_ptr": col.col_ptr_ea if msvc_rtti.has_rtti(col) else None,
        # null when the binary has no RTTI for this vftable (a symbol named it)
        "col": col.ea if msvc_rtti.has_rtti(col) else None,
        "signature": col.sig,
        "offset": col.offset,
        "cd_offset": col.cdOffset,
        "self": col.selfea if col.selfea != ida_idaapi.BADADDR else None,
        "type_descriptor": {
            "ea": col.tdea if col.tdea != ida_idaapi.BADADDR else None,
            "mangled": col.td.mangled if col.td else None,
            "demangled": col.td.demangled if col.td else None,
        },
        "class_hierarchy_descriptor": None,
        "flags": col.flags,
        "flag_names": _flag_names(col.chd.attribute if col.chd else 0,
                                  msvc_rtti.CHD_FLAGS),
        "attributes": col.chd.attribute if col.chd else 0,
        "num_base_classes": col.nb_bases,
        # the entries of the array that could not become a base class, by
        # reason (zero when the array was clean); "num_base_classes" is what the
        # descriptor claims, this is what could not be used
        "base_class_array_problems": msvc_rtti.skipped_base_classes(col),
        # "lib", "user" or "unknown": the complete answer.  "library" is kept
        # for readers of older reports and is exactly `library_state == "lib"`
        "library": col.libflag == col.LIBLIB,
        "library_state": msvc_rtti.library_state(col),
        "abstract": col.is_abstract,
        "pure_virtual_methods": col.pure_virtual_count,
        "methods": [{"ea": ea, "name": msvc_rtti.func_name(ea) or "",
                     "pure": msvc_rtti.is_pure_virtual(ea)} for ea in col.vfeas],
        # null when the list is complete; otherwise where the walk stopped and
        # what the slot held: "methods" is short and must not look whole
        "method_walk_stopped_at": _walk_stopped(vtable, u),
        # null when the end of this vftable was checked; otherwise where the
        # check raised and what it raised: the list may include slots of the
        # next structure (``structure_check_failed`` says only that one did)
        "end_check_failed_at": _end_check(vtable, u),
        # functions that load the vftable: the possible ctors/dtors
        "referrers": [{"ea": ea, "name": msvc_rtti.func_name(ea) or ""} for ea in col.refeas],
        # every instruction/pointer that loads the vftable (what the comments
        # of the ctors/dtors are written on)
        "refaddrs": list(col.refaddrs),
        "hierarchy": [],
        # the base classes taken from the type information (a PDB) when the
        # binary has no hierarchy to read; always there, empty when unused
        "hierarchy_from_types": list(getattr(col, "type_bases", ())),
    }

    if col.chd is not None:
        d["class_hierarchy_descriptor"] = {
            "ea": col.chd.ea,
            "signature": col.chd.sig,
            # why the descriptor was ignored ("" when it was read): the same
            # words the dump prints after "ignored, " and the CSV's CHD Problem
            "problem": getattr(col.chd, "problem", ""),
            "attributes": col.chd.attribute,
            "base_class_array": col.chd.bcaea,
        }

    # hierarchy paths that belong to this vftable
    for path in col.get_paths_by_offset():
        d["hierarchy"].append([{
            "class": bcd.name,
            "ea": bcd.ea,
            # position in the base class array
            "index": bcd.index,
            "type_descriptor": bcd.tdea,
            "chd": bcd.chdea if bcd.chdea != ida_idaapi.BADADDR else None,
            "contained": bcd.nb_cbs,
            "depth": bcd.depth,
            "mdisp": bcd.mdisp,
            "pdisp": bcd.pdisp,
            "vdisp": bcd.vdisp,
            "attributes": bcd.attributes,
            "flag_names": _flag_names(bcd.attributes, msvc_rtti.BCD_FLAGS),
        } for bcd in path])

    # every hierarchy path of the class (may contain other vftables' paths).  The
    # key is always there, empty when the hierarchy could not be read: a consumer
    # of the report must not have to know which structures were damaged.
    d["all_hierarchy_paths"] = []
    if col.chd is not None and col.chd.bca is not None:
        for offset in sorted(col.chd.bca.paths):
            for path in col.chd.bca.paths[offset]:
                d["all_hierarchy_paths"].append({
                    "offset": offset,
                    "path": [bcd.name for bcd in path],
                })
    return d


def build_json(result):
    """Return the JSON representation of ``result`` as a string."""
    summary = msvc_rtti.rtti_parser.summarize(result)
    u = get_utils()
    doc = {
        "tool": "PyClassInformer",
        "format_version": FORMAT_VERSION,
        "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "plugin_version": PLUGIN_VERSION,
        "ida_version": "{}.{}".format(*ida_compat.IDA_VERSION),
        "input_file": input_file_name(),
        "imagebase": imagebase(),
        "architecture": architecture(),
        # the ranges the run looked at, merged (the text summary prints the same
        # list): a report that says "no class found" is useless without it.  Not
        # every data range: the default search area is .rdata only, and a report
        # must not claim more than it read
        "scanned_ranges": [[start, end] for start, end in msvc_rtti.scanned_ranges(u)],
        # the vftables that only a symbol named and that were dropped: without
        # this the report lists fewer classes than the PDB names, and nothing in
        # the report says why
        "symbol_vftables_skipped": msvc_rtti.symbol_vftables_skipped(u),
        # true when the end of a vftable could not be checked against the
        # structure types: the method lists above may then include slots of the
        # next structure, which no row can say
        "structure_check_failed": bool(getattr(u, "structure_check_failed", False)),
        "summary": summary,
        "vftables": [vftable_to_dict(result[ea], ea, result, u)
                     for ea in sorted_vftables(result)],
    }
    return json.dumps(doc, indent=2, ensure_ascii=False, sort_keys=False)


def _walk_stopped(vtable, utl):
    """``{"slot", "value", "reason", "max_entries"}`` or ``None``.

    ``reason`` is ``no_code`` (a method slot IDA has not made code) or ``limit``
    (the list was cut at ``max_entries``): the two ways a list can be short.
    """
    stopped = msvc_rtti.walk_stopped(vtable, utl)
    if stopped is None:
        return None
    return {"slot": stopped["slot"], "value": stopped["value"],
            "reason": stopped["reason"], "max_entries": stopped["max_entries"]}


def _end_check(vtable, utl):
    """``{"slot", "error"}`` or ``None`` (see msvc_rtti.end_check_unchecked)."""
    return msvc_rtti.end_check_unchecked(vtable, utl)


def _end_check_problem(vtable, utl=None):
    """``"0x1400030e8: ValueError: ..."`` or ``""`` (the CSV cell)."""
    record = msvc_rtti.end_check_unchecked(vtable, utl)
    if record is None:
        return ""
    slot = record.get("slot")
    return "{} ({})".format(hex(slot) if slot else "unknown slot",
                            record.get("error") or "no exception recorded")


def imagebase():
    try:
        return ida_nalt.get_imagebase()
    except Exception:
        return 0


def architecture():
    """Return the architecture of the database ("x86", "x64", "arm", "arm64"...).

    The bitness alone cannot tell x86 from ARM, so the processor name is used
    when IDA reports one.
    """
    u = get_utils()
    proc = ""
    try:
        import ida_ida
        import pyclassinformer.ida_compat as ida_compat
        proc = ida_compat.as_text(ida_ida.inf_get_procname()).lower()
    except Exception:
        proc = ""
    if proc in ("metapc", "pc", "x86", "80386"):
        return "x64" if u.x64 else "x86"
    if proc.startswith("arm"):
        return "arm64" if u.x64 else "arm"
    if proc:
        return proc
    return "x64" if u.x64 else "x86"


def input_file_name():
    try:
        import pyclassinformer.ida_compat as ida_compat
        return ida_compat.as_text(ida_nalt.get_input_file_path())
    except Exception:
        return ""


# --------------------------------------------------------------------------
# CSV
# --------------------------------------------------------------------------
#: A cell that starts with one of these is a formula in Excel, LibreOffice and
#: Google Sheets -- quoting does not help, the quotes are stripped before the
#: value is evaluated.
_FORMULA_LEAD = "=+-@\t\r"


def _is_plain_number(text):
    """Is ``text`` a number?  A negative number is data, not a formula."""
    try:
        float(text)
    except (TypeError, ValueError):
        return False
    return True


def csv_cell(text):
    """Return ``(cell, escaped)`` for a CSV cell.

    A class name comes from the file under analysis, so it may start with a
    character that a spreadsheet evaluates: a name like ``=cmd|' /C calc'!A0``
    would run a command when the report is opened.  Such a cell is written with
    a leading apostrophe, which every spreadsheet reads as "this is text" --
    the value itself is not changed.  The JSON report is never touched, so a
    tool that wants the exact name has it there.
    """
    if text and text[0] in _FORMULA_LEAD and not _is_plain_number(text):
        return "'" + text, True
    return text, False


def build_csv(result):
    """Return the CSV representation of ``result`` as a string.

    Cells that a spreadsheet would treat as a formula are written with a
    leading apostrophe (see :func:`csv_cell`), and the count is reported, so
    the export is honest about what it changed.
    """
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([c["title"] for c in CSV_COLUMNS])
    u = get_utils()
    escaped = 0
    for ea in sorted_vftables(result):
        row = []
        for value in row_values(result[ea], result, u, vftable=ea,
                                columns=CSV_COLUMNS):
            cell, changed = csv_cell(value)
            if changed:
                escaped += 1
            row.append(cell)
        writer.writerow(row)
    if escaped:
        print("[PyClassInformer] Warning: the CSV report contains {} with a "
              "leading character a spreadsheet treats as a formula; each now has "
              "an apostrophe in front of it. The JSON report is unchanged."
              .format(msvc_rtti.plural(escaped, "cell", "cells")))
    return buf.getvalue()


# --------------------------------------------------------------------------
# text
# --------------------------------------------------------------------------
def build_text(result, summary=True):
    """Return the full textual report (the same text printed to the Output
    window) as a string."""
    parts = []
    if summary:
        parts.append(msvc_rtti.rtti_parser.render_summary(result))
    parts.append(msvc_rtti.rtti_parser.render(result))
    return "".join(parts)


# --------------------------------------------------------------------------
# writing
# --------------------------------------------------------------------------
def _default_name(fmt):
    base = input_file_name()
    if base:
        base = os.path.splitext(os.path.basename(base))[0]
    else:
        base = "rtti"
    return "{}_pci.{}".format(base, fmt)


def write(path, result, fmt=None):
    """Write a report to ``path``.  ``fmt`` is derived from the extension."""
    if fmt is None:
        fmt = os.path.splitext(path)[1].lstrip(".").lower() or "json"
    fmt = fmt.lower()
    if fmt == "json":
        data = build_json(result).encode("utf-8")
        with open(path, "wb") as f:
            f.write(data)
    elif fmt in ("csv",):
        # utf-8-sig so that Excel detects the encoding
        data = build_csv(result).encode("utf-8-sig")
        with open(path, "wb") as f:
            f.write(data)
    elif fmt in ("txt", "text", "md"):
        data = build_text(result).encode("utf-8")
        with open(path, "wb") as f:
            f.write(data)
    else:
        raise ValueError("unsupported report format: {}".format(fmt))
    return path


def export(result, path=None, fmt=None):
    """Export ``result``.

    When ``path`` is None an "ask file" dialog is displayed.  Returns the path
    of the written file, or None when the user canceled / the export failed.
    """
    import ida_kernwin

    if not result:
        print("[PyClassInformer] Nothing to export: no RTTI data.")
        return None

    if path is None:
        if fmt:
            default = _default_name(fmt)
            description = "*.{}".format(fmt)
        else:
            default = _default_name("json")
            description = "*.json;*.csv;*.txt"
        # the third argument is the dialog's title, with a filter in front of a
        # newline (apidoc/ida_kernwin.py:236); a bare mask there is a title of
        # "*.json" and no filter (round 79)
        # the folder of the last export (round 125), if it is known and still
        # there: the dialog opens in it, so a second export is a name and Enter
        folder = pci_config.export_dir()
        if folder:
            default = os.path.join(folder, default)
        path = ida_kernwin.ask_file(
            1, default,
            "FILTER Report files|{}\nExport the RTTI report".format(description))
        if not path:
            return None

    try:
        write(path, result, fmt)
    except Exception as e:
        print("[PyClassInformer] Failed to export the report to {}: {}".format(path, e))
        return None
    print("[PyClassInformer] Report exported to {}".format(path))
    remember_path(path)
    # the next export dialog starts in this folder; a record that cannot be
    # written says so and does not make the export look failed
    pci_config.remember_export(path)
    return path


def remember(result):
    """Store the result of the latest run so the export actions can use it.

    The database it was read from goes with it: a run in another database is not
    this database's RTTI, and the export actions must not hand out that file's
    addresses and classes as if they were this one's (round 139).
    """
    LAST_RESULT["result"] = result
    LAST_RESULT["time"] = time.time()
    LAST_RESULT["database"] = ida_compat.database_key()


def last_result():
    """The result of the last run *of this database*, or ``None``.

    ``LAST_RESULT`` is the session's, and a session can hold several databases:
    opening another one and choosing an export used to hand out the previous
    database's report, and *Save the RTTI names* wrote that file's classes into
    a port file for this one.  The key is ``ida_compat.database_key()`` --
    ``get_path(PATH_TYPE_IDB)``, the "full path of IDB file"
    (loader.hpp:1069-1072, :1064) -- and a result whose key is not the current
    one is not this database's (round 139).  A session where the key cannot be
    asked at all keeps the old behaviour, because every key is ``""``.
    """
    result = LAST_RESULT.get("result")
    if not result:
        return None
    if LAST_RESULT.get("database") != ida_compat.database_key():
        return None
    return result


def no_result_reason():
    """Why :func:`last_result` answered ``None``: ``never``, ``other_database``
    or ``empty``.

    The three are different things to say to an analyst, and only the middle
    one is new: a session that never ran the parser, one whose run was in
    another database (round 139), and one whose run here found no RTTI at all
    -- ``run_pci()`` remembers that as ``None``, so that the export actions do
    not hand out an older run, and a sentence that called it "no earlier run"
    would be wrong.  ``LAST_RESULT["time"]`` is what tells a run from no run
    (round 142).
    """
    if LAST_RESULT.get("time") is None:
        return "never"
    if LAST_RESULT.get("database") != ida_compat.database_key():
        return "other_database"
    return "empty"


def export_last(path=None, fmt=None):
    """Export the report of the last run of this database."""
    result = last_result()
    if not result:
        if LAST_RESULT.get("result"):
            print("[PyClassInformer] Nothing to export: the last run was in "
                  "another database, so this one has no report yet. Run "
                  "PyClassInformer here first.")
        else:
            print("[PyClassInformer] Nothing to export: run PyClassInformer first.")
        return None
    return export(result, path=path, fmt=fmt)
