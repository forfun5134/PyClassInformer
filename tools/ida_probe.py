"""The open questions of `docs/real-ida-checks.md`, as one script to run inside IDA.

`docs/real-ida-checks.md` has rows for everything only a real IDA can answer, and
§6 of `docs/inventory.md` names the six of them that are still open as *doubts*
about this code.  A row is prose a person has to turn into a session; this file
is that session, once, in the form of evidence: run it with *File > Script file*
in a database that has MSVC RTTI, and paste what it prints into the row it names.

What it is not: a test.  Nothing here asserts.  A probe prints the values the
code branches on, and its third line is always the row it answers, so a report
can be filed without guessing which question was asked.

Each probe is wrapped: a question that cannot be answered in this database says
why -- an import that is not there, a call that raised, a name that IDA does not
have -- and the next probe still runs, because the session is worth more than
one answer.

The offline suite holds three things about this file, without IDA:
`tests/test_ida_probes.py` compiles it, holds that every ``row 9.x`` it names is
a row of the checklist, and holds that every row §6 names is probed here -- so a
doubt cannot be added to the table without the evidence standing next to it.
"""

import sys
import traceback


def _say(row, text):
    """One line of evidence, prefixed with the row it belongs to."""
    print("[row {}] {}".format(row, text))


def probe(row):
    """Run one question and report it, whatever happens."""

    def wrap(function):
        def run():
            print("\n== row {} : {}".format(row, function.__doc__.splitlines()[0]))
            try:
                function()
            except Exception:
                _say(row, "the probe itself failed in this session:")
                traceback.print_exc()
            return None
        run.row = row
        return run
    return wrap


@probe("9.37")
def probe_chooser_rows():
    """Does `get_chooser_rows(GCRF_ALL)` answer on this IDA?"""
    import ida_kernwin
    _say("9.37", "kernel version: {}".format(ida_kernwin.get_kernel_version()))
    _say("9.37", "GCRF_ALL present: {}".format(hasattr(ida_kernwin, "GCRF_ALL")))
    _say("9.37", "get_chooser_rows present: {}".format(
        hasattr(ida_kernwin, "get_chooser_rows")))
    # the call the guard in get_func_colors.py:59 makes, on the chooser of the
    # Functions window -- the one the plugin reads the colours from
    chooser = ida_kernwin.get_chooser_obj("Functions")
    _say("9.37", "chooser object: {!r}".format(chooser))
    if chooser is None:
        _say("9.37", "no Functions chooser in this session; open it and run again")
        return
    rows = ida_kernwin.get_chooser_rows(chooser, ida_kernwin.GCRF_ALL)
    _say("9.37", "get_chooser_rows() answered: {}".format(rows))


@probe("9.39")
def probe_apply_tinfo():
    """Does `apply_tinfo(ea, tif, TINFO_DEFINITE)` refuse a type it should take?"""
    import ida_kernwin
    import ida_typeinf
    ea = ida_kernwin.get_screen_ea()
    tif = ida_typeinf.tinfo_t()
    found = tif.get_named_type(None, "RTTICompleteObjectLocator")
    _say("9.39", "cursor at: {:#x}, the structure found: {}".format(ea, found))
    if not found:
        _say("9.39", "run the plugin first: the RTTI structures are its")
        return
    _say("9.39", "apply_tinfo(TINFO_DEFINITE): {}".format(
        ida_typeinf.apply_tinfo(ea, tif, ida_typeinf.TINFO_DEFINITE)))
    _say("9.39", "apply_tinfo(0): {}".format(ida_typeinf.apply_tinfo(ea, tif, 0)))


@probe("9.68")
def probe_dock_pos():
    """What does a second `set_dock_pos()` answer?"""
    import ida_kernwin
    widget = ida_kernwin.open_navband_window(ida_kernwin.get_screen_ea(), 0)
    _say("9.68", "the navband widget: {!r}".format(widget))
    for attempt in (1, 2):
        _say("9.68", "set_dock_pos() #{}: {}".format(
            attempt, ida_kernwin.set_dock_pos("Functions", "IDA View-A",
                                              ida_kernwin.DP_RIGHT)))


@probe("9.89")
def probe_reapply_structs():
    """Is a structure IDA accepted applied on the second pass?"""
    import ida_typeinf
    for name in ("RTTICompleteObjectLocator", "RTTIClassHierarchyDescriptor",
                 "RTTITypeDescriptor", "RTTIBaseClassDescriptor"):
        tid = ida_typeinf.get_named_type_tid(name)
        _say("9.89", "{}: {}".format(name, "present" if tid != -1 else "absent"))
    _say("9.89", "now delete one of them in *Local types* and run the plugin again")


@probe("9.90")
def probe_prefix_guess():
    """Which class does the classifier give a symbol whose name fits two prefixes?"""
    import ida_name
    import idautils
    names = [ida_name.get_name(ea) for ea in idautils.Functions()]
    mangled = [name for name in names if name and name.startswith("?")]
    _say("9.90", "{} functions, {} of them mangled".format(len(names), len(mangled)))
    for name in mangled[:15]:
        _say("9.90", "  {}".format(name))
    _say("9.90", "compare these with the class names of the JSON report: the row")
    _say("9.90", "asks which of two prefixes that fit the guess picked")


@probe("9.91")
def probe_half_read_locator():
    """What does the plugin do with a locator whose bytes cannot be read?"""
    import ida_bytes
    import ida_kernwin
    ea = ida_kernwin.get_screen_ea()
    fields = [ida_bytes.get_32bit(ea + 4 * index) for index in range(6)]
    _say("9.91", "six dwords at the cursor: {}".format(
        ["{:#x}".format(value) for value in fields]))
    _say("9.91", "signature (x64 wants 1, x86 wants 0), then offset, cdOffset,")
    _say("9.91", "pTypeDescriptor, pClassDescriptor, pSelf -- undefine these bytes")
    _say("9.91", "and run the plugin: nothing may be reported for this vftable")


PROBES = (probe_chooser_rows, probe_apply_tinfo, probe_dock_pos,
          probe_reapply_structs, probe_prefix_guess, probe_half_read_locator)


def main(argv=None):
    print("PyClassInformer: the open questions of docs/real-ida-checks.md")
    print("nothing here asserts; paste each [row 9.x] block into its row")
    for run in PROBES:
        run()
    print("\n== done: 6 rows.  Row 9.68 needs a database with the plugin's")
    print("   widget docked; the rest need MSVC RTTI in the binary.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
