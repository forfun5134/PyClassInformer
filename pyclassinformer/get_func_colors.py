import ida_kernwin
import ida_funcs
import ida_idaapi

ida_idaapi.require("pyclassinformer")
ida_idaapi.require("pyclassinformer.qtutils")
ida_idaapi.require("pyclassinformer.ida_compat")
import pyclassinformer.qtutils as qtutils
import pyclassinformer.ida_compat as ida_compat

DEFAULT_GEN_COLOR = 0xffffffff
DEFAULT_LIB_COLOR = 0xffffffe9
DEFAULT_LIB_COLOR_DARK = 0xff685328


#: a chooser read the kernel answered `False` for is worth one line per database
#: and not one per run (round 100; round 137 made the flags per database, and
#: round 140 found this one still a module-level list)
_CHOOSER_REFUSED = ida_compat.SaidOnce()


def _chooser_refused(chooser, what):
    """Say once that the rows of the chooser could not be read.

    `get_chooser_rows()` documents ``\\return Success`` (kernwin.hpp:7460) and
    fills its out-parameter with "one entry per returned row" (:7457): a `False`
    is a read that did not happen, not a chooser with no rows, and the vector
    then holds whatever the call before it left there.
    """
    if "said" in _CHOOSER_REFUSED:
        return
    _CHOOSER_REFUSED.add("said")
    print("[PyClassInformer] Warning: the rows of the {} chooser could not be "
          "read (get_chooser_rows() answered False for {}), so this run uses "
          "IDA's default colors.".format(chooser, what))


def get_chooser_data(chooser="Functions"):
    """The rows of the Functions chooser (IDA 8.4 or later), or ``None``.

    Both calls are read, not only their exceptions: a `False` from either means
    the vector does not hold the chooser's rows -- from the probe it holds
    nothing, from ``GCRF_ALL`` it still holds the single row of the probe -- and
    the answer is `None`, which the caller already treats as "no chooser" and
    falls back to the theme's default colors (round 100).  An *empty* answer to
    the probe is not a failure: that is how this plugin has always read a
    chooser with no rows (and how it skips the 9.3 `GCRF_ALL` crash below).
    """
    cri = ida_kernwin.chooser_row_info_vec_t()
    if not ida_kernwin.get_chooser_rows(cri, chooser, 0):
        _chooser_refused(chooser, "row 0")
        return None
    if cri.size() == 0:
        # for IDA 9.3
        # The version might have a bug and it crashes when calling
        # get_chooser_rows with GCRF_ALL
        # To avoid that, return None if the first line returns empty.
        return None
    if not ida_kernwin.get_chooser_rows(cri, chooser, ida_kernwin.GCRF_ALL):
        _chooser_refused(chooser, "every row")
        return None
    return cri


def get_func_color(cri, ea):
    """The color IDA uses for the function at ``ea``, or -1.

    Every cell of a row is tried: the Functions chooser has been rearranged
    between IDA versions (and the user can rearrange it), so the index of the
    address column is not something to rely on.  A cell that is not a hex
    number (a name, a segment, a demangled signature) simply does not parse.
    """
    if ea is None:
        return -1
    for r in cri:
        for text in getattr(r, "texts", ()) or ():
            try:
                fea = int(text, 16)
            except (ValueError, TypeError):
                continue
            if fea == ea:
                attrs = getattr(r, "attrs", None)
                return getattr(attrs, "color", -1) if attrs is not None else -1
    return -1


def get_func_ea(n):
    """The address of function number ``n`` (0..get_func_qty()-1).

    ``getn_func()`` is ``IDA_DEPRECATED`` in 9.5 (``funcs.hpp:343``) because it
    hands out a ``func_t *``; the documented replacement is
    ``get_func_ea_by_num()`` (``funcs.hpp:865``).  That one returns an address
    and the flags are read with ``get_func_flags()`` (``funcs.hpp:884``), which
    is not deprecated.  Older IDAs only have ``getn_func()``.
    """
    getter = getattr(ida_funcs, "get_func_ea_by_num", None)
    if getter is not None:
        return getter(n)
    f = ida_funcs.getn_func(n)
    return f.start_ea if f is not None else ida_idaapi.BADADDR


def get_libfunc():
    """The address of the first function IDA marks as library code, or None."""

    for n in range(ida_funcs.get_func_qty()):
        ea = get_func_ea(n)
        if ida_funcs.get_func_flags(ea) & ida_funcs.FUNC_LIB:
            return ea
    return None


def get_genfunc():
    """The first function that is neither library, Lumina nor a thunk.

    Those are the functions IDA paints with its normal (user code) color, so the
    row of this function shows what the user color is.
    """
    for n in range(ida_funcs.get_func_qty()):
        ea = get_func_ea(n)
        flags = ida_funcs.get_func_flags(ea)
        if not flags & ida_funcs.FUNC_LIB and not flags & ida_funcs.FUNC_LUMINA and not flags & ida_funcs.FUNC_THUNK:
            return ea
    return None


def default_colors():
    """The built-in ``(user, library)`` colors, aware of the dark theme.

    They are what PyClassInformer uses when the Functions chooser cannot be
    read, so the dark theme color has to be chosen here as well.
    """
    lib = DEFAULT_LIB_COLOR
    try:
        if qtutils.dark_mode_checker_t.is_dark_mode():
            lib = DEFAULT_LIB_COLOR_DARK
    except Exception:
        pass
    return DEFAULT_GEN_COLOR, lib


def get_gen_lib_func_colors():
    """Return the colors IDA uses for user and library functions."""
    cri = None
    try:
        # IDA 8.4 or later only has chooser_row_info_vec_t and get_chooser_rows
        cri = get_chooser_data()
    except AttributeError:
        cri = None
    except Exception:
        cri = None

    gen_func_color = -1
    lib_func_color = -1

    if cri is not None:
        try:
            gen_func_color = get_func_color(cri, get_genfunc())
        except Exception:
            gen_func_color = -1
        try:
            lib_func_color = get_func_color(cri, get_libfunc())
        except Exception:
            lib_func_color = -1

    # if something is wrong, set default colors (the library one depends on the
    # theme, so both come from the same place)
    if gen_func_color < 0 or lib_func_color < 0:
        def_gen, def_lib = default_colors()
        if gen_func_color < 0:
            gen_func_color = def_gen
        if lib_func_color < 0:
            lib_func_color = def_lib

    return gen_func_color, lib_func_color


#print([hex(x) for x in get_gen_lib_func_colors()])
