"""Mock of ida_funcs.

The ``FUNC_*`` flags are the IDA 9.5 ones (``funcs.hpp:112-153``): the mock used
to carry ``FUNC_LUMINA 0x8000`` (which is ``FUNC_TAIL`` in 9.5, the real
``FUNC_LUMINA`` is ``0x10000``) and a ``FUNC_STATIC`` that the SDK does not
define (``FUNC_STATICDEF`` is the 9.5 name).
"""
import image

FUNC_NORET = 0x00000001          # funcs.hpp:112
FUNC_FAR = 0x00000002            # :113
FUNC_LIB = 0x00000004            # :114
FUNC_STATICDEF = 0x00000008      # :116
FUNC_FRAME = 0x00000010          # :118
FUNC_USERFAR = 0x00000020        # :119
FUNC_HIDDEN = 0x00000040         # :121
FUNC_THUNK = 0x00000080          # :122
FUNC_BOTTOMBP = 0x00000100       # :123
FUNC_NORET_PENDING = 0x00000200  # :124
FUNC_SP_READY = 0x00000400       # :126
FUNC_FUZZY_SP = 0x00000800       # :131
FUNC_PROLOG_OK = 0x00001000      # :133
FUNC_PURGED_OK = 0x00004000      # :135
FUNC_TAIL = 0x00008000           # :141
FUNC_LUMINA = 0x00010000         # :144
FUNC_OUTLINE = 0x00020000        # :145
FUNC_REANALYZE = 0x00040000      # :146
FUNC_UNWIND = 0x00080000         # :149
FUNC_CATCH = 0x00100000          # :150
FUNC_OVERSIZED = 0x00200000      # :151
FUNC_RESERVED = 0x8000000000000000  # :153


class func_t(object):
    def __init__(self, start_ea, end_ea, flags=0):
        self.start_ea = start_ea
        self.end_ea = end_ea
        self.flags = flags

    def __repr__(self):
        return "<func_t %#x>" % self.start_ea


def set_func_cmt(f, cmt, rptble):
    """Set the (non)repeatable comment of a function (accepts a func or an ea)."""
    fea = f if isinstance(f, int) else f.start_ea
    image.IMAGE.set_func_cmt(fea, cmt, rptble)
    return True


def get_func_cmt(f, rptble):
    fea = f if isinstance(f, int) else f.start_ea
    return image.IMAGE.get_func_cmt(fea, rptble)


# IDA 9 has the same two calls by address (the func_t * forms are deprecated
# there); the plugin uses these when they exist (see ida_compat.get_func_comment).
# Both take "any address in a function chunk" (funcs.hpp:955-966), so an address
# that is not in a function has no comment and cannot get one -- the func_t *
# forms answer the same way for a null pointer.
def set_func_cmt_ea(ea, cmt, rptble):
    func = get_func(ea)
    if func is None:
        return False
    return set_func_cmt(func, cmt, rptble)


def get_func_cmt_ea(ea, rptble):
    func = get_func(ea)
    if func is None:
        return ""
    return get_func_cmt(func, rptble)


def get_func(ea):
    best = None
    for start, f in image.IMAGE.funcs.items():
        if start <= ea < f.end_ea:
            if best is None or start > best.start_ea:
                best = f
    return best


def get_func_start(ea):
    """``funcs.hpp:822`` -- the start of the function containing ``ea``.

    "If ea is in a tail chunk, returns the owning function's start address.
    \\return function start_ea, or BADADDR if no function at ea" -- the
    documented replacement for the deprecated ``get_func()`` (:326).
    """
    f = get_func(ea)
    return f.start_ea if f is not None else image.BADADDR


def get_func_name(ea):
    """``funcs.hpp:516`` -- the name of the function at ``ea``, or ``""``.

    The C function fills a ``qstring`` and answers with the *length* of the name
    (``:516``), so `no function at this address` is a length of zero -- the empty
    answer, not ``None``.  What the Python wrapper turns that into is not written
    down anywhere in the SDK, and this model used to answer ``None``: the four
    call sites that tested ``is None`` were then testing a shape a real IDA may
    never give them (round 85).
    """
    f = get_func(ea)
    if f is None:
        return ""
    return image.IMAGE.get_name(f.start_ea) or "sub_%X" % f.start_ea


def add_func(ea, end=image.BADADDR):
    """``funcs.hpp:1789`` -- ``add_func(ea_t ea1, ea_t ea2=BADADDR)``.

    "If the function end address is BADADDR, then IDA will try to determine the
    function bounds by calling find_func_bounds()" (:1783-1784) -- so an
    explicit ``end`` is used as given, and the model's stand-in for the
    bounds-finding is a 16 byte function.  The model used to ignore ``end``
    altogether, the same way ``get_chooser_rows()`` ignored ``what`` before
    round 68.
    """
    if get_func(ea) is not None:
        return True
    if end == image.BADADDR or end <= ea:
        end = ea + 0x10
    image.IMAGE.funcs[ea] = func_t(ea, end)
    image.IMAGE.define(ea, image.KIND_CODE, end - ea)
    return True


def get_func_flags(ea):
    """``funcs.hpp:884`` -- the flags of the function chunk at ``ea``, 0 if none."""
    f = get_func(ea)
    return f.flags if f is not None else 0


def set_func_flags(ea, flags):
    """``funcs.hpp:917`` -- write the flags of the chunk that *starts* at ``ea``.

    The header's parameter is "start address of the function chunk" (``:913``),
    which is not what ``get_func_flags()`` takes: that one says "any address in a
    function chunk" (``:881``).  This model accepted any address for both, so a
    call that passed a vftable slot pointing into the middle of a function looked
    exactly like one that passed the function's start (round 84).
    """
    f = image.IMAGE.funcs.get(ea)
    if f is None:
        return False
    f.flags = flags
    return True


def update_func(f):
    image.IMAGE.funcs[f.start_ea] = f
    return True


def get_func_qty():
    return len(image.IMAGE.funcs)


def getn_func(n):
    keys = sorted(image.IMAGE.funcs)
    return image.IMAGE.funcs[keys[n]] if 0 <= n < len(keys) else None


def get_func_ea_by_num(n):
    """``funcs.hpp:865`` -- the address of function number ``n``.

    The documented replacement for ``getn_func()`` (deprecated in 9.5,
    ``funcs.hpp:343``): it returns an address instead of a ``func_t *``.
    """
    keys = sorted(image.IMAGE.funcs)
    return keys[n] if 0 <= n < len(keys) else image.BADADDR


def del_func(ea):
    image.IMAGE.funcs.pop(ea, None)
    return True
