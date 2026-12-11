"""Mock of idautils."""
import image
import ida_xref


class Xref(object):
    def __init__(self, frm, to, xref_type):
        self.frm = frm
        self.to = to
        self.type = xref_type


#: the XREF_ bits that choose *which* references come back (xref.hpp:209-218);
#: XREF_EXACT is not one of them -- it only asks for the exact address
_XREF_TYPE_MASK = (ida_xref.XREF_NOFLOW | ida_xref.XREF_DATA | ida_xref.XREF_CODE
                   | ida_xref.XREF_EA | ida_xref.XREF_TID)


def XrefsTo(ea, flags=0):
    exact = bool(flags & ida_xref.XREF_EXACT)
    data_only = (flags & _XREF_TYPE_MASK) == ida_xref.XREF_DATA
    for xref in image.IMAGE.get_xrefs_to(ea):
        if exact and xref.to != ea:
            continue
        if data_only and not (1 <= xref.type <= 5):
            continue
        yield Xref(xref.frm, xref.to, xref.type)


def XrefsFrom(ea, flags=0):
    for xref in image.IMAGE.xrefs_from.get(ea, []):
        yield Xref(xref.frm, xref.to, xref.type)


def Names():
    """Every named address of the database, like the real ``idautils.Names``.

    Auto generated names (``sub_``/``off_``) are not in the names list, so the
    mock only yields the names the image builder set.
    """
    for ea in sorted(image.IMAGE.names):
        yield ea, image.IMAGE.names[ea]


def Functions(start=None, end=None):
    """``idautils.py:201`` -- the entry points of the functions in a range.

    The real one walks the chunks of every function and reports a function once
    per segment it lives in; the model's functions have one range each, so it is
    a plain filter.  ``start`` and ``end`` default to the database's first and
    last address there, and to "no bound" here, which is the same list.
    """
    lo = float("-inf") if start is None else start
    hi = float("inf") if end is None else end
    for ea in sorted(image.IMAGE.funcs):
        if lo <= ea <= hi:
            yield ea


def DataRefsTo(ea):
    """``idautils.py:80-94`` -- the data references to ``ea``, as from-addresses.

    The real one is a generator over ``xrefblk_t.drefs_to()`` (``:94``), which
    the SWIG layer builds from ``get_first_dref_to()``/``get_next_dref_to()``
    (xref.i:43); it yields the from-address of *every* data reference type,
    ``dr_O`` = 1 through ``dr_I`` = 5 (xref.hpp:66-84).  Asking for ``dr_O``
    alone -- which is what this line did until round 215 -- dropped the write
    and read references, the ones a constructor makes when it stores the
    vftable pointer into ``this``, and no test could see it: the only caller
    that reaches this function is tested with it replaced by a lambda.
    """
    for xref in XrefsTo(ea, ida_xref.XREF_DATA):
        yield xref.frm
