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


def DataRefsTo(ea, flags=0):
    for xref in XrefsTo(ea, flags):
        if xref.type == 1:
            yield xref.frm
