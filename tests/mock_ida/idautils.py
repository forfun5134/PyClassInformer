"""Mock of idautils."""
import image
import ida_xref


class Xref(object):
    def __init__(self, frm, to, xref_type):
        self.frm = frm
        self.to = to
        self.type = xref_type


def XrefsTo(ea, flags=0):
    exact = bool(flags & ida_xref.XREF_EXACT)
    data_only = bool(flags & ida_xref.XREF_DATA) and not (flags & 0x1F)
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


def DataRefsTo(ea, flags=0):
    for xref in XrefsTo(ea, flags):
        if xref.type == 1:
            yield xref.frm
