"""Mock of ida_segment."""
import image

#: Flags of get_segment_info(): which string fields to fill (segment.hpp:996-1005)
GSI_NAME = 0x0001
GSI_SCLASS = 0x0002
GSI_CMT_REG = 0x0004
GSI_CMT_RPT = 0x0008
GSI_COMMENTS = GSI_CMT_REG | GSI_CMT_RPT
GSI_ALL = GSI_NAME | GSI_SCLASS | GSI_COMMENTS
GSI_UPDATED = 0x0100

#: SFL_HEADER (segment.hpp:87) -- the segment IDA keeps the file header in
SFL_HEADER = 0x40


class segment_info_t(object):
    """``segment.hpp:172`` -- the value type the documented calls fill in.

    Only the fields the plugin reads are modelled: the range, the bitness, the
    name and class strings (which ``get_segment_info()`` fills when asked with
    ``GSI_NAME``/``GSI_SCLASS``) and the flags.
    """

    def __init__(self):
        self.start_ea = 0
        self.end_ea = 0
        self._bitness = 0
        self._name = ""
        self._sclass = ""
        self._flags = 0
        #: which of the string fields were filled in by get_segment_info()
        self.filled = 0

    def _load(self, seg, flags):
        self.start_ea = seg.start_ea
        self.end_ea = seg.end_ea
        self._bitness = seg.bitness
        self._flags = SFL_HEADER if seg.is_header_segm() else 0
        self.filled = 0
        if flags & GSI_NAME:
            self._name = seg.name
            self.filled |= GSI_NAME
        if flags & GSI_SCLASS:
            self._sclass = seg.sclass
            self.filled |= GSI_SCLASS
        return self

    def get_bitness(self):
        return self._bitness

    def get_name(self):
        return self._name

    def get_sclass(self):
        return self._sclass

    def get_flags(self):
        return self._flags

    def is_header_segm(self):
        return (self._flags & SFL_HEADER) != 0

    def is_valid(self):
        return self.end_ea > self.start_ea

    def __repr__(self):
        return "<segment_info_t %s %#x-%#x>" % (self._name, self.start_ea, self.end_ea)


def get_segment_info(si, ea, flags=0):
    """``segment.hpp:1012`` -- fill ``si`` for the segment at ``ea``."""
    seg = image.IMAGE.get_segment(ea)
    if seg is None:
        return False
    si._load(seg, flags)
    return True


def get_segment_info_by_num(si, n, flags=0):
    """``segment.hpp:1048`` -- fill ``si`` for segment number ``n``."""
    if not 0 <= n < len(image.IMAGE.segments):
        return False
    si._load(image.IMAGE.segments[n], flags)
    return True


def get_segment_ea(ea):
    """``segment.hpp:1028`` -- the start address of the segment at ``ea``."""
    seg = image.IMAGE.get_segment(ea)
    return seg.start_ea if seg is not None else image.BADADDR


def get_segment_ea_by_name(name):
    """``segment.hpp:1122`` -- the start address of the first segment named ``name``."""
    seg = image.IMAGE.get_segment_by_name(name)
    return seg.start_ea if seg is not None else image.BADADDR


# ---------------------------------------------------------------- deprecated
# IDA 9.5 marks all four of these IDA_DEPRECATED (segment.hpp:989, 1038, 1115,
# 1160); they still work, and the plugin falls back to them on older versions.

def get_segm_by_name(name):
    return image.IMAGE.get_segment_by_name(name)


def get_segm_qty():
    return len(image.IMAGE.segments)


def getnseg(n):
    if 0 <= n < len(image.IMAGE.segments):
        return image.IMAGE.segments[n]
    return None


def getseg(ea):
    return image.IMAGE.get_segment(ea)


def get_segm_class(seg):
    return seg.sclass if seg is not None else None
