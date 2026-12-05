"""Mock of ida_bytes."""
import image

_BADADDR = image.BADADDR   # not exported: real ida_bytes has no _BADADDR

FF_BYTE = 0x00000000
FF_WORD = 0x10000000
FF_DWORD = 0x20000000
FF_QWORD = 0x30000000
FF_DATA = 0x00000400
FF_CODE = 0x00000600
#: py_bytes.hpp:102 (the operand representation fields)
FF_0OFF = 0x00500000
FF_STRLIT = 0x50000000        # bytes.hpp:1503
FF_0NUMD = 0x00200000
FF_0NUMH = 0x00100000

DELIT_SIMPLE = 0
DELIT_EXPAND = 0x01
DELIT_DELNAMES = 0x02
DELIT_NOTRUNC = 0x04
DELIT_NOUNAME = 0x08
DELIT_NOCMT = 0x10


class flags_t(object):
    """Stand-in for IDA's flags_t."""

    def __init__(self, ea):
        self.ea = ea

    def __int__(self):
        return self.ea


def get_full_flags(ea):
    if not isinstance(ea, int):
        return ea
    return flags_t(ea)


def _kind(ea):
    item = image.IMAGE.get_item(ea)
    return item[0] if item else image.KIND_UNKNOWN


def _ea(f):
    return getattr(f, "ea", f)


def has_dummy_name(f):
    """``bytes.hpp:927`` -- "dummy (auto-generated, with special prefix) name".

    ``(F & FF_ANYNAME) == FF_LABL`` in the header; this model asks the database
    which kind of name the address holds, because it does not keep the flag bits
    (no caller in this plugin reads them).
    """
    return image.IMAGE.name_kind(_ea(f)) == "dummy"


def has_auto_name(f):
    """``bytes.hpp:933`` -- "auto-generated (no special prefix) name"."""
    return image.IMAGE.name_kind(_ea(f)) == "auto"


def has_user_name(f):
    """``bytes.hpp:943`` -- "user-specified name"."""
    return image.IMAGE.name_kind(_ea(f)) == "user"


def is_code(f):
    return _kind(f.ea) == image.KIND_CODE


def is_data(f):
    return _kind(f.ea) in (image.KIND_DATA, image.KIND_STRUCT)


def is_unknown(f):
    return _kind(f.ea) == image.KIND_UNKNOWN


def is_struct(f):
    return _kind(f.ea) == image.KIND_STRUCT


def is_head(f):
    return _kind(f.ea) != image.KIND_UNKNOWN


def is_qword(f):
    item = image.IMAGE.get_item(f.ea)
    return bool(item and item[0] == image.KIND_DATA and item[1] == 8)


def is_dword(f):
    item = image.IMAGE.get_item(f.ea)
    return bool(item and item[0] == image.KIND_DATA and item[1] == 4)


def is_word(f):
    item = image.IMAGE.get_item(f.ea)
    return bool(item and item[0] == image.KIND_DATA and item[1] == 2)


def is_byte(f):
    item = image.IMAGE.get_item(f.ea)
    return bool(item and item[0] == image.KIND_DATA and item[1] == 1)


def has_xref(f):
    if not isinstance(f, flags_t):
        return False
    return image.IMAGE.has_xref(f.ea)


def get_byte(ea):
    data = image.IMAGE.read(ea, 1)
    return data[0] if data else 0


def get_word(ea):
    return image.IMAGE.read_uint(ea, 2)


def get_dword(ea):
    return image.IMAGE.read_uint(ea, 4)


def get_qword(ea):
    return image.IMAGE.read_uint(ea, 8)


def get_32bit(ea):
    return image.IMAGE.read_uint(ea, 4)


def get_64bit(ea):
    return image.IMAGE.read_uint(ea, 8)


#: bytes.hpp:707 -- "try to read all bytes"; the documented default of get_bytes()
GMB_READALL = 0x01


def get_bytes(ea, size, gmb_flags=GMB_READALL):
    data = image.IMAGE.read(ea, size)
    return data


def get_strlit_contents(ea, len, type, flags=0):   # noqa: A002 - the SDK's names
    # apidoc/ida_bytes.py: `(ea, len, type, flags=0)`; the names are the ones a
    # keyword caller uses.  `type` and `flags` do not change what the fixture
    # images hold, so only the length is read.
    length = len
    out = bytearray()
    pos = 0
    while True:
        if length != -1 and pos >= length:
            break
        seg = image.IMAGE.get_segment(ea + pos)
        if seg is None or ea + pos >= seg.end_ea:
            break
        c = seg.data[ea + pos - seg.start_ea]
        if c == 0:
            break
        out.append(c)
        pos += 1
    if not out:
        return None
    return bytes(out)


def create_struct(ea, size, tid, force=False):
    """Convert to struct; ``bool`` -- "``\\return`` success" (bytes.hpp:1678).

    ``create_struct(ea_t ea, asize_t length, tid_t tid, bool force=false)`` is
    ``create_data(ea, calc_dflags(FF_STRUCT, force), length, tid)`` (:1678), so
    its fourth parameter is named ``force`` -- and it forces nothing: it is
    ``f | (force ? FF_COMM : 0)`` (:1621), and ``FF_COMM`` is "Has comment?"
    (:879) -- so ``force`` writes that bit and nothing else (round 102).  The model called it ``use_offsets``, a name no header has, and
    the plugin is right not to pass it at all.  ``size`` of -1 is the *``idc``*
    wrapper's shorthand (``idc.create_struct(ea, size, strname)``, idc.py:935),
    not this function's: the kernel takes the size in bytes.
    """
    return image.IMAGE.apply_struct(ea, size, tid)


#: the comments the model refused, in order: (ea, comment, repeatable)
REFUSED_COMMENTS = []


def set_cmt(ea, comment, rptble):
    """Set a (non)repeatable comment; the answer is the one ``bytes.hpp`` documents.

    ``set_cmt(ea_t, const char *, bool)`` is "``\\return`` success"
    (bytes.hpp:2283, the declaration is :2285), and its ``comm`` may be null --
    "nullptr: do nothing (return 0)" (``comm``, :2279).  ``None`` says null in
    Python,
    so that call writes nothing and answers ``False`` -- the one refusal the
    header spells out.  A test that needs another one swaps this function out,
    which is also the only way to see that the caller *read* the answer.

    The model used to answer True from every call, so a caller that threw the
    answer away looked exactly like one that checked it (round 87).
    """
    if comment is None:
        REFUSED_COMMENTS.append((ea, comment, rptble))
        return False
    image.IMAGE.set_cmt(ea, comment, rptble)
    return True


def get_cmt(ea, rptble):
    return image.IMAGE.get_cmt(ea, rptble)


def del_items(ea, flags=DELIT_SIMPLE, nbytes=1, may_destroy=None):
    image.IMAGE.clear_items(ea, nbytes)
    if flags & DELIT_DELNAMES:
        # DELIT_DELNAMES also wipes the symbols in the range
        for name_ea in [x for x in image.IMAGE.names if ea <= x < ea + nbytes]:
            image.IMAGE.deleted_names.append((name_ea, image.IMAGE.names.pop(name_ea)))
    return True


def next_that(ea, maxea, testf):
    """``bytes.hpp:121`` -- next address whose flags pass ``testf``.

    "``\\param maxea`` not included in the search range" (:116), so an item at
    or past ``maxea`` is not the answer.  The model used to ignore ``maxea``
    (§4.30).
    """
    for item_ea in sorted(image.IMAGE.items):
        if ea < item_ea < maxea and testf(get_full_flags(item_ea)):
            return item_ea
    return _BADADDR


def prev_head(ea, minea=0):
    """``bytes.hpp:165`` -- the previous defined item.

    "``\\param minea`` included in the search range" (:162): an item at ``minea``
    is a possible answer, one below it is not.  The model used to ignore
    ``minea`` (§4.30).
    """
    candidates = [x for x in image.IMAGE.items if minea <= x < ea]
    return max(candidates) if candidates else _BADADDR


def next_head(ea, maxea=_BADADDR):
    """``bytes.hpp:173`` -- the next defined item.

    "``\\param maxea`` not included in the search range" (:170).  The model used
    to ignore ``maxea`` (§4.30).
    """
    candidates = [x for x in image.IMAGE.items if ea < x < maxea]
    return min(candidates) if candidates else _BADADDR
