"""Mock of ida_funcs."""
import image

FUNC_NORET = 0x00000001
FUNC_FAR = 0x00000002
FUNC_LIB = 0x00000004
FUNC_STATIC = 0x00000008
FUNC_FRAME = 0x00000010
FUNC_USERFAR = 0x00000020
FUNC_HIDDEN = 0x00000040
FUNC_THUNK = 0x00000080
FUNC_BOTTOMBP = 0x00000100
FUNC_LUMINA = 0x00008000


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


# IDA 9 has the same two calls by address (set_func_cmt is deprecated there);
# the plugin uses these when they exist (see pci_port._get_func_cmt)
def set_func_cmt_ea(ea, cmt, rptble):
    func = get_func(ea)
    return set_func_cmt(func if func is not None else ea, cmt, rptble)


def get_func_cmt_ea(ea, rptble):
    func = get_func(ea)
    return get_func_cmt(func if func is not None else ea, rptble)


def get_func(ea):
    best = None
    for start, f in image.IMAGE.funcs.items():
        if start <= ea < f.end_ea:
            if best is None or start > best.start_ea:
                best = f
    return best


def get_func_name(ea):
    f = get_func(ea)
    if f is None:
        return None
    return image.IMAGE.get_name(f.start_ea) or "sub_%X" % f.start_ea


def add_func(ea, end=image.BADADDR):
    if get_func(ea) is not None:
        return True
    image.IMAGE.funcs[ea] = func_t(ea, ea + 0x10)
    image.IMAGE.define(ea, image.KIND_CODE, 0x10)
    return True


def get_func_flags(ea):
    """``funcs.hpp:884`` -- the flags of the function chunk at ``ea``, 0 if none."""
    f = get_func(ea)
    return f.flags if f is not None else 0


def set_func_flags(ea, flags):
    """``funcs.hpp:917`` -- write the flags of the function chunk at ``ea``."""
    f = get_func(ea)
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


def del_func(ea):
    image.IMAGE.funcs.pop(ea, None)
    return True
