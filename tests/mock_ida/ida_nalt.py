"""Mock of ida_nalt."""
import image

BADADDR = 0xFFFFFFFFFFFFFFFF

#: reftype_t - see nalt.hpp:997 ("Types of references") in the IDA 9.5 SDK
REF_OFF16 = 1                 # 16-bit full offset
REF_OFF32 = 2                 # 32-bit full offset
REF_OFF64 = 9                 # 64-bit full offset
REF_OFF8 = 10                 # 8-bit full offset
#: REFINFO_ flags - see nalt.hpp:1034
REFINFO_RVAOFF = 0x0010       # based reference (rva); base becomes get_imagebase()
REFINFO_CUSTOM = 0x0040
REFINFO_NOBASE = 0x0080

STRTYPE_C = 0
STRTYPE_C_16 = 1
STRTYPE_C_32 = 2


def get_imagebase():
    return image.IMAGE.imagebase


def get_input_file_path():
    return image.IMAGE.input_file


class refinfo_t(object):
    """Mock of ``refinfo_t`` (nalt.hpp:1026).

    ``init(reft_and_flags, base=0, target=BADADDR, tdelta=0)`` - the flags carry
    the reftype in the low bits plus the ``REFINFO_`` flags.
    """

    def __init__(self):
        self.flags = 0
        self.target = BADADDR
        self.base = 0
        self.tdelta = 0
        self._type = 0

    def init(self, flags, base=0, target=BADADDR, tdelta=0):
        self.flags = flags
        self.base = base
        self.target = target
        self.tdelta = tdelta
        return True

    def reftype(self):
        return self.flags & 0x0F

    def is_rvaoff(self):
        return bool(self.flags & REFINFO_RVAOFF)

    def set_type(self, t):
        self._type = t

    def type(self):
        return self._type


class opinfo_t(object):
    def __init__(self):
        self.ri = refinfo_t()
