"""Mock of ida_idp."""

# Processor ids, idp.hpp:459-474.  These are the values IDA itself hands out:
# 13, not 9 (9 is PLFM_6800), 12 and 15 respectively.
PLFM_386 = 0
PLFM_MIPS = 12
PLFM_ARM = 13
PLFM_PPC = 15


class _ph(object):
    """The processor header of the current database.

    ``id`` is set by the image builder (as ``ida_idp.ph.id`` is in IDA), so a
    test can present a database of another platform.
    """

    id = PLFM_386


ph = _ph()
