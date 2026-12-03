"""Mock of ida_idp."""

PLFM_386 = 0
PLFM_ARM = 9
PLFM_MIPS = 6
PLFM_PPC = 4


class _ph(object):
    """The processor header of the current database.

    ``id`` is set by the image builder (as ``ida_idp.ph.id`` is in IDA), so a
    test can present a database of another platform.
    """

    id = PLFM_386


ph = _ph()
