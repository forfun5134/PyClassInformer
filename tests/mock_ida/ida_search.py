"""Mock of ida_search."""
import image

# search.hpp:20-32 -- SEARCH_IDENT is 0x080, and 0x08 is SEARCH_REGEX; there is
# no SEARCH_UNICODE in 9.5.
SEARCH_UP = 0x000
SEARCH_DOWN = 0x001
SEARCH_NEXT = 0x002
SEARCH_CASE = 0x004
SEARCH_REGEX = 0x008
SEARCH_NOBRK = 0x010
SEARCH_NOSHOW = 0x020
SEARCH_IDENT = 0x080
SEARCH_BRK = 0x100

BADADDR = image.BADADDR


def find_data(ea, flags):
    """Return the next defined data item after ea (SEARCH_DOWN|SEARCH_NEXT)."""
    for item_ea in sorted(image.IMAGE.items):
        if item_ea <= ea:
            continue
        kind = image.IMAGE.items[item_ea][0]
        if kind in (image.KIND_DATA, image.KIND_STRUCT):
            return item_ea
    return BADADDR
