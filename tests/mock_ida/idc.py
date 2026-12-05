"""Mock of idc (only the structure API and jumpto)."""
import ida_kernwin
import ida_nalt
import image
import structstore

BADADDR = image.BADADDR

# ``jumpto = ida_kernwin.jumpto`` (idc.py:573): the same function, and the same
# list of jumps, under the name the plugin uses (round 90)
jumpto = ida_kernwin.jumpto
JUMPED = ida_kernwin.JUMPED


# --------------------------------------------------------------------------
# structure API (still available in IDA 9.x as a compatibility wrapper)
# --------------------------------------------------------------------------
def get_struc_id(name):
    return structstore.get_tid(name)


#: every structure call, so a test can pin the arguments the plugin passes.
#: IDA 9.5 implements add_struc() in Python over ida_typeinf (idc.py:4130) and
#: add_struc_member() through eval_idc() (idc.py:4184); the documented arguments
#: are index=-1, offset=-1 ("add at the end"), typeid=-1, target=-1.
CALLS = []

#: the member names ``add_struc_member()`` refuses: it answers an error code and
#: adds nothing (idc.py:4225 -- "0 - ok, otherwise error code (one of
#: typeinf.TERR_*)").  A test that needs the other answer adds a name here
#: (round 91)
REFUSED_MEMBERS = set()


def add_struc(index, name, is_union):
    """``idc.py:4130`` -- ``add_struc(index, name, is_union)``, three *required*.

    The model used to default all three, so a call IDA would reject with a
    TypeError passed here (§4.31).
    """
    CALLS.append(("add_struc", index, name, is_union))
    return structstore.new_struct(name)


def del_struc(sid):
    entry = structstore.get_by_tid(sid)
    if entry is None:
        return False
    for name, value in list(structstore.STRUCTS.items()):
        if value is entry:
            structstore.delete_struct(name)
            return True
    return False


def add_struc_member(sid, name, offset, flag, typeid, nbytes,
                     target=-1, tdelta=0, reftype=ida_nalt.REF_OFF32):
    """``idc.py:4184`` -- ``add_struc_member(sid, name, offset, flag, typeid,
    nbytes, target=-1, tdelta=0, reftype=REF_OFF32)``.

    Six required, three defaulted; the model used to default the first six as
    well (§4.31).  ``offset`` is documented as "-1 means to add at the end of
    the structure", and for ``FF_0OFF`` the ``typeid`` argument is the offset
    base.
    """
    CALLS.append(("add_struc_member", sid, name, offset, flag, typeid, nbytes,
                  target, tdelta, reftype))
    entry = structstore.get_by_tid(sid)
    if entry is None:
        return 1
    if name in REFUSED_MEMBERS:
        # TERR_BAD_ARG (typeinf.hpp): the member was not added, and nothing was
        # put in its place -- the next member is appended after a hole
        import ida_typeinf
        return ida_typeinf.TERR_BAD_ARG
    struct_name = [n for n, v in structstore.STRUCTS.items() if v is entry][0]
    if offset in (-1, None, BADADDR):
        offset = None
    # a zero sized member (a string) does not advance the structure
    structstore.add_member(struct_name, name, nbytes, offset)
    return 0


def get_struc_size(tid):
    entry = structstore.get_by_tid(tid)
    if entry is None:
        return 0
    struct_name = [n for n, v in structstore.STRUCTS.items() if v is entry][0]
    return structstore.struct_size(struct_name)


def get_member_qty(sid):
    entry = structstore.get_by_tid(sid)
    return len(entry["members"]) if entry else 0


def get_member_offset(sid, member_name):
    entry = structstore.get_by_tid(sid)
    if entry is None:
        return BADADDR
    struct_name = [n for n, v in structstore.STRUCTS.items() if v is entry][0]
    member = structstore.get_member(struct_name, member_name)
    return member["offset"] if member else BADADDR


def get_struc_name(tid):
    entry = structstore.get_by_tid(tid)
    if entry is None:
        return ""
    return [n for n, v in structstore.STRUCTS.items() if v is entry][0]


def set_member_type(sid, member_offset, flag, typeid, nitems,
                    target=-1, tdelta=0, reftype=ida_nalt.REF_OFF32):
    """``idc.py:4286`` -- nine parameters, six of them required.

    A stub: it answers 0 ("ok") and changes nothing, which is one of the blind
    spots of §4.30.
    """
    return 0


def get_func_name(ea):
    import ida_funcs
    return ida_funcs.get_func_name(ea)
