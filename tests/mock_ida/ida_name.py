"""Mock of ida_name.

The ``SN_*`` flags carry the values of the IDA 9.5 SDK (``name.hpp:56-86``),
not the pre-9.0 numbering this mock used to have: a test that pins the flags
the plugin passes is then pinning what IDA would receive.

``set_name()`` models the documented meaning of ``SN_NOCHECK`` (``name.hpp:57``):
"Replace invalid characters silently.  If this bit is set, all invalid chars
(not in NameChars or MangleChars) will be replaced by '_'".  The character set
below is a *model* of a default ``ida.cfg`` -- the real list is the user's
configuration -- and it holds what a C++ name needs (``Dog::speak``,
``?speak@Puppy@@UEAAXXZ``, ``vector<int>::size``).  Without ``SN_NOCHECK`` an
invalid character makes ``set_name()`` fail, as ``SN_CHECK`` (``0x00``,
"Fail if the name contains invalid characters") promises.
"""

import string

import image

SN_CHECK = 0x00
SN_NOCHECK = 0x01
SN_PUBLIC = 0x02
SN_NON_PUBLIC = 0x04
SN_WEAK = 0x08
SN_NON_WEAK = 0x10
SN_AUTO = 0x20
SN_NON_AUTO = 0x40
SN_NOLIST = 0x80
SN_NOWARN = 0x100
SN_LOCAL = 0x200
SN_IDBENC = 0x400
SN_FORCE = 0x800
SN_NODUMMY = 0x1000
SN_DELTAIL = 0x2000
SN_MULTI = 0x4000
SN_MULTI_FORCE = 0x8000

#: nametype_t (name.hpp:147-154).  There is no VNT_DEMANGLED in 9.5:
#: an identifier is ``VNT_IDENT`` = UCDR_NAME|UCDR_MANGLED = 0x06.
UCDR_STRLIT = 0x01
UCDR_NAME = 0x02
UCDR_MANGLED = 0x04
UCDR_TYPE = 0x08
VNT_IDENT = UCDR_NAME | UCDR_MANGLED
VNT_TYPE = UCDR_TYPE
VNT_UDTMEM = UCDR_NAME

#: ``name.hpp:26`` -- "Maximum length of a name in IDA"
MAXNAMELEN = 512

#: a model of the default ``ida.cfg``: ASCII letters, digits, ``_``, and the
#: characters a C++ name is written with.  ``ida.cfg`` is the authority in a
#: real database, so this is only what the tests hold the plugin to
NAME_CHARS = frozenset(string.ascii_letters + string.digits + "_?@$:.<>~")


def _is_valid_name(name):
    """Would ``ida.cfg`` accept every character of ``name``?

    Internal model of the check ``validate_name()``/``set_name()`` do; it is
    not an IDA function (9.5 has ``validate_name()``, name.hpp:167).
    """
    return all(char in NAME_CHARS for char in name)


def validate_name(name, type, flags=SN_NOCHECK):   # noqa: A002 - the SDK's name
    """``name.hpp:167`` and ``pywraps/py_name.hpp:48-56``.

    The C function takes a ``qstring *``; the Python wrapper returns the
    validated name as a string, or ``None`` when validation failed.  With
    ``SN_NOCHECK`` the characters ``ida.cfg`` does not accept are replaced by
    ``_`` (the default of the C declaration); without it they are a failure.
    """
    if name is None:
        return None
    if _is_valid_name(name):
        return name
    if not (flags & SN_NOCHECK):
        return None
    return _fix_name(name)


def _fix_name(name):
    return "".join(char if char in NAME_CHARS else "_" for char in name)


def _is_tail_byte(ea):
    """Is ``ea`` inside a function but not at its start?  (``name.hpp:39``)

    "tail bytes can't have names" -- the parameter of ``set_name()`` says so, and
    ``SN_DELTAIL`` (``:87``) exists to delete the hindering item, which says the
    refusal is real.  The model accepted a name anywhere, so a caller that named
    a vftable slot pointing into the middle of a function looked the same as one
    that named the function's start (round 84).
    """
    for start, func in image.IMAGE.funcs.items():
        if start < ea < func.end_ea:
            return True
    return False


def _auto_name(ea):
    item = image.IMAGE.get_item(ea)
    if item is not None and item[0] == image.KIND_CODE:
        return "sub_%X" % ea
    return "off_%X" % ea


def get_name(ea, gtn_flags=0):
    # idc.get_name(ea, gtn_flags=0) is the documented form (python/idc.py:1671),
    # so `gtn_flags` is optional and the mock has to accept it (round 77).
    name = image.IMAGE.get_name(ea)
    if name:
        return name
    return _auto_name(ea)


def get_short_name(ea):
    return get_name(ea)


def get_name_ea(ea, name):
    """``name.hpp:279-288`` -- "address of the name or #BADADDR".

    "This function resolves a name into an address. It can handle regular global
    and local names, as well as debugger names", and ``from`` is "linear address
    where the name is used ... #BADADDR means that local names won't be
    consulted" (``:281-285``).  The model has no local names -- ``set_name()``
    writes one table, ``image.IMAGE.names``, and a name in it belongs to one
    address (:meth:`Image.owner_of_name`) -- so the two addresses a caller can
    pass answer the same thing, and a name no address holds is ``BADADDR``, which
    is the answer a caller can act on: a name another item holds is a
    ``set_name()`` this database refuses (``:49``), and the port tool asks this
    question before it asks IDA to write (round 269).

    ``name`` being ``None`` is "any name in the program or nullptr" (``:286``):
    the model answers ``BADADDR`` for it, because a null name is no name.
    """
    if not name:
        return image.BADADDR
    owner = image.IMAGE.owner_of_name(name)
    return image.BADADDR if owner is None else owner


def _free_variation(name, ea):
    """``name`` with the numerical suffix ``SN_FORCE`` documents.

    The suffix of ``SN_FORCE`` (name.hpp:81): the header promises variations of the
    name with a numerical suffix, so this model tries ``_1``, ``_2``, ... -- the
    shape of the documented one, not its exact numbering, which no header states.
    """
    number = 1
    while True:
        candidate = "{}_{}".format(name, number)
        owner = image.IMAGE.owner_of_name(candidate)
        if owner is None or owner == ea:
            return candidate
        number += 1


def set_name(ea, name, flags=0):
    """``name.hpp:51`` -- set the name of an item, with the flags of ``:56-86``.

    The documented behaviour this model keeps, and the round-80 corrections:

    - the name already at ``ea`` is *replaced*: renaming needs no flag (the model
      used to demand ``SN_FORCE`` or ``SN_NOCHECK`` for it, which no flag says);
    - ``SN_CHECK`` (``0x00``): "Fail if the name contains invalid characters"
      (``:56``) -- ``0``, no write;
    - ``SN_NOCHECK`` (``0x01``): "Replace invalid characters silently ... replaced
      by '_'" (``:57``);
    - ``SN_FORCE`` (``0x800``): a name another address holds is answered with the
      variation the header promises there -- a numerical suffix on the name --
      instead of the name itself.
      Without it a name another address holds is a failure (``:49``: "retval 0
      failure"), never a quiet ``_1`` -- and the model used to accept it and
      overwrite, so the flags the plugin passed were never exercised;
    - a name of ``MAXNAMELEN`` characters or more is refused (round 82): the
      header fixes the maximum at 512 *with the trailing zero* (``:26``), so 511
      characters are the longest name an IDA database holds.  What ``set_name()``
      does past the maximum is not documented -- refuse, truncate or vary -- so
      the model refuses, because a truncated name and a varied one are both a
      name nobody asked for (the round-80 rule).  The model used to store a
      600-character name, which no database can hold.
    """
    # name.hpp:40-42 -- the name parameter: None does nothing, "" deletes it
    if name is None:
        return False
    if name == "":
        image.IMAGE.delete_name(ea)
        return True
    # name.hpp:39 -- a tail byte cannot have a name
    if _is_tail_byte(ea):
        return False
    # name.hpp:26 -- MAXNAMELEN counts the trailing zero, and it bounds a `char`
    # array, so what it bounds is bytes: a name outside ASCII is more bytes than
    # characters (round 179)
    if len(name.encode("utf-8", "replace")) + 1 > MAXNAMELEN:
        return False
    if not _is_valid_name(name):
        if not (flags & SN_NOCHECK):
            return False                    # SN_CHECK: fail on an invalid char
        name = _fix_name(name)              # SN_NOCHECK: replace them silently
    owner = image.IMAGE.owner_of_name(name)
    if owner is not None and owner != ea:
        if not (flags & SN_FORCE):
            return False                    # the name belongs to another address
        name = _free_variation(name, ea)
    # SN_AUTO (0x20, "make name autogenerated") vs SN_NON_AUTO (0x40): the kind
    # is what ida_bytes.has_dummy_name()/has_auto_name()/has_user_name() report
    kind = "auto" if (flags & SN_AUTO) and not (flags & SN_NON_AUTO) else "user"
    image.IMAGE.set_name(ea, name, kind)
    return True


def is_ident(name):
    """``name.hpp:233`` -- "Is a valid name? (including ::MangleChars)"."""
    return _is_valid_name(name or "")


def is_uname(name):
    """``name.hpp:241`` -- a valid name without a dummy prefix."""
    return bool(name) and _is_valid_name(name) and not name.startswith(
        ("sub_", "loc_", "off_", "byte_", "word_", "dword_", "qword_"))


def demangle_name(name, disable_mask, demangle=None):
    """A miniature MSVC demangler: enough for RTTI type descriptors.

    `disable_mask` is required: `idc.demangle_name(name, disable_mask)` passes
    both positionally to `ida_name.demangle_name` (python/idc.py:1684), so a
    call with the name alone raises in IDA and must raise here too (round 77).

    Understands ``??_R0?AVFoo@Bar@@`` -> ``class Bar::Foo `RTTI Type Descriptor'``
    """
    prefix = "??_R0"
    if not name.startswith(prefix):
        return None
    body = name[len(prefix):]
    if not body.startswith("?A") or len(body) < 5:
        return None
    kind = body[2]
    kinds = {"V": "class", "U": "struct", "T": "union", "W": "enum"}
    if kind not in kinds:
        return None
    rest = body[3:]
    if rest.endswith("@@"):
        rest = rest[:-2]
    if not rest or rest.startswith("?$"):
        # template types are not supported by this mini demangler
        return None
    parts = [p for p in rest.split("@") if p]
    parts.reverse()
    return "{} {} `RTTI Type Descriptor'".format(kinds[kind], "::".join(parts))
