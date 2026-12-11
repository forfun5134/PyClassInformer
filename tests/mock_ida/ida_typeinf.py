"""Mock of ida_typeinf.

Implements just enough of the type API for the RTTI structures:
create_udt()/add_udm()/set_udm_type()/set_named_type()/get_named_type() and the
udt/udm containers.  The semantics follow the documented IDAPython behaviour
(offsets and sizes are expressed in *bits* for udm_t).
"""
import ida_nalt
import image
import structstore

BADADDR = structstore.BADADDR

# ---------------------------------------------------------------------------
# The values below are the ones in the IDA 9.5 SDK (the header that documents
# them is named in every comment).  IDAPython returns plain ints for all of
# them, so a test that pins a call argument is only meaningful with the real
# values.
# ---------------------------------------------------------------------------
#: basic type - typeinf.hpp:152 ("Basic type: unknown & void")
BT_UNK = 0x00
BT_VOID = 0x01
BT_INT8 = 0x02
BT_INT16 = 0x03
BT_INT32 = 0x04
BT_INT64 = 0x05
BT_INT128 = 0x06
BT_INT = 0x07                         # typeinf.hpp:168 "natural int"
BT_COMPLEX = 0x0D                     # typeinf.hpp:287 "struct/union/enum/typedef"
BTMT_UNKSIGN = 0x00                    # typeinf.hpp:169
BTMT_SIGNED = 0x10                     # typeinf.hpp:170
BTMT_STRUCT = 0x00                     # typeinf.hpp:310
BTMT_UNION = 0x10
BTMT_ENUM = 0x20
BTMT_TYPEDEF = 0x30
#: "declaration" form of the integers - typeinf.hpp:393
BTF_INT8 = BT_INT8 | BTMT_SIGNED
BTF_INT16 = BT_INT16 | BTMT_SIGNED
BTF_INT32 = BT_INT32 | BTMT_SIGNED
BTF_INT64 = BT_INT64 | BTMT_SIGNED
BTF_INT = BT_INT | BTMT_UNKSIGN        # 0x07 - typeinf.hpp:410
BTF_INT128 = BT_INT128 | BTMT_SIGNED
BTF_STRUCT = BT_COMPLEX | BTMT_STRUCT    # 0x0D - typeinf.hpp:421
BTF_UNION = BT_COMPLEX | BTMT_UNION      # 0x1D
BTF_ENUM = BT_COMPLEX | BTMT_ENUM        # 0x2D
BTF_TYPEDEF = BT_COMPLEX | BTMT_TYPEDEF  # 0x3D

_RAW_SIZES = {
    BT_VOID: 0,
    BT_INT8: 8, BTF_INT8: 8,
    BT_INT16: 16, BTF_INT16: 16,
    BT_INT32: 32, BTF_INT32: 32, BT_INT: 32, BTF_INT: 32,
    BT_INT64: 64, BTF_INT64: 64,
    BT_INT128: 128, BTF_INT128: 128,
}

#: typeinf.hpp:582
TAPTR_PTR32 = 0x0020
TAPTR_PTR64 = 0x0040

#: typeinf.hpp:2335
NTF_TYPE = 0x00000001
NTF_REPLACE = 0x00000004

#: typeinf.hpp:2981-2996 (enum etf_flag_t : uint)
ETF_MAY_DESTROY = 0x00000004
ETF_FORCENAME = 0x00000020
ETF_AUTONAME = 0x00000040

#: tinfo_code_t - typeinf.hpp:2394-2404 (the error codes are negative)
TERR_OK = 0
TERR_STABLE = 1
TERR_SAVE_ERROR = -1
TERR_BAD_NAME = -3
TERR_BAD_ARG = -4
TERR_BAD_TYPE = -5

#: typeinf.hpp:2804
TINFO_DEFINITE = 0x0001
TINFO_GUESSED = 0x0000

#: value_repr_t - typeinf.hpp:5367 ("FRB_MASK 0xF")
FRB_UNK = 0x0
FRB_NUMB = 0x1
FRB_NUMO = 0x2
FRB_NUMH = 0x3
FRB_NUMD = 0x4
FRB_FLOAT = 0x5
FRB_CHAR = 0x6
FRB_SEG = 0x7
FRB_ENUM = 0x8
FRB_OFFSET = 0x9
FRB_STRLIT = 0xA

#: find_udm() flags - typeinf.hpp:3730
STRMEM_OFFSET = 0x0000
STRMEM_INDEX = 0x0001
STRMEM_AUTO = 0x0002
STRMEM_NAME = 0x0003
STRMEM_TYPE = 0x0004


def _ptr_bytes():
    return 8 if image.IMAGE.bitness == 2 else 4


class value_repr_t(object):
    """Mock of ``value_repr_t`` (typeinf.hpp:5367).

    A representation is a value type in the low four bits plus an additional
    record in a union; only the ``refinfo_t`` member is modelled (it is the one
    an offset member needs).
    """

    def __init__(self):
        self.vtype = -1
        self.ri = ida_nalt.refinfo_t()

    def set_vtype(self, vtype):
        self.vtype = vtype
        return True

    def get_vtype(self):
        return self.vtype

    def is_offset(self):
        return self.vtype == FRB_OFFSET

    def __repr__(self):
        return "<value_repr_t vtype=%d flags=%#x>" % (self.vtype, self.ri.flags)


class ptr_type_data_t(object):
    def __init__(self):
        self.obj_type = None
        self.taptr_bits = 0


class udm_t(object):
    def __init__(self):
        self.name = ""
        self.offset = 0     # in bits
        self.size = 0       # in bits
        self.type = None
        self.repr = value_repr_t()
        #: set by add_base()/get_udt_details(); real IDA keeps this in the
        #: member properties (TDF_BASE)
        self.baseclass = False
        self.vftable = False

    def set_value_repr(self, vrepr):
        self.repr = vrepr
        return True

    def is_varmember(self):
        return False

    #: a base class is a member too: IDA stores inheritance that way, so
    #: ``get_udt_details()`` returns the base classes together with the fields
    def is_baseclass(self):
        return bool(getattr(self, "baseclass", False))

    def is_vftable(self):
        return bool(getattr(self, "vftable", False))

    def __repr__(self):
        return "<udm_t %s @%d size=%d%s>" % (
            self.name, self.offset, self.size, " baseclass" if self.is_baseclass() else "")


class udt_type_data_t(object):
    def __init__(self):
        self.members = []

    def __len__(self):
        return len(self.members)

    def __iter__(self):
        return iter(self.members)

    def __getitem__(self, idx):
        return self.members[idx]

    def append(self, udm):
        self.members.append(udm)

    def size(self):
        return len(self.members)


class tinfo_t(object):
    def __init__(self, arg=None, tid=BADADDR):
        self.kind = "void"
        self.size_bits = 0
        self.obj = None
        self.name = None
        self.members = []      # [{name, offset(bits), size(bits), type, repr}]
        self._tid = BADADDR

        if isinstance(arg, tinfo_t):
            self._copy_from(arg)
        elif isinstance(arg, int) and not isinstance(arg, bool):
            self.kind = "int"
            self.size_bits = _RAW_SIZES.get(arg, 32)
        elif isinstance(arg, str):
            self._parse_decl(arg)
        if tid != BADADDR:
            self.get_type_by_tid(tid)

    # ------------------------------------------------------------------
    def _copy_from(self, other):
        self.kind = other.kind
        self.size_bits = other.size_bits
        self.obj = other.obj
        self.name = other.name
        self.members = [dict(m) for m in other.members]
        self._tid = other._tid

    def _parse_decl(self, decl):
        decl = decl.strip()
        if decl in ("void",):
            self.kind = "void"
        elif decl.endswith("*"):
            self.kind = "ptr"
            self.obj = tinfo_t("void")
            self.size_bits = _ptr_bytes() * 8
        else:
            self.kind = "int"
            self.size_bits = 32

    # ------------------------------------------------------------------
    def create_udt(self, udt, decl_type):
        """``create_udt(udt_type_data_t &p, type_t decl_type)`` -- both required.

        ``decl_type`` used to default to ``BTF_STRUCT`` here; the C++ declares no
        default (typeinf.hpp:4028), so a call that omits it is an error in IDA.
        """
        self.kind = "udt"
        self.members = []
        self.size_bits = 0
        if isinstance(udt, udt_type_data_t):
            for udm in udt:
                self.members.append({"name": udm.name, "offset": udm.offset,
                                     "size": udm.size, "type": udm.type, "repr": None,
                                     "baseclass": udm.is_baseclass()})
        return True

    def add_udm(self, *args):
        """The two overloads ``apidoc/ida_typeinf.py:298-299`` documents.

        ``add_udm(udm, etf_flags=0, times=1, idx=-1)`` and
        ``add_udm(name, type, offset=0, etf_flags=0, times=1, idx=-1)``.
        ``times`` is "how many times to add the new member" and ``idx`` is "the
        index in the udm array where the new udm should be placed"; an ``idx``
        that would spoil the sorting order is "silently ignored" there, and the
        model has no sorting order, so a valid index inserts and the rest
        append.
        """
        if not args:
            raise TypeError("add_udm() missing the member")
        def opt(values, index, default):
            return values[index] if index < len(values) else default

        if isinstance(args[0], udm_t):
            uddm, rest = args[0], list(args[1:])
            if len(rest) > 3:
                raise TypeError("add_udm() takes at most 4 arguments")
            # rest[0] is etf_flags: accepted (the documented call shape) and
            # ignored -- it does not change a member of a fresh udt
            times, idx = opt(rest, 1, 1), opt(rest, 2, -1)
            member = {"name": uddm.name, "offset": uddm.offset,
                      "size": uddm.size, "type": uddm.type,
                      "repr": getattr(uddm, "repr", None),
                      "baseclass": bool(getattr(uddm, "baseclass", False))}
        else:
            if len(args) < 2:
                raise TypeError("add_udm() missing the type")
            name, mtif = args[0], args[1]
            rest = list(args[2:])
            if len(rest) > 4:
                raise TypeError("add_udm() takes at most 6 arguments")
            offset = opt(rest, 0, 0)          # rest[1] is etf_flags: ignored
            times, idx = opt(rest, 2, 1), opt(rest, 3, -1)
            try:
                size = mtif.size_bits
            except AttributeError:
                size = 0
            member = {"name": name, "offset": offset, "size": size,
                      "type": mtif, "repr": None, "baseclass": False}
        for _ in range(times):
            if idx is None or idx < 0 or idx >= len(self.members):
                self.members.append(member)
            else:
                self.members.insert(idx, member)
        return True

    def set_udm_type(self, idx, mtif, etf_flags=0, repr=None):
        if idx < 0 or idx >= len(self.members):
            return False
        member = self.members[idx]
        member["type"] = mtif
        try:
            member["size"] = mtif.size_bits
        except AttributeError:
            pass
        if repr is not None:
            member["repr"] = repr
        return True

    def set_udm_repr(self, idx, vrepr):
        if 0 <= idx < len(self.members):
            self.members[idx]["repr"] = vrepr
            return True
        return False

    def get_udt_details(self, udt):
        if self.kind != "udt":
            return False
        udt.members = []
        for member in self.members:
            udm = udm_t()
            udm.name = member["name"]
            udm.offset = member["offset"]
            udm.size = member["size"]
            udm.type = member["type"]
            udm.baseclass = bool(member.get("baseclass"))
            if member.get("repr") is not None:
                udm.repr = member["repr"]
            udt.append(udm)
        return True

    def get_type_name(self):
        """Name of a named type (``None`` when the type is anonymous)."""
        return self.name or None

    def find_udm(self, udm, strmem_flags=0):
        for i, member in enumerate(self.members):
            if member["name"] == udm.name:
                return i
        return -1

    def get_udt_nmembers(self):
        return len(self.members) if self.kind == "udt" else -1

    # ------------------------------------------------------------------
    def create_ptr(self, obj):
        if isinstance(obj, ptr_type_data_t):
            target = obj.obj_type
            taptr_bits = obj.taptr_bits
        else:
            target = obj
            taptr_bits = 0
        self.kind = "ptr"
        self.obj = target
        # "*__ptr32" is a four byte pointer even in a 64 bit database
        if taptr_bits & TAPTR_PTR32:
            self.size_bits = 32
        else:
            self.size_bits = _ptr_bytes() * 8
        self.taptr_bits = taptr_bits
        return True

    def create_array(self, obj, nelems=0):
        """``create_array(const tinfo_t &tif, uint32 nelems=0, uint32 base=0,
        type_t decl_type=BT_ARRAY)`` -- typeinf.hpp:4003, defined at :5975.

        ``nelems`` is the element count and it is what gives the array its
        size (``array_type_data_t ai(base, nelems); ai.elem_type = tif``,
        :5981-5982); ``0`` means "length unknown".  The model used to zero the
        size whatever it was given -- found by round 70's sweep for parameters
        the model never reads (§4.30), and it made ``get_size()`` of a 4-byte
        array of 3 elements the same as that of one of 0 elements.
        """
        self.kind = "array"
        self.obj = obj
        elem_bits = getattr(obj, "size_bits", 0)
        self.size_bits = elem_bits * nelems if nelems > 0 else 0
        return True

    def is_ptr(self):
        return self.kind == "ptr"

    def is_array(self):
        return self.kind == "array"

    def is_struct(self):
        return self.kind == "udt"

    def is_union(self):
        return False

    def get_size(self):
        if self.kind == "udt":
            end = 0
            for member in self.members:
                end = max(end, member["offset"] + member["size"])
            return (end + 7) // 8
        if self.kind == "ptr":
            return _ptr_bytes()
        if self.kind == "array":
            return (self.size_bits + 7) // 8
        return (self.size_bits + 7) // 8

    def get_unpadded_size(self):
        return self.get_size()

    def get_tid(self):
        if self._tid != BADADDR:
            return self._tid
        if self.name:
            return structstore.get_tid(self.name)
        return BADADDR

    # ------------------------------------------------------------------
    def set_named_type(self, til, name, ntf_flags=0):
        # replacing an existing name keeps its tid, like IDA does
        entry = structstore.get_by_name(name)
        if entry is None:
            tid = structstore.new_struct(name)
        else:
            tid = entry["tid"]
        structstore.STRUCTS[name]["members"] = [{
            "name": m["name"],
            "offset": m["offset"] // 8,
            "size": m["size"] // 8,
            "type": m["type"],
            # the value representation of a member survives a save/load cycle
            # (it is a field of udm_t: typeinf.hpp:5473)
            "repr": m.get("repr"),
            # a base class stays a base class in the database
            "baseclass": bool(m.get("baseclass")),
        } for m in self.members]
        self.name = name
        self._tid = tid
        return TERR_OK

    def get_named_type(self, til, name, btf_flags=0):
        entry = structstore.get_by_name(name)
        if entry is None:
            return False
        self._load_entry(name, entry)
        return True

    def get_type_by_tid(self, tid):
        entry = structstore.get_by_tid(tid)
        if entry is None:
            return False
        for name, value in structstore.STRUCTS.items():
            if value is entry:
                self._load_entry(name, entry)
                return True
        return False

    def _load_entry(self, name, entry):
        self.kind = "udt"
        self.name = name
        self._tid = entry["tid"]
        self.members = []
        for member in entry["members"]:
            self.members.append({
                "name": member["name"],
                "offset": member["offset"] * 8,
                "size": member["size"] * 8,
                "type": member.get("type"),
                "repr": member.get("repr"),
                "baseclass": bool(member.get("baseclass")),
            })

    def rename_type(self, name, ntf_flags=0):
        """``tinfo_t::rename_type(const char *name, int ntf_flags=0)`` -- typeinf.hpp:3453.

        Returns a ``tinfo_code_t`` (``TERR_OK`` or a ``TERR_*`` error), not a
        bool.  The model used to answer ``True`` and drop the name, so a test
        could believe a type had been renamed.  Found by round 70's sweep for
        parameters the model never reads (§4.30).
        """
        if not name:
            return TERR_BAD_NAME
        if not self.name:
            return TERR_BAD_TYPE
        if not structstore.rename_struct(self.name, name):
            return TERR_BAD_TYPE
        self.name = name
        self._tid = structstore.get_tid(name)
        return TERR_OK

    # ------------------------------------------------------------------
    def get_type_cmt(self):
        entry = structstore.get_by_name(self.name) if self.name else None
        return entry.get("cmt", "") if entry else ""

    def set_type_cmt(self, cmt, is_regcmt=False, etf_flags=0):
        # real IDA returns a tinfo_code_t (TERR_OK == 0 on success)
        entry = structstore.get_by_name(self.name) if self.name else None
        if entry is None:
            return TERR_BAD_TYPE
        entry["cmt"] = cmt or ""
        return TERR_OK

    def __repr__(self):
        return "<tinfo_t %s %s size=%s>" % (self.kind, self.name, self.get_size())


def get_named_type_tid(name):
    """Mock of the IDA 9.x replacement for ida_struct.get_struc_id()."""
    return structstore.get_tid(name)


def apply_tinfo(ea, tif, flags):
    """``apply_tinfo(ea, tif, flags)`` -- the three arguments the SDK has.

    ``flags`` used to default to 0 here, and no prototype gives it a default:
    ``bool ida_export apply_tinfo(ea_t ea, const tinfo_t &tif, uint32 flags)``
    (typeinf.hpp:2795-2798) has three required parameters, and every use in the
    SDK's own examples passes the third (``apply_tinfo(ea, tif,
    TINFO_DEFINITE)``).  A model that takes two would let a test pass a call
    that raises ``TypeMismatchError`` in IDA -- round 216 reads the declarations
    now and found it.
    """
    if tif is None:
        return False
    tid = tif.get_tid()
    if tid == BADADDR:
        return False
    return image.IMAGE.apply_struct(ea, tif.get_size() or 1, tid)


def parse_decls(til, decls, printer, hti_flags):
    """``parse_decls(til, input, printer, hti_flags)`` -- four required parameters.

    ``int ida_export parse_decls(til_t *til, const char *input, printer_t
    *printer, int hti_flags)`` (typeinf.hpp:2248-2252): the printer is required
    even when it is ``None``, which is what the header's own docstring says
    (``use msg or nullptr or your own callback``).  The model's two defaults
    were the third finding of round 216.
    """
    return 0
