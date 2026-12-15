import struct

import idautils
import ida_bytes
import ida_idaapi
import ida_segment
import ida_typeinf
import ida_nalt
import ida_idp

ida_idaapi.require("pyclassinformer")
ida_idaapi.require("pyclassinformer.ida_compat")
import pyclassinformer.ida_compat as ida_compat

#: How many bytes one pass of the RTTI scan reads from IDA at a time.
#:
#: The scan looks at every pointer slot of a data section, and it used to ask
#: IDA for one pointer per slot: an 8 MB `.rdata` was one million `get_64bit()`
#: calls, each with the SDK's own overhead.  A block is read once
#: (`ida_bytes.get_bytes`, one call) and unpacked in Python, so the same bytes
#: cost 128 calls; a block IDA cannot hand back whole falls back to the per-slot
#: read, which is what every slot used to cost (round 232).
SCAN_BLOCK = 0x10000


class segment_view(object):
    """The parts of a segment the plugin needs, read through the documented API.

    IDA 9.5 marks ``getseg()``, ``getnseg()``, ``get_segm_by_name()`` and
    ``get_segm_class()`` as ``IDA_DEPRECATED`` (``segment.hpp:989``, ``:1038``,
    ``:1115`` and ``:1611``): they hand out a ``segment_t *`` whose lifetime is
    the caller's problem, and ``getnseg()`` may have to refresh the whole
    segmentation.  The replacements are ``get_segment_info()`` (``:1012``),
    ``get_segment_info_by_num()`` (``:1048``), ``get_segment_ea_by_name()``
    (``:1122``) and ``segment_info_t::get_sclass()`` (``:203``), all of which
    fill or return values instead of pointers.

    Older IDAs only have the pointer calls, so those stay as the fallback: the
    helpers below pick whichever the running IDA offers, and both paths return
    this same value type.  ``SFL_HEADER`` is ``0x40`` (``segment.hpp:87``).
    """

    __slots__ = ("start_ea", "end_ea", "bitness", "name", "sclass", "header")

    def __init__(self, start_ea, end_ea, bitness, name="", sclass="", header=False):
        self.start_ea = start_ea
        self.end_ea = end_ea
        self.bitness = bitness
        self.name = name
        self.sclass = sclass
        self.header = header

    def is_header_segm(self):
        return self.header

    def as_tuple(self):
        """The fields, for comparing two views read through different APIs."""
        return tuple(getattr(self, a) for a in self.__slots__)

    def __repr__(self):
        return "<segment %s %#x-%#x bitness=%d>" % (self.name, self.start_ea, self.end_ea, self.bitness)


def _has_segment_info():
    """Is the documented (9.5) segment API available?"""
    return hasattr(ida_segment, "get_segment_info") and hasattr(ida_segment, "segment_info_t")


def _gsi_flags():
    """GSI_NAME|GSI_SCLASS (segment.hpp:996-999): the two strings we read."""
    return getattr(ida_segment, "GSI_NAME", 0) | getattr(ida_segment, "GSI_SCLASS", 0)


def _view_from_info(si):
    return segment_view(
        si.start_ea, si.end_ea, si.get_bitness(),
        ida_compat.as_text(si.get_name()), ida_compat.as_text(si.get_sclass()),
        (si.get_flags() & getattr(ida_segment, "SFL_HEADER", 0x40)) != 0)


def _view_from_segment(seg):
    if seg is None:
        return None
    return segment_view(
        seg.start_ea, seg.end_ea, seg.bitness,
        ida_compat.as_text(getattr(seg, "name", "")),
        ida_compat.as_text(ida_segment.get_segm_class(seg)),
        bool(seg.is_header_segm()))


def get_segment_at(ea):
    """The segment containing ``ea``, or None."""
    if _has_segment_info():
        si = ida_segment.segment_info_t()
        if ida_segment.get_segment_info(si, ea, _gsi_flags()):
            return _view_from_info(si)
        return None
    return _view_from_segment(ida_segment.getseg(ea))


def get_segment_by_num(n):
    """Segment number ``n`` (0..get_segm_qty()-1), or None."""
    if _has_segment_info():
        si = ida_segment.segment_info_t()
        if ida_segment.get_segment_info_by_num(si, n, _gsi_flags()):
            return _view_from_info(si)
        return None
    return _view_from_segment(ida_segment.getnseg(n))


def get_segment_by_name(name):
    """The first segment named ``name``, or None."""
    if hasattr(ida_segment, "get_segment_ea_by_name"):
        ea = ida_segment.get_segment_ea_by_name(name)
        if ea == ida_idaapi.BADADDR:
            return None
        return get_segment_at(ea)
    return _view_from_segment(ida_segment.get_segm_by_name(name))


def copy_udm(member):
    """Copy a structure member into a ``udm_t`` of our own.

    ``udm_t.offset``/``.size`` are in *bits* (typeinf.hpp:5468), so nothing is
    converted here.
    """
    udm = ida_typeinf.udm_t()
    for attribute in ("name", "offset", "size", "cmt"):
        value = getattr(member, attribute, None)
        if value is not None:
            try:
                setattr(udm, attribute, value)
            except Exception:
                pass
    member_type = getattr(member, "type", None)
    if member_type is not None:
        try:
            udm.type = member_type
        except Exception:
            pass
    return udm


def get_member_by_name(tif, name):
    """Return the member ``name`` of the structure ``tif`` as a ``udm_t``.

    IDA 8.5 removed ida_struct.get_member_by_name() and IDA 9.0 removed
    ida_struct completely, so the documented replacement is
    ``tinfo_t.find_udm()`` (typeinf.hpp:3725).  Two things about it are not
    documented: it only promises the *index* of the member ("\return the index
    of the found member or -1"), not that it fills in the member you passed in,
    and a member read out of a local ``udt_type data_t`` must not outlive it.
    So the index is used to pick the member out of ``get_udt_details()`` and a
    copy of it is returned.
    """
    if tif is None:
        return None
    if not tif.is_struct():
        return None

    key = ida_typeinf.udm_t()
    key.name = name
    try:
        idx = tif.find_udm(key, ida_typeinf.STRMEM_NAME)
    except Exception:
        idx = -1

    udt = ida_typeinf.udt_type_data_t()
    if tif.get_udt_details(udt):
        for i, member in enumerate(udt):
            if (idx != -1 and i == idx) or getattr(member, "name", None) == name:
                return copy_udm(member)
    if idx != -1:
        # the kernel did fill the argument in, but the details are missing
        return copy_udm(key)
    return None


def get_offset_ptr(v, force_bitness=False):
    """Read the pointer/offset stored at ``v``."""
    target_ea = ida_idaapi.BADADDR
    if v == ida_idaapi.BADADDR:
        return target_ea
    flags = ida_bytes.get_full_flags(v)
    if not force_bitness and ida_bytes.is_qword(flags):
        target_ea = ida_bytes.get_qword(v)
    elif not force_bitness and ida_bytes.is_dword(flags):
        target_ea = ida_bytes.get_dword(v)
    else:
        seg = get_segment_at(v)
        if seg is None:
            return target_ea
        off_size = 1 << (seg.bitness + 1)
        if off_size == 8:
            target_ea = ida_bytes.get_qword(v)
        elif off_size == 4:
            target_ea = ida_bytes.get_dword(v)
        elif off_size == 2:
            target_ea = ida_bytes.get_word(v)
        else:
            target_ea = ida_bytes.get_byte(v)
    return target_ea


def get_offset_fptr(v, force_bitness=False, u=None):
    """Read the pointer at ``v`` and return it if it points to code."""
    target_ea = ida_idaapi.BADADDR
    tmp_ea = get_offset_ptr(v, force_bitness)
    if u is not None:
        tmp_ea = u.normalize_code_ptr(tmp_ea)
    if tmp_ea == ida_idaapi.BADADDR:
        return target_ea
    flags = ida_bytes.get_full_flags(tmp_ea)
    if ida_bytes.is_code(flags):
        target_ea = tmp_ea
    return target_ea


def _note_unexplored_slot(vtable, ea, u):
    """Report a slot that holds a code address IDA has not analysed as code.

    The walk stops at the first slot that does not point to code, which is the
    end of the vftable in every layout a compiler produces (the next slot is the
    locator pointer of the next vftable, or padding).  A slot whose *value* is
    inside the code segment but that IDA has not turned into code is different:
    it is a method, and it takes every later method of that vftable with it.
    Dropping them silently would make a short list look complete.
    """
    raw = u.normalize_code_ptr(get_offset_ptr(ea, force_bitness=True))
    if raw in (0, ida_idaapi.BADADDR) or u.text is None:
        return
    if not (u.text.start_ea <= raw < u.text.end_ea):
        return
    if ida_bytes.is_code(ida_bytes.get_full_flags(raw)):
        return
    slots = getattr(u, "truncated_slots", None)
    if slots is None:
        slots = u.truncated_slots = {}
    slots[vtable] = {"slot": ea, "value": raw, "reason": "no_code", "max_entries": None}

    seen = getattr(u, "_unexplored_notes", None)
    if seen is None:
        seen = u._unexplored_notes = set()
    if ea in seen:
        return
    seen.add(ea)
    print("[PyClassInformer] Note: the method walk of the vftable at {:#x} stopped at "
          "{:#x}: the slot holds {:#x}, an address inside the code segment that IDA "
          "has not made code. The methods after it are not reported."
          .format(vtable, ea, raw))


def _note_structure_check(vtable, ea, e, u):
    """One line when the walk cannot check a slot against the structure types.

    The walk stops at the beginning of a typed structure: the slot in front of
    the next vftable is a member of ``RTTICompleteObjectLocator`` in a database
    that has the structures applied.  If the check itself raises, the walk
    cannot tell and keeps going, so a method list may include slots that belong
    to the next structure -- a list that is too long, which no other surface can
    see.  Once per run is enough for the note: the cause is one missing API, not
    one vftable.  The record is per vftable (the first slot the check raised on,
    with the exception), so the row that may be too long can say it itself.
    """
    unchecked = getattr(u, "unchecked_ends", None)
    if unchecked is None:
        unchecked = u.unchecked_ends = {}
    unchecked.setdefault(vtable, {"slot": ea,
                                  "error": "{}: {}".format(type(e).__name__, e)})
    if getattr(u, "structure_check_failed", False):
        return
    u.structure_check_failed = True
    print("[PyClassInformer] Note: the end of the vftable at {:#x} could not be "
          "checked against the structure types ({}: {}). A method list may include "
          "slots that belong to the next structure."
          .format(ea, type(e).__name__, e))


def get_vtbl_methods(target_ea, u=None, max_entries=8192):
    """Yield the addresses of the virtual methods stored in the vftable.

    A vftable is a run of pointers to code.  The run ends at the first slot
    that does not point to code anymore (e.g. the RTTI pointer of the next
    vftable, which points into a data section), at the end of the segment, or
    when a structure type starts.

    The previous implementation relied on ida_bytes.next_that(has_xref) to
    find the end of the vftable, which depends on whether IDA created offsets
    for the method slots - something that differs between IDA versions and
    analysis settings (and made the plugin report a single method per vftable
    in some databases).  Walking the slots is deterministic.
    """
    if u is None:
        u = utils.get()

    seg = get_segment_at(target_ea)
    if seg is None:
        return

    item_diff = 1 << (seg.bitness + 1)
    ea = target_ea
    n = 0
    while ea != ida_idaapi.BADADDR and ea + item_diff <= seg.end_ea and n < max_entries:
        # stop when the slot does not hold a pointer to code anymore
        target = get_offset_fptr(ea, force_bitness=True, u=u)
        if target == ida_idaapi.BADADDR:
            _note_unexplored_slot(target_ea, ea, u)
            break

        yield target
        n += 1

        nxt = ea + item_diff
        if nxt + item_diff > seg.end_ea:
            break
        # stop at the beginning of another (typed) structure such as the RTTI
        # pointer of the next vftable
        try:
            if ida_bytes.is_struct(ida_bytes.get_full_flags(nxt)):
                break
        except Exception as e:
            _note_structure_check(target_ea, nxt, e, u)
        ea = nxt

    # a vftable that did not end but hit the cap is not silently cut short: it
    # is said out loud and recorded, so every surface can say that the list is
    # short (the reason differs from a slot that points nowhere, which is the
    # normal end of a table)
    if n >= max_entries:
        nxt = target_ea + n * item_diff
        if nxt + item_diff <= seg.end_ea \
                and get_offset_fptr(nxt, force_bitness=True, u=u) != ida_idaapi.BADADDR:
            slots = getattr(u, "truncated_slots", None)
            if slots is None:
                slots = u.truncated_slots = {}
            slots[target_ea] = {"slot": nxt, "value": get_offset_fptr(
                nxt, force_bitness=True, u=u), "reason": "limit",
                "max_entries": max_entries}
            print("[PyClassInformer] Warning: the vftable at {:#x} is longer than "
                  "the method walk reads (max_entries = {}). The slots after that "
                  "are not reported.".format(target_ea, max_entries))


class utils(object):
    text = 0
    data = 0
    rdata = 0
    valid_ranges = []
    within = lambda self, x, rl: any([True for r in rl if r[0] <= x <= r[1]])

    REF_OFF = 0
    x64 = 0
    PTR_TYPE = 0
    PTR_SIZE = 0

    #: cache of instances, keyed by the currently opened database
    _instances = {}

    #: cache for get_cols_by_col(): (result dict, {(tdea, chdea): [COL]})
    _cols_cache = None

    def __init__(self):
        #: the vftables that only a symbol named and that were dropped (see
        #: msvc_rtti.add_symbol_vftables): the report names them, with the
        #: address and the symbol, and says why
        self.symbol_vftables_skipped = []
        #: True once the end-of-vftable check against the structure types raised
        self.structure_check_failed = False
        #: ``{vftable: {"slot", "error"}}``: the vftables whose end could not be
        #: checked against the structure types, with the slot the check raised on
        #: and the exception.  The flag above says that at least one did; this
        #: says which, so the row itself can say that its list may be too long
        self.unchecked_ends = {}
        #: ``{vftable: {"slot", "value", "reason", "max_entries"}}``: where a
        #: method walk stopped before the end of the table (see
        #: get_vtbl_methods).  ``reason`` is ``no_code`` (the slot holds an
        #: address inside the code segment that IDA has not made code) or
        #: ``limit`` (the walk hit ``max_entries``); empty when every list is
        #: complete
        self.truncated_slots = {}
        #: the ranges the last parse looked at (see rtti_parser.run).  It is not
        #: ``valid_ranges``: that answers "is this address inside the database"
        #: and covers every data segment, while the default search area is
        #: ``.rdata`` only -- a report must not claim more than was read
        self.scanned_ranges = None
        self.text = get_segment_by_name(".text")
        if self.text is None:
            # some binaries rename sections (packed/protected samples).  Fall
            # back to the first code segment so that vftables can still be
            # validated.
            self.text = self._get_code_segment()

        self.data = get_segment_by_name(".data")
        self.rdata = get_segment_by_name(".rdata")
        # try to use rdata if there actually is an rdata segment, otherwise just use data
        if self.rdata is not None and self.data is not None:
            self.valid_ranges = [(self.rdata.start_ea, self.rdata.end_ea), (self.data.start_ea, self.data.end_ea)]
        # fail safe for renaming segment names
        else:
            self.valid_ranges = []
            for seg in utils.get_data_segments():
                self.valid_ranges.append((seg.start_ea, seg.end_ea))

        # importing the plugin does not require an open database
        seg0 = get_segment_by_num(0)
        self.x64 = (seg0 is not None and seg0.bitness == 2)
        if self.x64:
            self.PTR_TYPE = ida_bytes.FF_QWORD
            self.REF_OFF = ida_nalt.REF_OFF64
            self.PTR_SIZE = ida_compat.ptr_size(self.x64)
            self.get_ptr = ida_bytes.get_64bit
            #: the same read for a whole block of slots at once (round 232)
            self.ptr_format = struct.Struct("<Q")
        else:
            self.PTR_TYPE = ida_bytes.FF_DWORD
            self.REF_OFF = ida_nalt.REF_OFF32
            self.PTR_SIZE = ida_compat.ptr_size(self.x64)
            self.get_ptr = ida_bytes.get_32bit
            self.ptr_format = struct.Struct("<I")

        # ARM (32 bit) stores the Thumb state in the lowest bit of function
        # pointers, as well as RTTI vftable entries.
        try:
            self.is_arm32 = (ida_idp.ph.id == ida_idp.PLFM_ARM and not self.x64)
        except Exception:
            self.is_arm32 = False

    @classmethod
    def get(cls, refresh=False):
        """Return the utils instance for the database that is currently open.

        ``ida_idaapi.require()`` caches Python modules, so a module level
        ``utils()`` instance would keep pointing to a database that the user
        has already closed.  Reusing a per-database instance fixes that.
        """
        try:
            key = (ida_nalt.get_input_file_path(), ida_nalt.get_imagebase())
        except Exception:
            key = None
        if key is not None and not refresh:
            inst = cls._instances.get(key)
            if inst is not None:
                return inst
        inst = cls()
        if key is not None:
            cls._instances = {key: inst}
        return inst

    @staticmethod
    def _get_code_segment():
        for n in range(ida_segment.get_segm_qty()):
            seg = get_segment_by_num(n)
            if seg and ida_compat.as_text(seg.sclass) == "CODE":
                return seg
        return None

    @staticmethod
    def get_data_segments():
        for n in range(ida_segment.get_segm_qty()):
            seg = get_segment_by_num(n)
            if seg and ida_compat.as_text(seg.sclass) == "DATA" \
                    and not seg.is_header_segm():
                yield seg

    def update_valid_ranges(self):
        self.valid_ranges = []
        for seg in utils.get_data_segments():
            self.valid_ranges.append((seg.start_ea, seg.end_ea))

    def normalize_code_ptr(self, ea):
        """Clear the Thumb bit of a function pointer on 32 bit ARM."""
        if ea == ida_idaapi.BADADDR:
            return ea
        if self.is_arm32 and (ea & 1):
            return ea & ~1
        return ea

    def in_text(self, ea):
        if self.text is None:
            return True
        return self.text.start_ea <= ea < self.text.end_ea

    def valid_ptr(self, ea, rl=None):
        """Return True if ``ea`` points somewhere inside the database."""
        if ea is None or ea == ida_idaapi.BADADDR or ea == 0:
            return False
        if rl is None:
            rl = self.valid_ranges
        return self.within(ea, rl)

    # for 32-bit binaries, the RTTI structs contain absolute addresses, but for
    # 64-bit binaries, they're offsets from the image base.
    def x64_imagebase(self):
        if self.x64:
            return ida_nalt.get_imagebase()
        else:
            return 0

    def read_block(self, ea, size):
        """``size`` bytes at ``ea`` in one SDK call, or ``None`` where IDA will not.

        ``ida_bytes.get_bytes`` answers ``None`` for a range it cannot read out
        whole -- a gap, an unloaded byte, the end of a segment -- and the scan
        then reads that block slot by slot, which is what it used to do for
        every slot (round 232).
        """
        if size <= 0:
            return None
        data = ida_bytes.get_bytes(ea, size)
        if data is None or len(data) != size:
            return None
        return data

    def block_pointers(self, data):
        """The pointer values of a whole block, as a list."""
        return [item[0] for item in self.ptr_format.iter_unpack(data)]

    def get_strlit(self, addr, max_len=8192):
        """Return the NUL terminated string at ``addr`` as bytes, or None.

        RTTI class names are mangled and can easily exceed a few hundred
        characters (template heavy STL code), so the whole string is read in
        one go instead of scanning bytes one by one.
        """
        if addr is None or addr == ida_idaapi.BADADDR:
            return None
        try:
            b = ida_bytes.get_strlit_contents(addr, -1, ida_nalt.STRTYPE_C)
        except Exception:
            b = None
        if b:
            if len(b) > max_len:
                print("[PyClassInformer] Warning: the string at {:#x} is {} bytes long, "
                      "which is more than the {} bytes PyClassInformer reads. The class "
                      "it names is not reported.".format(addr, len(b), max_len))
                return None
            return b

        # fall back to a byte wise scan (e.g. when the bytes are undefined)
        length = 0
        while length < max_len:
            c = ida_bytes.get_byte(addr + length)
            if c is None or c == 0 or c == ida_idaapi.BADADDR:
                break
            length += 1
        if length == 0:
            return None
        if length >= max_len:
            print("[PyClassInformer] Warning: the string at {:#x} is longer than the {} "
                  "bytes PyClassInformer reads. The class it names is not reported."
                  .format(addr, max_len))
            return None
        try:
            return ida_bytes.get_bytes(addr, length)
        except Exception:
            return None

    def get_strlen(self, addr, max_len=8192):
        b = self.get_strlit(addr, max_len)
        if b is None:
            return None
        return len(b)

    def is_vtable(self, addr):
        """Is ``addr`` the first slot of a vftable (i.e. a pointer to code)?

        The slot in front of a vftable holds the pointer to the RTTI complete
        object locator, so the two slots are checked together.  This does not
        depend on the presence of xrefs, which makes the detection stable
        across IDA versions and analysis settings.

        The RTTI structures are dword aligned, so a pointer in front of a code
        slot that lands in a data section but is *not* aligned is not a
        locator; without the alignment check any such slot made a vftable.
        :meth:`pyclassinformer.msvc_rtti.rtti_parser.parse` inlines these
        checks for speed -- keep the two in sync.
        """
        function = self.normalize_code_ptr(self.get_ptr(addr))
        if not self.in_text(function):
            return False
        # the slot in front of a vftable points to its RTTI in a data section
        if addr < self.PTR_SIZE:
            return False
        colptr = self.get_ptr(addr - self.PTR_SIZE)
        if not self.within(colptr, self.valid_ranges):
            return False
        # ... and that pointer is dword aligned, because it points at a struct
        return (colptr & 3) == 0

    @staticmethod
    def to_signed32(n):
        n = n & 0xffffffff
        return n | (-(n & 0x80000000))

    @staticmethod
    def get_refs_to(ea, exact=True):
        """Yield the addresses that reference ``ea``.

        IDA 9.5 also reports pointers to Thumb functions (function address+1)
        unless ida_xref.XREF_EXACT is used.  Passing XREF_EXACT keeps the
        behaviour identical on every version.
        """
        for xref in idautils.XrefsTo(ea, ida_compat.xref_flags(0, exact)):
            yield xref.frm

    @staticmethod
    def get_data_refs_to(ea, exact=True):
        """Yield the addresses that reference ``ea`` as data.

        This is what :func:`idautils.DataRefsTo` does (``XREF_DATA``), plus
        ``XREF_EXACT`` so that IDA 9.5's extra Thumb/MIPS16 aliases are not
        reported twice.
        """
        import ida_xref
        flags = ida_compat.xref_flags(getattr(ida_xref, "XREF_DATA", 0x02), exact)
        for xref in idautils.XrefsTo(ea, flags):
            yield xref.frm

    @staticmethod
    def get_moff_by_name(struc, name):
        """Return the byte offset of a member of a structure."""
        member = get_member_by_name(struc, name)
        if member is None:
            return -1
        try:
            return member.soff
        except AttributeError:
            # ida_typeinf.udm_t stores offsets in bits
            return member.offset // 8

    def get_cols_by_col(self, col, vftables):
        """Return every COL that belongs to the same class as ``col``.

        A class with multiple vftables (multiple inheritance) has one COL per
        vftable, and all of them share the same type descriptor and the same
        class hierarchy descriptor.  Grouping the COLs this way is much more
        reliable than the xref based detection alone, which depends on how IDA
        happened to create the references.

        The grouping is cached per result dictionary: without it, looking up
        the COLs of every vftable is quadratic (one full pass per vftable),
        which is slow on binaries with hundreds of classes.
        """
        tdea = getattr(col, "tdea", None)
        chdea = getattr(col, "chdea", None)
        if tdea in (None, ida_idaapi.BADADDR) and chdea in (None, ida_idaapi.BADADDR):
            # a vftable that only a symbol names has no RTTI structures: there
            # is nothing to group by, and the class is the one of this vftable
            return [col]

        cols = None
        if tdea is not None and chdea is not None:
            groups = self._col_groups(vftables)
            key = (tdea, chdea)
            cols = {}
            for other in groups.get(key, ()):
                cols[other.ea] = other
            for other in groups.get((tdea, None), ()):
                cols[other.ea] = other
            for other in groups.get((None, chdea), ()):
                cols[other.ea] = other
            # ``cols`` cannot be empty after this line -- the column asked about
            # is in it -- so the ``cols is None`` below is the fallback and only
            # the fallback.  The empty check that stood here could not run and
            # was removed in round 221.
            cols[col.ea] = col

        if cols is None:
            # generic fall back for objects without the RTTI descriptors
            cols = {}
            for other in vftables.values():
                if other is col:
                    cols[other.ea] = other
                    continue
                try:
                    same_td = other.tdea != ida_idaapi.BADADDR and other.tdea == col.tdea
                    same_chd = other.chdea != ida_idaapi.BADADDR and other.chdea == col.chdea
                except AttributeError:
                    continue
                if same_td or same_chd:
                    cols[other.ea] = other

        # xref based detection, as a fallback for caller provided COL objects.
        # The locators are looked up by their address instead of walking every
        # vftable for every class, which was quadratic in the number of
        # vftables (round 232).
        by_ea = self._col_index(vftables)
        try:
            x = set(self.get_refs_to(col.tdea))
            y = set(self.get_refs_to(col.tid))
            for ea in x & y:
                other = by_ea.get(ea)
                if other is not None:
                    cols[ea] = other
        except Exception:
            pass

        return sorted(cols.values(), key=lambda c: (c.offset, c.ea))

    def _col_index(self, vftables):
        """Cache of ``col.ea -> col`` for the given result dictionary."""
        return self._col_tables(vftables)[1]

    def _col_groups(self, vftables):
        """Cache of ``(tdea, chdea) -> [COL]`` for the given result dictionary."""
        return self._col_tables(vftables)[0]

    def _col_tables(self, vftables):
        """The two lookups of a result dictionary, built once and kept together."""
        cache = getattr(self, "_cols_cache", None)
        if cache is not None and cache[0] is vftables:
            return cache[1], cache[2]

        groups = {}
        by_ea = {}
        for other in vftables.values():
            tdea = getattr(other, "tdea", None)
            chdea = getattr(other, "chdea", None)
            groups.setdefault((tdea, chdea), []).append(other)
            by_ea[getattr(other, "ea", None)] = other
        self._cols_cache = (vftables, groups, by_ea)
        return groups, by_ea

    def get_col_offs_by_cols(self, cols):
        col_offs = []
        for col in cols:
            if getattr(col, "ea", ida_idaapi.BADADDR) in (None, ida_idaapi.BADADDR):
                # no locator to read an offset from (a symbol named the vftable)
                continue
            # the offset of the "offset" member is known from the layout spec
            # (see pyclassinformer.msvc_rtti), so prefer it over the database
            off = None
            try:
                off = col.offsets.get("offset")
            except AttributeError:
                off = None
            if off is None:
                off = self.get_moff_by_name(getattr(col, "struc", None), "offset")
            if off is None or off < 0:
                # RTTICompleteObjectLocator::offset follows signature in both
                # bitnesses (0, then 4)
                off = 4
            col_offs.append(ida_bytes.get_32bit(col.ea + off))
        return col_offs

    def get_col_offs(self, col, vftables):
        cols = self.get_cols_by_col(col, vftables)
        # get the offsets in COLs
        col_offs = self.get_col_offs_by_cols(cols)
        return col_offs

    def _subobject_start(self, col, path, offset, spots, bca):
        """The position in ``path`` of the entry that starts the subobject.

        The entry whose ``mdisp`` is the vftable's offset, unless a *virtual*
        base owns that vftable: a virtual base never states its offset, so the
        array is read for it (``vi_offsets()``), and a base inside it that also
        sits there -- ``A`` at ``V2``'s offset -- starts at the same address but
        inside the base, which is the one that owns the vftable (round 277).
        """
        deepest = None
        for position, bcd in enumerate(path):
            if getattr(bcd, "pdisp", -1) >= 0:
                deepest = position
        #: every hop the path crosses can own the vftable at ``offset`` -- a
        #: virtual base inside a virtual base puts two of them on one path
        #: (round 279) -- so the *deepest* of those that sit there is the one
        #: whose subobject the vftable starts
        hops_of = getattr(bca, "vi_hop_positions", None)
        if hops_of is not None:
            try:
                crosses = hops_of(col, path)
            except Exception:
                crosses = []
            owner = None
            for index, position in crosses:
                if index < len(spots) and spots[index] == offset:
                    owner = position
            if owner is not None:
                return owner
        hop_of = getattr(bca, "vi_hop", None)
        if deepest is not None and hop_of is not None:
            index, count = hop_of(col, path)
            if count and index < len(spots) and spots[index] == offset:
                return deepest
        for position, bcd in enumerate(path):
            if getattr(bcd, "mdisp", None) == offset:
                return position
        return deepest if deepest is not None else 0

    def get_col_bases(self, col, vftables):
        """The base class descriptors of the hierarchy path of this vftable.

        A class whose hierarchy descriptor is damaged has no base class array
        and therefore no base classes; that is not an error here, the parser
        already reported why the hierarchy is missing.
        """
        # for checking if a class has multiple vftables or not
        col_offs = self.get_col_offs(col, vftables)

        bases = []
        bca = col.chd.bca if getattr(col, "chd", None) is not None else None
        if bca is None:
            return bases
        #: where each virtual base's own vftable is, in the array's order
        spots = []
        if len(col_offs) > 1:
            try:
                spots = bca.vi_offsets(col, col_offs)
            except Exception:
                spots = []
        paths = bca.paths.get(col.offset, [])
        for path in paths:
            if not path:
                continue
            # for SI and MI but there is only one vftable: every entry belongs
            # -- unless the class's own vftable is not at offset 0, which is
            # where a class whose first base has no vftable keeps it (round 278)
            start = 0 if not col.offset else self._subobject_start(
                col, path, col.offset, spots, bca)
            # append the entry that starts the subobject and every entry after it
            for bcd in path[start:]:
                if bcd not in bases:
                    bases.append(bcd)
        return bases
