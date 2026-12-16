"""Builds a synthetic MSVC RTTI layout inside the mock IDA image.

The generated layout follows the real MSVC rules:

  * RTTITypeDescriptor   : [pVFTable][spare][name]  (pVFTable/spare are full
                           pointers; the name is the type mangling)
  * RTTICompleteObjectLocator : RVAs on x64, absolute pointers on x86
  * RTTIClassHierarchyDescriptor : signature/attribute/numBaseClasses/pBCA
  * RTTIBaseClassArray   : array of pointers/RVAs to the BCDs
  * RTTIBaseClassDescriptor : pTD, numContainerBases, mdisp, pdisp, vdisp,
                              attributes, pCHD
  * vftable              : [pointer to the COL][method pointers...]

The class hierarchy of the BCA is emitted in the depth first order that MSVC
uses (class, its first base and that base's bases, then the next base...).
"""

import image
from image import Image, align_up, KIND_CODE, KIND_DATA


def mangle_type(name, kind="V"):
    """Mangle a class name the way MSVC stores it in a TypeDescriptor."""
    parts = [p for p in name.split("::")]
    parts.reverse()
    return ".?A" + kind + "@".join(parts) + "@@"


def vftable_symbol(name):
    """Mangle a class name the way MSVC names its vftable symbol."""
    parts = [p for p in name.split("::")]
    parts.reverse()
    return "??_7" + "@".join(parts) + "@@6B@"


class Allocator(object):
    def __init__(self, start, end):
        self.cur = start
        self.end = end

    def alloc(self, size, alignment=4):
        ea = align_up(self.cur, alignment)
        if ea + size > self.end:
            raise RuntimeError("out of space: need %#x bytes at %#x" % (size, ea))
        self.cur = ea + size
        return ea


class RTTIImage(object):
    """Builds the image, keeps the expected results for the tests."""

    def __init__(self, x64=True, input_file="C:/samples/fake.exe"):
        if x64:
            imagebase = 0x140000000
            bitness = 2
            self.ptr_size = 8
        else:
            imagebase = 0x400000
            bitness = 1
            self.ptr_size = 4

        self.x64 = x64
        self.ptr_size = 8 if x64 else 4
        self.imagebase = imagebase
        self.img = Image(imagebase=imagebase, bitness=bitness, input_file=input_file)

        self.text = self.img.add_segment(imagebase + 0x1000, 0x2000, ".text", "CODE")
        self.rdata = self.img.add_segment(imagebase + 0x3000, 0x6000, ".rdata", "DATA")
        self.data = self.img.add_segment(imagebase + 0x9000, 0x1000, ".data", "DATA")

        self.text_alloc = Allocator(self.text.start_ea, self.text.end_ea)
        self.data_alloc = Allocator(self.rdata.start_ea, self.rdata.end_ea)
        #: for the rare data that lives in .data instead of .rdata
        self.dseg_alloc = Allocator(self.data.start_ea, self.data.end_ea)

        #: the offset of a second direct base: a poly subobject is 8 bytes in
        #: the layouts this builder writes, on both widths (the value the base
        #: class descriptors of the 32 bit fixtures have always carried)
        self.poly_size = 8
        #: when False, functions are left unnamed (IDA would show sub_XXX)
        self.name_functions = True
        #: 32 bit ARM stores the Thumb state in bit 0 of a function pointer
        self.thumb = False
        #: processor name reported by ida_ida.inf_get_procname()
        self.procname = "metapc"
        #: what ida_ida.inf_get_filetype() reports (0x18 is f_PE)
        self.filetype = 0x18
        #: what ida_loader.get_file_type_name() reports
        self.filetype_name = "Portable executable for 80386 (PE)"
        #: set to override the platform the procname implies
        self.platform = None
        self.expected = {"vftables": {}, "classes": {}}
        self.td_eas = {}
        self.func_eas = {}

    # ------------------------------------------------------------------
    def use(self):
        """Make this image the active database."""
        import ida_idp
        image.IMAGE = self.img
        image.IMAGE.procname = self.procname
        image.IMAGE.filetype = self.filetype
        image.IMAGE.filetype_name = self.filetype_name
        name = (self.procname or "").lower()
        if self.platform is not None:
            ida_idp.ph.id = self.platform
        elif name.startswith("arm"):
            ida_idp.ph.id = ida_idp.PLFM_ARM
        elif name.startswith(("mips", "r4300", "r5900")):
            ida_idp.ph.id = ida_idp.PLFM_MIPS
        elif name.startswith(("ppc", "powerpc")):
            ida_idp.ph.id = ida_idp.PLFM_PPC
        else:
            ida_idp.ph.id = ida_idp.PLFM_386

    def rva(self, ea):
        if self.x64:
            return ea - self.imagebase
        return ea

    def read_uint(self, ea, size):
        return self.img.read_uint(ea, size)

    # ------------------------------------------------------------------
    def add_function(self, name, size=0x10, kind="user"):
        """Define a function; ``kind`` is the name kind IDA would give it.

        A function the analysis creates carries a ``dummy`` name (``sub_...``),
        which is what ``method_classifier.rename_func()`` may replace; the
        fixture's own constructors are named by hand, so they keep ``user``
        (round 233).
        """
        ea = self.text_alloc.alloc(size, 0x10)
        self.img.define(ea, KIND_CODE, size)
        if self.name_functions:
            self.img.set_name(ea, name, kind)
        import ida_funcs
        self.img.funcs[ea] = ida_funcs.func_t(ea, ea + size)
        self.func_eas[name] = ea
        return ea

    def _define_offset(self, ea, target, size=None):
        """Define a pointer/offset slot and its xref."""
        size = size or self.ptr_size
        self.img.define(ea, KIND_DATA, size)
        self.img.add_xref(ea, target, 1)
        return ea

    # ------------------------------------------------------------------
    def build(self, classes, extra_purecall=True):
        """Create the RTTI of ``classes`` and return the expected results.

        ``classes`` is a list of dicts:
            {"name": "Dog", "bases": ["Animal"], "chd_flags": 0,
             "vftables": [{"offset": 0, "methods": ["Dog::v1"]}]}

        ``bases`` names the *direct* base classes, in declaration order, and the
        base class array is written the way MSVC writes it: the class itself,
        then every base in depth-first order -- each base followed by its own
        bases -- with ``numContainedBases`` counting the entries that base's own
        hierarchy holds and ``mdisp`` naming the subobject's offset.  A class
        with one direct base puts it at offset 0 and a class with several puts
        them at 8, 16, ... (the poly subobject size this builder assumes), and a
        base of a base sits at its parent's offset plus its own.  Until round
        274 the array held the class and its direct bases only, every entry
        after the class claimed zero contained bases, and a repeated base was
        written at the *first* occurrence's offset, so a hierarchy deeper than
        one level and a base reachable twice could not be described at all.
        """
        img = self.img

        # the classes by name, for the hierarchy walk (a base that is named but
        # not described here has no base classes of its own)
        table = {cls["name"]: cls for cls in classes}

        # collect every type name (classes and bases)
        names = []
        for cls in classes:
            if cls["name"] not in names:
                names.append(cls["name"])
            for base in cls.get("bases", []):
                # a base is a name, or (name, mdisp, pdisp, vdisp) for a virtual
                # base (see _walk)
                base = base[0] if isinstance(base, tuple) else base
                if base not in names:
                    names.append(base)

        # ---- type descriptors ----------------------------------------
        header = 16 if self.x64 else 8
        for name in names:
            mangled = mangle_type(name)
            # the size is of the *bytes*, which is what `write_string()` writes:
            # a name outside ASCII is more bytes than characters, and sizing it
            # by `len()` cut the string at the block's edge (round 179)
            size = header + len(mangled.encode("utf-8")) + 1
            ea = self.data_alloc.alloc(align_up(size, 4))
            img.write_uint(ea, 0, self.ptr_size)                 # pVFTable
            img.write_uint(ea + self.ptr_size, 0, self.ptr_size)  # spare
            img.write_string(ea + header, mangled)
            # IDA names the type descriptor "??_R0" + the type mangling
            img.set_name(ea, "??_R0" + mangled[1:])
            self.td_eas[name] = ea

        # ---- per class hierarchy -------------------------------------
        class_info = {}
        for cls in classes:
            name = cls["name"]
            layout = self._layout(cls, table)
            entries = [entry[0] for entry in layout]
            # BCA layout: the class itself, then every base in order.  A damaged
            # image may claim more entries than the array holds ("bca_holes"),
            # the extra slots stay zero.
            holes = cls.get("bca_holes", 0)
            chd_ea = self.data_alloc.alloc(16)
            bca_ea = self.data_alloc.alloc(4 * (len(entries) + holes))
            bcd_eas = [self.data_alloc.alloc(28) for _ in entries]
            class_info[name] = {"chd": chd_ea, "bca": bca_ea, "bcds": bcd_eas,
                                "entries": entries, "layout": layout,
                                "flags": cls.get("chd_flags", 0), "holes": holes}

        for cls in classes:
            name = cls["name"]
            info = class_info[name]
            # CHD
            img.write_uint(info["chd"], 0, 4)                        # signature
            img.write_uint(info["chd"] + 4, info["flags"], 4)        # attribute
            count = len(info["entries"]) + info.get("holes", 0)
            img.write_uint(info["chd"] + 8, count, 4)                 # numBaseClasses
            img.write_uint(info["chd"] + 12, self.rva(info["bca"]), 4)  # pBaseClassArray
            self.img.add_xref(info["chd"] + 12, info["bca"], 1)

            # a damaged hierarchy descriptor: the parser must say why it ignored
            # it and still report the class
            if cls.get("bad_chd_signature"):
                img.write_uint(info["chd"], 1, 4)                     # signature
            if "bad_chd_count" in cls:
                img.write_uint(info["chd"] + 8, cls["bad_chd_count"], 4)
            if cls.get("bad_bca_ptr"):
                img.write_uint(info["chd"] + 12, 0, 4)

            # BCA (the slots of "bca_holes" stay zero: they point nowhere)
            for i, bcd_ea in enumerate(info["bcds"]):
                img.write_uint(info["bca"] + i * 4, self.rva(bcd_ea), 4)
                self.img.add_xref(info["bca"] + i * 4, bcd_ea, 1)

            # BCDs
            for i, entry in enumerate(info["entries"]):
                bcd_ea = info["bcds"][i]
                # numContainerBases: how many entries this one's own hierarchy
                # holds (0 for a class with no base class of its own)
                nb_cbs = info["layout"][i][4]
                img.write_uint(bcd_ea, self.rva(self.td_eas[entry]), 4)   # pTypeDescriptor
                img.write_uint(bcd_ea + 4, nb_cbs, 4)                    # numContainerBases
                # mdisp/pdisp/vdisp describe the position of the base class
                mdisp, pdisp, vdisp = info["layout"][i][1:4]
                img.write_uint(bcd_ea + 8, mdisp & 0xFFFFFFFF, 4)        # mdisp
                img.write_uint(bcd_ea + 12, pdisp & 0xFFFFFFFF, 4)       # pdisp
                img.write_uint(bcd_ea + 16, vdisp & 0xFFFFFFFF, 4)       # vdisp
                img.write_uint(bcd_ea + 20, 0x40, 4)                     # attributes (HASPCHD)
                img.write_uint(bcd_ea + 24, self.rva(info["chd"]), 4)    # pClassDescriptor

            # a damaged count: the entry claims a number of nested entries that
            # the array does not hold ("bad_counts"), which is what a patched or
            # a half-relocated base class array looks like.  An ancestor and one
            # of its bases can then carry the same count, which no array MSVC
            # writes does
            for index, value in sorted((cls.get("bad_counts") or {}).items()):
                img.write_uint(info["bcds"][index] + 4, value, 4)

        # ---- vftables -------------------------------------------------
        for cls in classes:
            name = cls["name"]
            info = class_info[name]
            for vt_index, vt in enumerate(cls.get("vftables", [])):
                col_ea = self.data_alloc.alloc(24 if self.x64 else 20, self.ptr_size)
                col_ptr_ea = self.data_alloc.alloc(self.ptr_size * (len(vt["methods"]) + 1),
                                                   self.ptr_size)
                vtable_ea = col_ptr_ea + self.ptr_size

                # COL
                img.write_uint(col_ea, 1 if self.x64 else 0, 4)          # signature
                img.write_uint(col_ea + 4, vt.get("offset", 0), 4)       # offset
                img.write_uint(col_ea + 8, vt.get("cd_offset", 0), 4)    # cdOffset
                img.write_uint(col_ea + 12, self.rva(self.td_eas[name]), 4)   # pTypeDescriptor
                img.write_uint(col_ea + 16, self.rva(info["chd"]), 4)        # pClassDescriptor
                if self.x64:
                    img.write_uint(col_ea + 20, self.rva(col_ea), 4)         # pSelf
                self.img.add_xref(col_ea + 12, self.td_eas[name], 1)
                self.img.add_xref(col_ea + 16, info["chd"], 1)

                # [0] = pointer to the COL, [1..] = method pointers
                img.write_uint(col_ptr_ea, col_ea if not self.x64 else col_ea, self.ptr_size)
                self._define_offset(col_ptr_ea, col_ea)

                method_eas = []
                for i, method in enumerate(vt["methods"]):
                    slot = vtable_ea + i * self.ptr_size
                    if method.startswith("@data"):
                        # a slot that does not point to code (e.g. a pointer to
                        # a data structure): the method walk must stop here
                        target = vt.get("data_target", self.rdata.start_ea)
                        img.write_uint(slot, target, self.ptr_size)
                        self._define_offset(slot, target)
                        continue
                    fea = self.func_eas.get(method)
                    if fea is None:
                        fea = self.add_function(method)
                    method_eas.append(fea)
                    stored = fea | 1 if self.thumb else fea
                    img.write_uint(slot, stored, self.ptr_size)
                    self._define_offset(slot, fea)

                # a constructor that stores the vftable pointer (references the
                # COL slot, like the real compiler generated code).  A class
                # with several vftables has several of them, and their names
                # must differ, just like in a real binary.
                ctor_name = "{}::ctor".format(name.split("::")[-1])
                if vt_index:
                    ctor_name += "_{}".format(vt_index)
                ctor_ea = self.add_function(ctor_name)
                self.img.add_xref(ctor_ea, col_ptr_ea, 1)

                self.expected["vftables"][vtable_ea] = {
                    "class": name,
                    "col": col_ea,
                    "col_ptr": col_ptr_ea,
                    "offset": vt.get("offset", 0),
                    "cd_offset": vt.get("cd_offset", 0),
                    "methods": method_eas,
                    "ctor": ctor_ea,
                    "bases": list(cls.get("bases", [])),
                    "flags": cls.get("chd_flags", 0),
                    "chd": info["chd"],
                    "bca": info["bca"],
                    "td": self.td_eas[name],
                }

            self.expected["classes"][name] = {
                "td": self.td_eas[name],
                "chd": info["chd"],
                "bca": info["bca"],
                #: the base class descriptors, in base class array order
                "bcds": info["bcds"],
                "bases": list(cls.get("bases", [])),
                "flags": cls.get("chd_flags", 0),
            }

        if extra_purecall:
            # "_purecall" is the CRT helper that MSVC puts in the vftable slot
            # of a pure virtual method
            self.add_function("_purecall")

        self.data_alloc.cur = align_up(self.data_alloc.cur, 8)
        return self.expected

    # ------------------------------------------------------------------
    def _layout(self, cls, table):
        """``[(name, mdisp, pdisp, vdisp, contained)]``: the base class array.

        The class itself first, then its bases in depth-first order, each
        followed by its own bases.  ``contained`` is the number of entries the
        entry's own hierarchy holds, which is what MSVC writes into
        ``numContainedBases``: the base class array of a class is the class's
        whole hierarchy, not its direct bases.

        A virtual base is a *single* subobject of the complete object, so it is
        listed once however many of the class's bases derive from it -- MSVC
        writes the array of ``D : B1, B2`` where both derive from ``W``
        virtually as ``D, B1, W, B2``.  The walk expands each base's own
        hierarchy, so ``W`` came out twice and the only fixture of a shared
        virtual base was a shape no compiler writes (round 284).
        """
        bases = self._listed_once(cls["name"], list(self._walk(cls, table)))
        layout = [(cls["name"], 0, -1, 0, len(bases))]
        return layout + bases

    #: the shape a base class array may be read into: an entry and its children
    def _subtree(self, flat, index):
        """``(node, next index)``: the entry at ``index`` and what it contains."""
        name, mdisp, pdisp, vdisp, contained = flat[index]
        children = []
        next_index = index + 1
        end = index + 1 + contained
        while next_index < end:
            child, next_index = self._subtree(flat, next_index)
            children.append(child)
        return {"entry": (name, mdisp, pdisp, vdisp),
                "children": children}, next_index

    def _without_repeats(self, node, seen):
        """``node`` with every later copy of a virtual base dropped."""
        name, _mdisp, pdisp, _vdisp = node["entry"]
        if pdisp >= 0:
            if name in seen:
                return None
            seen.add(name)
        children = []
        for child in node["children"]:
            kept = self._without_repeats(child, seen)
            if kept is not None:
                children.append(kept)
        return {"entry": node["entry"], "children": children}

    def _flatten(self, node):
        """The node as the array lines again, ``contained`` counted over what is left."""
        entries = []
        for child in node["children"]:
            entries.extend(self._flatten(child))
        return [node["entry"] + (len(entries),)] + entries

    def _listed_once(self, name, flat):
        """``flat`` with a virtual base kept only where it first appears.

        ``flat`` is the class's bases, so the class itself is put back on top
        before the walk is read as a tree.  The counts are the point:
        ``numContainedBases`` is what the parser uses to unwind a path, so a
        count left one too high would put the next base of the class inside the
        previous one.
        """
        children = []
        index = 0
        while index < len(flat):
            child, index = self._subtree(flat, index)
            children.append(child)
        root = {"entry": (name, 0, -1, 0), "children": children}
        return self._flatten(self._without_repeats(root, set()))[1:]

    def _walk(self, cls, table):
        """The entries of the bases of ``cls``, depth first, with their offsets.

        A base is a name, or ``(name, mdisp, pdisp, vdisp)`` for a base whose
        position the class has to state: a **virtual** base is reached through
        the vbtable of the object, so it has no offset of its own (``pdisp`` is
        where the vbptr sits, ``vdisp`` the slot in the table) and the builder
        cannot work either out -- the class dictionary names both.

        A fifth item, ``at``, is where that subobject really sits -- the offset
        MSVC will never write into a virtual base's own entry.  The bases
        *inside* it are at ``at`` plus their own displacement (round 276:
        ``V2 : P`` in ``D : virtual V2`` lists ``P`` at the offset of ``V2``,
        which the dictionary has to state because ``V2``'s entry says 0).
        """
        direct = list(cls.get("bases", []))
        for index, item in enumerate(direct):
            if isinstance(item, tuple):
                base, mdisp, pdisp, vdisp = item[:4]
                at = item[4] if len(item) > 4 else mdisp
            else:
                base, pdisp, vdisp = item, -1, 0
                # the subobject offset of a direct base: a single base is at 0,
                # and several are the poly subobjects this builder assumes
                mdisp = self.poly_size * index if len(direct) > 1 else 0
                at = mdisp
            below = list(self._walk(table.get(base, {"name": base}), table))
            yield (base, mdisp, pdisp, vdisp, len(below))
            for name, below_offset, below_pdisp, below_vdisp, contained in below:
                yield (name, at + below_offset, below_pdisp, below_vdisp,
                       contained)

    # ------------------------------------------------------------------
    def add_symbol_vftable(self, class_name, methods, demangled=False, in_data=False):
        """Add a vftable that only a symbol names: it has no RTTI structures.

        This is what a binary compiled without RTTI looks like in a database
        with a PDB: the vftable is there, its slots point to the virtual
        methods, IDA shows the vftable symbol, and there is no complete object
        locator, no type descriptor and no hierarchy in front of it.
        """
        ptr = self.ptr_size
        # a vftable is const data and lives in .rdata; in_data puts it into
        # .data, which only a scan of every data section finds
        alloc = self.dseg_alloc if in_data else self.data_alloc
        vtable_ea = alloc.alloc(ptr * (len(methods) + 1), ptr)
        # the slot in front of the vftable is not a COL: it stays zero
        method_eas = []
        for i, method in enumerate(methods):
            slot = vtable_ea + i * ptr
            fea = self.func_eas.get(method)
            if fea is None:
                fea = self.add_function(method)
            method_eas.append(fea)
            img = self.img
            img.write_uint(slot, fea | 1 if self.thumb else fea, ptr)
            self._define_offset(slot, fea)

        if demangled:
            symbol = "const {}::vftable".format(class_name)
        else:
            symbol = vftable_symbol(class_name)
        self.img.set_name(vtable_ea, symbol)

        # a constructor that stores the vftable pointer (it references the
        # start of the vftable, so the list can find the possible ctors/dtors)
        ctor_ea = self.add_function("{}::ctor".format(class_name.split("::")[-1]))
        self.img.add_xref(ctor_ea, vtable_ea, 1)

        self.expected.setdefault("symbol_vftables", {})[vtable_ea] = {
            "class": class_name,
            "symbol": symbol,
            "methods": method_eas,
            "ctor": ctor_ea,
        }
        return vtable_ea

    # ------------------------------------------------------------------
    def add_bogus_rtti(self):
        """Add a fake COL whose signature is invalid (must be ignored)."""
        ea = self.data_alloc.alloc(20, self.ptr_size)
        self.img.write_uint(ea, 0xDEADBEEF, 4)
        col_ptr_ea = self.data_alloc.alloc(self.ptr_size * 2, self.ptr_size)
        self.img.write_uint(col_ptr_ea, ea, self.ptr_size)
        self._define_offset(col_ptr_ea, ea)
        vtable_ea = col_ptr_ea + self.ptr_size
        fea = self.add_function("bogus_method")
        self.img.write_uint(vtable_ea, fea, self.ptr_size)
        self._define_offset(vtable_ea, fea)
        return vtable_ea
