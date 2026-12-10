import hashlib

import ida_kernwin
import ida_idaapi
import ida_dirtree
import ida_name

ida_idaapi.require("pyclassinformer")
ida_idaapi.require("pyclassinformer.ida_compat")
ida_idaapi.require("pyclassinformer.pci_utils")
ida_idaapi.require("pyclassinformer.msvc_rtti")
ida_idaapi.require("pyclassinformer.dirtree_utils")
import pyclassinformer.dirtree_utils as dirtree_utils
import pyclassinformer.ida_compat as ida_compat
import pyclassinformer.msvc_rtti as msvc_rtti
import pyclassinformer.pci_utils as pci_utils

#: whether a double-click that could not move the cursor has been said (once per
#: database: the same row is clicked again and again, and the next database says
#: its own, round 137)
_JUMP_WARNED = ida_compat.SaidOnce()

#: the answers of the tree itself -- a folder the cursor could not enter, an
#: entry it would not take -- said once per answer and per database (round 138)
_TREE_SAID = ida_compat.SaidOnce()


def _jump(ea):
    """Double-click a row: jump to ``ea``, say it once if IDA refuses.

    ``jumpto()`` answers "success" (kernwin.hpp:5335) and the answer used to be
    thrown away: the cursor did not move and nothing said why (round 90).
    """
    if ida_compat.jump_to(ea):
        return True
    if "said" not in _JUMP_WARNED:
        _JUMP_WARNED.add("said")
        print("[PyClassInformer] Warning: could not jump to {:#x} (jumpto() answered "
              "False). The cursor did not move.".format(ea))
    return False


def chcol(name):
    """Resolve a CHCOL_* constant, which some IDA versions expose on
    ida_kernwin.Choose and others on the ida_kernwin module."""
    for obj in (ida_kernwin.Choose, ida_kernwin):
        value = getattr(obj, "CHCOL_" + name, None)
        if value is not None:
            return value
    return 0


COLUMNS = [
    ("EA",         15 | chcol("EA") | chcol("FNAME")),
    ("Name",       50 | chcol("PLAIN") | chcol("INODENAME")),
    ("Offset",      4 | chcol("HEX")),
    ("CdOffset",    4 | chcol("HEX")),
    ("Flags",       6 | chcol("PLAIN")),
    ("Entries",     7 | chcol("DEC")),  # entries of the base class array
    ("Pure",        4 | chcol("DEC")),
    ("Ctors",       4 | chcol("DEC")),   # same word as the column of the result list
    # lib / user / unknown: the tree colored a library class but said nothing
    # about the third state, which the list, the CSV, the JSON and the dump do
    ("Lib",         7 | chcol("PLAIN")),
]


def item_name(ea):
    """The name of an item: the name IDA has, or the address if it has none.

    A row without a name cannot be searched in the tree (the quick filter
    matches names), and IDA's own convention for an address without a name is
    ``sub_`` plus the address.
    """
    name = ida_name.get_short_name(ea) or ""
    if name:
        return name
    return "sub_{:X}".format(ea)


#: a folder name may not be longer than this.  A deeper name is shortened and
#: tagged with a short hash of the full name, so that two long class names cannot
#: share a folder (the tree is searched by folder name)
MAX_FOLDER_NAME = 240


def sanitize_name(name):
    """Make a class name usable as a directory entry name.

    A folder name has to be one entry name (a separator cannot start a new
    folder) and short, so a name that cannot be one is changed: a separator
    becomes ``_`` and a name longer than :data:`MAX_FOLDER_NAME` is cut.  A
    changed name is no longer the class name, and two classes whose names
    differ only in the part that was changed would share one folder -- the tree
    would then list the methods of ``NS/A`` under the class ``NS_A`` (round
    148).  So a name that had to be changed is tagged with a digest of the name
    the class *has*: a separator-only difference keeps two folders, and the
    same class always gets the same folder.
    """
    if not name:
        return "unknown"
    wanted = name
    for c in ("/", "\\", "\0"):
        name = name.replace(c, "_")
    if len(name) > MAX_FOLDER_NAME:
        name = name[:MAX_FOLDER_NAME]
    if name != wanted:
        # the digest of the name before it was changed: the same rule for a
        # separator and for a length, and two names that were changed cannot
        # end up the same (a long name's digest used to be taken after the
        # separators were replaced, so ``A/B`` and ``A_B`` still met)
        digest = hashlib.sha1(wanted.encode("utf-8", "replace")).hexdigest()[:8]
        name = "{}+{}".format(name, digest)
    return name


# dirspec for the dirtree
class my_dirspec_t(ida_dirtree.dirspec_t):
    def __init__(self, chooser):
        ida_dirtree.dirspec_t.__init__(self)
        self.chooser = chooser

        self.inodes = []
        self.name_index = {}

    def add_entry(self, dirpath, name):
        if (dirpath, name) not in self.inodes:
            new_inode = len(self.inodes)
            self.inodes.append((dirpath, name))
            self.name_index[dirpath, name] = new_inode
        # inode has already been inserted
        else:
            new_inode = -1
        return new_inode

    def update_parent_dir(self, inode, new_dirpath):
        # get old dir and node name by inode
        old_dirpath, name = self.get_name_idx(inode)

        # change dir entry to new one
        if old_dirpath != new_dirpath:
            del self.name_index[old_dirpath, name]
            self.name_index[new_dirpath, name] = inode
            self.inodes[inode] = (new_dirpath, name)

    def get_name_idx(self, inode):
        if inode >= 0 and inode < len(self.inodes):
            return self.inodes[inode]

    def get_name(self, inode, flags=0):
        return self.get_name_idx(inode)[1]

    def get_inode(self, dirpath, name):
        return self.name_index.get((dirpath, name), ida_dirtree.direntry_t.BADIDX)

    def n_inodes(self):
        return len(self.inodes)

    def rename_inode(self, inode, newname):
        return ida_dirtree.dirspec_t.rename_inode(self, inode, newname)

    def get_attrs(self, inode):
        """Print nothing after the name of an entry.

        ``dirspec_t::get_attrs()`` answers a ``qstring`` -- "print additional
        attributes of the entry. for example, is union? is mapped?"
        (``dirtree.hpp:146``) -- so the answer is an empty string.  It was
        ``pass`` (``None``) until round 163: a folder and a file of this tree
        are a class name and a method name, neither of which has an attribute
        the name does not already say, and ``None`` is not the type the method
        returns.
        """
        return ""

    def unlink_inode(self, inode):
        """Nothing to release when an entry is unlinked.

        ``dirspec_t::unlink_inode()`` is the SDK's own empty body -- "event:
        unlinked an inode", ``dirtree.hpp:156``, the only method of the class
        that has a default -- and this dirspec keeps no resource of its own:
        ``self.inodes`` is the line index (an inode *is* its position) and
        ``self.name_index`` maps a path to it.  The body is an empty ``pass``
        on purpose (round 163 says so here).
        """
        pass


def _kernwin_flag(name, default=0):
    """Resolve a ``CH_*`` flag, also under its ``OBSOLETE_`` alias.

    A chooser shows a tree in 9.5 because it overrides ``OnGetDirTree()`` and
    ``OnIndexToInode()``: the SWIG wrapper turns an overridden callback into a
    feature bit (``CFEAT_GETDIRTREE``/``CFEAT_INDEX2INODE``,
    ``pywraps/py_kernwin_choose.hpp:15-34`` and ``:280-306``) and adds the flag
    itself.  ``CH_HAS_DIRTREE`` and friends are ``OBSOLETE_*`` bits in 9.5
    (``kernwin.hpp:3258``, ``:3261``, ``:3274``, all marked "Deprecated") that
    older versions did read, so they are still passed -- and looked up by name,
    because the Python shim re-exports them under the historical spelling
    (``pywraps/py_kernwin_choose.py:443-449``).
    """
    for prefix in ("", "OBSOLETE_"):
        value = getattr(ida_kernwin, prefix + name, None)
        if value is not None:
            return value
    return default


#: The bits the older IDAs read to show a tree.  In 9.5 they are OBSOLETE_* and
#: inert: ``OnGetDirTree()``/``OnIndexToInode()`` below are what makes the tree
#: appear (the wrapper adds ``OBSOLETE_CH_HAS_DIRTREE`` to the flags itself,
#: ``py_kernwin_choose.hpp:302-303`` + ``:313-321``), and ``CH_RENAME_IS_EDIT`` is
#: the only live bit here.  Both spellings are looked up so that one source
#: works on 7.x/8.x and on 9.5.
TREE_FLAGS = (_kernwin_flag("CH_HAS_DIRTREE") | _kernwin_flag("CH_TM_FULL_TREE")
              | _kernwin_flag("CH_NON_PERSISTED_TREE")
              | _kernwin_flag("CH_RENAME_IS_EDIT"))


class mc_tree_t(ida_kernwin.Choose):

    def __init__(self, title, data, base_class_paths, icon=-1,
                 libcolor=0xffffffe9, defcolor=0xffffffff):
        self.dirspec = my_dirspec_t(self)
        self.dirtree = ida_dirtree.dirtree_t(self.dirspec)

        self.data = data
        self.base_class_paths = base_class_paths
        self.u = pci_utils.utils.get()
        #: the colors of the rows: the class of each item decides (see add_item)
        self.libcolor = libcolor
        self.defcolor = defcolor
        self.colors = []
        #: the folders already asked for, so that each mkdir() happens once
        self._dirs = set()

        ida_kernwin.Choose.__init__(
            self,
            title,
            COLUMNS,
            flags=TREE_FLAGS | ida_kernwin.CH_ATTRS,
            icon=icon
        )
        self.items = []

    # ------------------------------------------------------------------
    def add_item(self, dirtree_path, ea, name, offset=ida_idaapi.BADADDR,
                 cdoffset=ida_idaapi.BADADDR, flags="", bases=0, pure=0, refs=0,
                 lib=False, library=""):
        """Put one row in the list and one entry in the folder, and read both answers.

        ``chdir()`` and ``link()`` answer a ``dterr_t`` as ``mkdir()`` does
        (dirtree.hpp:336, :514, :494), and both answers used to be thrown away:
        a folder the cursor could not enter left the entry in *whatever folder
        the cursor was on*, and nothing said so (round 138).  A refused ``link()``
        left the row in the list and no entry in the tree, which is visible but
        silent.  Now each says one line per answer and per database -- the row
        is still in the list, because the list is the data and the tree is the
        way to read it.
        """
        r = -1
        inode = self.dirspec.add_entry(dirtree_path, name)
        if inode >= 0:
            self.colors.append(self.libcolor if lib else self.defcolor)
            self.items.append([
                hex(ea) if ea != ida_idaapi.BADADDR else "",
                name,
                hex(offset) if offset != ida_idaapi.BADADDR else "",
                hex(cdoffset) if cdoffset != ida_idaapi.BADADDR else "",
                flags,
                "{}".format(bases) if bases else "",
                "{}".format(pure) if pure else "",
                "{}".format(refs) if refs else "",
                library,
                ea])
            answer = self.dirtree.chdir(dirtree_path)
            if answer not in dirtree_utils.DTE_FINE:
                why = dirtree_utils.dterr_name(answer)
                if "chdir " + why not in _TREE_SAID:
                    _TREE_SAID.add("chdir " + why)
                    print("[PyClassInformer] Warning: the folder {} could not be "
                          "opened ({}), so {} is not in the tree.".format(
                              dirtree_path, why, name))
                return inode, answer
            r = self.dirtree.link(inode)
            if r not in dirtree_utils.DTE_FINE:
                why = dirtree_utils.dterr_name(r)
                if "link " + why not in _TREE_SAID:
                    _TREE_SAID.add("link " + why)
                    print("[PyClassInformer] Warning: the entry {} could not be put "
                          "in the folder {} ({}).".format(name, dirtree_path, why))
        return inode, r

    def process_data(self):
        for vftable_ea in self.data:
            col = self.data[vftable_ea]
            class_name = col.name

            # for creating a directory of a class name (and "/" itself)
            dirtree_path = dirtree_utils.ensure_dir(
                self.dirtree, "/" + sanitize_name(class_name) + "/", self._dirs)

            bc_path = self.base_class_paths.get(vftable_ea)
            if bc_path:
                actual_class_name = bc_path[-1].name
            else:
                # no path to show, because the class hierarchy of this vftable
                # could not be read (the parser said why): the vftable, its
                # locator and its methods are still real, so keep the folders
                actual_class_name = class_name

            # for vftable folder
            dp = dirtree_utils.ensure_dir(self.dirtree, dirtree_path + "vftable/",
                                          self._dirs)

            # every row of a library class is colored like the row of the list,
            # and the row carries the three-word state every other surface has
            library = msvc_rtti.library_state(col)
            is_lib = library == "lib"

            # for vftable with COL info
            # get demangled name (fall back to the name PyClassInformer
            # applied to the vftable/RTTI pointer when IDA only has an
            # auto generated name)
            name = ida_name.get_short_name(vftable_ea) or ""
            if not name or name.startswith(("off_", "unk_", "dword_", "qword_")):
                alternative = ""
                col_ptr_ea = getattr(col, "col_ptr_ea", ida_idaapi.BADADDR)
                if col_ptr_ea != ida_idaapi.BADADDR:
                    alternative = ida_name.get_short_name(col_ptr_ea) or ""
                if alternative and not alternative.startswith(("off_", "unk_", "dword_", "qword_")):
                    name = alternative
                else:
                    name = "vtable__" + class_name
            # add the actual class name information
            if class_name != actual_class_name:
                name += " for {} (+{:#x})".format(actual_class_name, col.offset)
            self.add_item(dp, vftable_ea, name, col.offset, col.cdOffset, col.flags,
                          col.nb_bases, col.pure_virtual_count, len(col.refeas),
                          lib=is_lib, library=library)

            # RTTI relevant structures of the vftable (jumpable).  A vftable
            # that only a symbol names has none of them: the folder then holds
            # what the types know, and nothing is invented for it.
            dp = dirtree_utils.ensure_dir(self.dirtree, dirtree_path + "RTTI/",
                                          self._dirs)
            if msvc_rtti.has_rtti(col):
                # a class with several vftables has one locator per vftable:
                # name the class offset so that the two COL items can be told
                # apart
                self.add_item(dp, col.ea, "COL at {:#x}{}".format(
                    col.ea, " (+{:#x})".format(col.offset) if col.offset else ""),
                    lib=is_lib)
            else:
                # an empty RTTI folder reads like a parse that stopped: say why
                # it is empty, with the sentence the dump prints
                self.add_item(dp, ida_idaapi.BADADDR,
                              msvc_rtti.no_rtti_text(), lib=is_lib)
            if col.tdea != ida_idaapi.BADADDR:
                # the mangled name is the content of the descriptor and the only
                # searchable handle on it (the quick filter matches item names)
                mangled = col.td.mangled if col.td is not None else ""
                self.add_item(dp, col.tdea, "TD at {:#x}{}".format(
                    col.tdea, " ({})".format(mangled) if mangled else ""), lib=is_lib)
            if col.chd is not None:
                if getattr(col.chd, "problem", ""):
                    # the descriptor is there, but the parser had to ignore it
                    name = "CHD at {:#x} (ignored, {})".format(col.chdea, col.chd.problem)
                else:
                    name = "CHD at {:#x} ({} {})".format(
                        col.chdea, col.nb_bases,
                        msvc_rtti.plural_word(col.nb_bases, "entry", "entries"))
                self.add_item(dp, col.chdea, name, lib=is_lib)
                if col.chd.bca is not None:
                    # the array itself: say which entries it could not give, with
                    # the words of its comment in the database
                    skipped = msvc_rtti.bca_skipped_text(col)
                    self.add_item(
                        dp, col.chd.bcaea,
                        "BCA at {:#x}{}".format(
                            col.chd.bcaea,
                            "; skipped: " + skipped if skipped else ""),
                        lib=is_lib)
            # base classes that only the type information knows (a PDB): they
            # have no address of their own, so the row has none either
            for base in getattr(col, "type_bases", ()):
                self.add_item(dp, ida_idaapi.BADADDR,
                              "base class from types: {}".format(base), lib=is_lib)

            # for virtual methods folder
            dp = dirtree_utils.ensure_dir(self.dirtree,
                                          dirtree_path + "virtual methods/", self._dirs)

            # if the class has multiple vftables, create a nested folder
            col_offs = self.u.get_col_offs(col, self.data)
            if len(col_offs) > 1 and class_name != actual_class_name:
                # the vftable belongs to a base class subobject of a class with
                # several vftables: give it its own folder
                # (older versions appended "virtual methods/" a second time here,
                # which created "virtual methods/virtual methods/")
                # inside "virtual methods" the folder only names the subobject
                dp = dirtree_utils.ensure_dir(
                    self.dirtree,
                    dp + "for {} (+{:#x})/".format(actual_class_name, col.offset),
                    self._dirs)

            # add virtual methods to the folder
            for vfea in col.vfeas:
                name = item_name(vfea)
                pure = 1 if msvc_rtti.is_pure_virtual(vfea) else 0
                self.add_item(dp, vfea, name, pure=pure, lib=is_lib)

            # the folder lists fewer methods than the vftable has when the walk
            # stopped at a slot IDA has not made code: say so here, next to the
            # short list (the item jumps to the slot, which is a real address)
            stopped = msvc_rtti.walk_stopped_text(vftable_ea)
            if stopped:
                self.add_item(dp, msvc_rtti.walk_stopped(vftable_ea)["slot"], stopped,
                              lib=is_lib)
            # ... and the list can be too *long* when the end check raised: the
            # walk could not tell where this vftable ends, so say it here too
            unchecked = msvc_rtti.end_check_unchecked(vftable_ea)
            if unchecked is not None:
                self.add_item(dp, unchecked["slot"] if unchecked["slot"] else vftable_ea,
                              msvc_rtti.end_check_text(vftable_ea), lib=is_lib)

            # add functions that refer to vftable
            dp = dirtree_utils.ensure_dir(
                self.dirtree, dirtree_path + "possible ctors or dtors/", self._dirs)
            for funcea in col.refeas:
                self.add_item(dp, funcea, item_name(funcea), lib=is_lib)

            # for hierarchy path
            for off in col.paths:
                for path in col.paths[off]:
                    dp = dirtree_utils.ensure_dir(self.dirtree,
                                                  dirtree_path + "hierarchy", self._dirs)
                    for bcd in path:
                        # make directory for a BCD
                        # HASPCHD is set on every entry MSVC writes, so only the
                        # bits that say something new belong in a folder name
                        flags = msvc_rtti.flags_to_text(
                            bcd.attributes & ~msvc_rtti.BCD_HASPCHD, msvc_rtti.BCD_FLAGS)
                        dp = dp + sanitize_name(bcd.name) + " ({},{},{})".format(
                            bcd.mdisp, bcd.pdisp, bcd.vdisp)
                        if flags:
                            dp += " [{}]".format(flags)
                        dp = dirtree_utils.ensure_dir(self.dirtree, dp, self._dirs)

                        # A directory cannot be double clicked to jump, and
                        # IDA's quick filter does not match directory names.
                        # Add the base class descriptor itself as an item so
                        # that it can be reached (and searched) from here.
                        # the type descriptor of the base class is what the
                        # entry points at (the JSON has it as "type_descriptor")
                        self.add_item(dp, bcd.ea, "BCD at {:#x} (TD {:#x})".format(
                            bcd.ea, bcd.tdea) if bcd.tdea != ida_idaapi.BADADDR
                            else "BCD at {:#x}".format(bcd.ea), lib=is_lib)

    def OnInit(self):
        self.process_data()
        return True

    def OnGetSize(self):
        return self.dirspec.n_inodes()

    def OnGetLine(self, n):
        return self.items[n][:len(COLUMNS)]

    # for old versions of IDA
    def OnSelectLine(self, n):
        # some items have no address of their own (the base classes only the
        # types know, the sentence of a symbol-only class): there is nothing to
        # jump to, and jumping to BADADDR would report a bad address
        ea = self.items[n][-1]
        if ea != ida_idaapi.BADADDR:
            _jump(ea)
        return (ida_kernwin.Choose.NOTHING_CHANGED, )

    def OnGetEA(self, n):
        return self.items[n][-1]

    def OnGetLineAttr(self, n):
        """Color the rows of the classes that belong to a known library.

        ``n`` is a row, not a list: the tree is ``TREE_FLAGS | CH_ATTRS`` and not
        ``CH_MULTI``, so IDA hands one index -- and a row callback is handed one
        whatever the chooser's selection mode is (py_kernwin_choose.hpp:484-485).
        An unwrap here was two lines no run could reach (round 193).
        """
        return (self.colors[n], 0)

    def OnInsertLine(self, sel):
        """A row cannot be inserted: the rows are the parsed methods.

        The answer of the editing callbacks is ``(changed, selection)``, the
        selection being the row -- ``plugins/idapython/examples/ui/tabular_views/``
        ``custom/choose.py:105-119`` is the SDK's own example of the class --
        and "the list is as it was" is ``Choose.NOTHING_CHANGED``
        (``py_kernwin_choose.py:101-104``).  This chooser sets no
        ``CH_CAN_INS``, so IDA never asks -- and a body that answers ``None``
        would leave the caller to guess (round 163).
        """
        return (ida_kernwin.Choose.NOTHING_CHANGED, sel)

    def OnDeleteLine(self, sel):
        """A row cannot be deleted: the next parse decides what is there.

        See ``OnInsertLine()``: the documented answer for an unchanged list is
        ``(Choose.NOTHING_CHANGED, sel)``, and ``CH_CAN_DEL`` is not set.
        """
        return (ida_kernwin.Choose.NOTHING_CHANGED, sel)

    def OnEditLine(self, sel):
        """F2 changes nothing here, and the answer says so.

        This is the one editing callback that can be reached: the chooser sets
        ``CH_RENAME_IS_EDIT``, "triggering a 'edit/rename' (i.e., F2 shortcut)
        on a cell, should call the edit() callback for the corresponding row"
        (``kernwin.hpp:3251``).  A name of this tree comes from the binary, so
        the row keeps it -- the documented answer (``choose.py:113-119`` of
        that example) for a list that did not change.
        """
        return (ida_kernwin.Choose.NOTHING_CHANGED, sel)

    def OnSelectionChange(self, sel):
        """Keep the cached directory of a selected entry in step with the tree.

        The row's inode is its position (``OnIndexToInode()``), and the cached
        name of an inode is what the tree showed when the entry was made.  A
        selection IDA names that has no entry here is skipped: the unpack of
        the ``None`` that ``get_name_idx()`` returns for it would be a
        ``TypeError`` raised inside a UI callback (round 163).
        """
        inode = self.OnIndexToInode(sel)
        name_idx = self.dirspec.get_name_idx(inode)
        if name_idx is None:
            return
        curr_dir, name = name_idx
        parent_dir = dirtree_utils.get_parent_dir_by_inode(self.dirtree, inode) + "/"  # add slash at the end

        # need to update the directory in the cached inodes if the current dir and the parent dir of the selection are not matched.
        if parent_dir != curr_dir:
            self.dirspec.update_parent_dir(inode, parent_dir)

    def OnRefresh(self, sel):
        """``None``, which is "call the standard refresh".

        The SDK's own example answers exactly that: ``return None # call
        standard refresh`` (``choose.py:121-123`` of the same example).  The
        rows are built once, in ``__init__()``, and nothing in the plugin asks
        the chooser to refresh itself (round 163).
        """
        pass

    def OnGetDirTree(self):
        return self.dirspec, self.dirtree

    def OnIndexToInode(self, n):
        return n


def show_mc_tree_t(data, paths, icon=-1, modal=False,
                   libcolor=0xffffffe9, defcolor=0xffffffff):
    tree = mc_tree_t("[MethodClassifier] " + msvc_rtti.plural(len(data), "vftable"),
                     data, paths, icon,
                     libcolor=libcolor, defcolor=defcolor)
    tree.Show(modal=modal)
    return tree
