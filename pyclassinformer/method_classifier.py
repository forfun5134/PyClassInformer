import ida_idaapi
import ida_funcs
import ida_name
import idautils

import pyclassinformer.ida_compat as ida_compat
import pyclassinformer.get_func_colors as get_func_colors

tree_categorize = True
try:
    import ida_dirtree
    ida_dirtree.dirtree_t.find_entry
# For IDA 7.4 and 7.5
except ModuleNotFoundError:
    tree_categorize = False
# For IDA 7.6
except AttributeError:
    tree_categorize = False

ida_idaapi.require("pyclassinformer")
ida_idaapi.require("pyclassinformer.pci_utils")
ida_idaapi.require("pyclassinformer.pci_config")
ida_idaapi.require("pyclassinformer.msvc_rtti")
if tree_categorize:
    ida_idaapi.require("pyclassinformer.mc_tree")
    ida_idaapi.require("pyclassinformer.dirtree_utils")
    import pyclassinformer.mc_tree as mc_tree
    import pyclassinformer.dirtree_utils as dirtree_utils
import pyclassinformer.pci_utils as pci_utils
import pyclassinformer.pci_config as pci_config
import pyclassinformer.msvc_rtti as msvc_rtti


def done_message(renamed_vfuncs=0, renamed_ctors=0, moved=0):
    """What a run did, in one line: only the parts that happened.

    ``renamed 5 virtual methods and 3 possible constructors or destructors;
    moved 8 entries in Functions/Names`` — a run that renamed nothing does not
    say so, and every count is spelled out (the same plural rule as the rest of
    the plugin).
    """
    renamed = []
    if renamed_vfuncs:
        renamed.append(msvc_rtti.plural(renamed_vfuncs, "virtual method"))
    if renamed_ctors:
        renamed.append("{} possible {} or {}".format(
            renamed_ctors, msvc_rtti.plural_word(renamed_ctors, "constructor"),
            msvc_rtti.plural_word(renamed_ctors, "destructor")))
    parts = []
    if renamed:
        parts.append("renamed " + " and ".join(renamed))
    if moved:
        parts.append("moved {} in Functions/Names".format(
            msvc_rtti.plural(moved, "entry", "entries")))
    return "; ".join(parts)


def move_into(dirtree, func_path, funcea, dst_path):
    """Move the entry of ``funcea`` into ``dst_path``; True when it got there.

    ``dirtree_t.rename()`` reports its result differently across IDA versions
    (a bool on some, a ``DTE_*`` code on others), so the tree is asked where the
    entry is afterwards instead of trusting the return value.  A move that did
    not happen is reported, because the user would otherwise read a count that
    the Functions tree does not show.
    """
    dirtree.rename(func_path, dst_path)
    after = dirtree_utils.get_abs_path_by_inode(dirtree, funcea)
    folder = (dst_path or "").rstrip("/")
    after = (after or "").rstrip("/")
    if after and folder and after.startswith(folder + "/"):
        return True
    print("[PyClassInformer] Warning: could not move {} into {} (the tree shows it "
          "at {}).".format(func_path, dst_path, after or "nowhere"))
    return False


def get_ref_funcs(data, vftable_ea):
    """Functions that refer to the vftable.

    ``rtti_parser`` already collected them while parsing; fall back to the
    xrefs of the vftable when the information is missing (e.g. when a caller
    passes data produced by an older version).
    """
    col = data[vftable_ea]
    refeas = getattr(col, "refeas", None)
    if refeas:
        return list(refeas)

    result = []
    seen = set()
    for refea in idautils.DataRefsTo(vftable_ea):
        start = ida_compat.func_start(refea)
        if start == ida_idaapi.BADADDR or start in seen:
            continue
        seen.add(start)
        result.append(start)
    return result


def change_dir_of_ctors_dtors(paths, data, dirtree):
    path_prefix = "/classes/"
    moved = 0
    created = set()

    # the folder of every class comes first, so that a class without a candidate
    # still has its folder; ensure_dir() also creates "/classes" and any level
    # that is still missing
    folders = {}
    for vftable_ea in paths:
        path = paths[vftable_ea]
        if not path:
            continue

        # the class that owns the vftable: the locator's name, not the last
        # entry of the path (a secondary vftable's path ends at its base
        # subobject, round 233)
        class_name = data[vftable_ea].name
        folders[class_name] = dirtree_utils.ensure_dir(
            dirtree, path_prefix + class_name + "/possible ctors or dtors/", created)

    # a function that writes the vftables of a base and of a derived class goes
    # into the folder of the derived one -- not into the folder of the first
    # vftable of the section, and nowhere when the two are unrelated (round 233)
    bases = class_bases(paths, data)
    for funcea, candidates in vftable_owners(paths, data).items():
        class_name = most_derived(candidates, bases)
        if class_name is None:
            continue
        dst_path = folders.get(class_name)
        if not dst_path:
            continue

        # ida_compat.func_name(): "no function at this address" is the empty
        # answer, not None (funcs.hpp:516, round 85)
        func_name = ida_compat.func_name(funcea)
        if not func_name:
            continue

        # if the function is at the top level, move it into the class folder.
        func_path = "/" + func_name

        # get the func path in the dir tree.
        dirtree_path = dirtree_utils.get_abs_path_by_inode(dirtree, funcea)

        # check if the function is at the top level or not
        if func_path == dirtree_path:
            if move_into(dirtree, func_path, funcea, dst_path):
                moved += 1
    return moved


def change_dir_of_vfuncs(paths, data, dirtree):
    path_prefix = "/classes/"
    moved = 0
    created = set()

    # move virtual functions to its class folder
    for vftable_ea in paths:
        path = paths[vftable_ea]
        if not path:
            continue

        # the class that owns the vftable: the locator's name, not the last
        # entry of the path, which is the base subobject for a secondary
        # vftable (round 233)
        class_name = data[vftable_ea].name
        vfunc_eas = data[vftable_ea].vfeas

        # make a directory with a class name
        dst_path = dirtree_utils.ensure_dir(
            dirtree, path_prefix + class_name + "/virtual methods/", created)

        # move virtual functions into the class name folder
        for vfea in vfunc_eas:
            func_name = ida_compat.func_name(vfea)

            # sometimes, a function is not form of a function.
            # try to fix it or skip it
            if not func_name:
                ida_funcs.add_func(vfea)
                if ida_compat.func_start(vfea) == ida_idaapi.BADADDR:
                    print("[PyClassInformer] Warning: a virtual method at {:#x} in {} is not a function and "
                          "failed to add it as a function. Skipping...".format(vfea, class_name))
                    continue

                # get func name again after creating a function
                func_name = ida_compat.func_name(vfea)
                if not func_name:
                    print("[PyClassInformer] Warning: the func name of the virtual method at {:#x} in {} could not "
                          "be obtained. Skipping...".format(vfea, class_name))
                    continue

            # if the vfunc is at the top level, move it into the class folder.
            func_path = "/" + func_name

            # get the func path in the dir tree.
            dirtree_path = dirtree_utils.get_abs_path_by_inode(dirtree, vfea)

            # check if the function is at the top level or not.
            if func_path == dirtree_path:
                if move_into(dirtree, func_path, vfea, dst_path):
                    moved += 1

        # just create directories for rest of classes
        for bcd in path[1:]:
            dirtree_utils.ensure_dir(dirtree, path_prefix + bcd.name, created)
    return moved


#: how many refusals of one kind are printed as their own line before only the
#: count is said (the port file's rule, and the reason is the same: a database
#: that refuses one flag may refuse hundreds, and a wall of them hides the first)
MAX_WARNINGS = 5


def _flag_refused(ea, counters):
    """One ``FUNC_LIB`` the database would not take: counted, and said once.

    ``set_func_flags()`` answers ":return: success" (funcs.hpp:915), and the flag
    it writes is what the colour, the *Lib* column and the port file's
    ``library`` field all read: a refusal is a class that stays user code.  The
    port path has counted it since round 84; this one wrote the flag and said
    nothing, so the two answers to one question differed (round 97).
    """
    if counters is None:
        counters = {}
    count = counters.get("lib_refused", 0) + 1
    counters["lib_refused"] = count
    if count <= MAX_WARNINGS:
        print("[PyClassInformer] Warning: IDA refused to mark the function at "
              "{:#x} as a library function; it is still user code.".format(ea))


def _name_refused(ea, wanted, counters):
    """One name ``set_name()`` refused: counted, and said once.

    A name can be refused for reasons the caller cannot see -- another address
    already holds it, a character the database's ``ida.cfg`` does not accept, a
    name past the maximum -- and until round 236 the answer was a bare ``False``:
    the function kept its name and no run said there had been a name to lose.
    The counted answer is one line, like the flag ``set_func_flags()`` refuses.
    """
    if counters is None:
        return
    count = counters.get("name_refused", 0) + 1
    counters["name_refused"] = count
    if count <= MAX_WARNINGS:
        print("[PyClassInformer] Warning: IDA refused the name \"{}\" for the "
              "function at {:#x}; it keeps the name it had.".format(wanted, ea))


def rename_func(ea, prefix="", fn="", is_lib=False, counters=None):
    func_name = ida_compat.func_name(ea)

    # if a virtual method is not a valid function, skip it: the answer is ""
    # and not None (funcs.hpp:516 -- the C function returns a length), so this
    # used to name an address that holds no function at all (round 85)
    if not func_name:
        return False

    # the address the name and the flags belong to is the function's *start*: a
    # vftable slot may point into the middle of a function (a thunk, a body two
    # methods share), and "tail bytes can't have names" (name.hpp:39) while
    # set_func_flags() takes "start address of the function chunk"
    # (funcs.hpp:913) -- the model accepted both at the slot, so the two
    # addresses looked the same (round 84)
    start = ida_compat.func_start(ea)

    renamed = False
    # rename the function name if it is a name IDA generated (an empty virtual
    # method is a "nullsub_", a library name IDA could not resolve an
    # "unknown_libname_"); a name that was set by hand or by the user is left
    # alone.  The database says which kind of name it is (bytes.hpp:927/933/943)
    # -- a name prefix is a guess (round 83): an analyst's "sub_parse_header"
    # has it without being IDA's, so this is the fallback, one list (round 266)
    kind = ida_compat.name_kind(start if start != ida_idaapi.BADADDR else ea)
    if (kind in ("dummy", "auto")) if kind is not None \
            else ida_compat.is_auto_name(func_name):
        # change the function name to the specific name
        if fn:
            func_name = fn
        # SN_FORCE (name.hpp:81) would answer a duplicate with a "_123"
        # variation and SN_NOCHECK (:57) would replace an invalid character with
        # "_": either way the function would carry a name nobody asked for, so
        # the name is read back instead of trusted (round 80)
        wanted = prefix + func_name
        at = start if start != ida_idaapi.BADADDR else ea
        if ida_name.set_name(at, wanted, ida_name.SN_NOWARN) \
                and (ida_name.get_name(at) or "") == wanted:
            renamed = True
        else:
            # the write failed, or wrote something else: a name was there to lose
            _name_refused(at, wanted, counters)

    # add FUNC_LIB to make ida recognize the function as a part of static linked libraries
    # (funcs.hpp:884/917: the address form; func_t.flags + update_func() is
    # what IDA 9.5 deprecates, funcs.hpp:326/413)
    if is_lib and start != ida_idaapi.BADADDR:
        flags = ida_funcs.get_func_flags(start)
        if not flags & ida_funcs.FUNC_LIB:
            if not ida_funcs.set_func_flags(start, flags | ida_funcs.FUNC_LIB):
                _flag_refused(start or ea, counters)
    return renamed


def class_bases(paths, data):
    """``{class name: the names of the class's own base classes}``.

    Every vftable of a class counts, because the path of a *secondary* vftable
    holds only the subobject chain -- the second vftable of ``Derived`` (the
    one at ``+0x8``) carries ``[Base2]`` and not ``[Derived, Base1, Base2]``,
    so its last entry, which is what the renamers used to read, is a base class
    (round 233).

    The names are the *whole* names the path carries, on both sides: the entry
    that is skipped is the class's own, and the entries that are kept are the
    base classes -- ``D : Box<int>`` has the base ``Box<int>``, not ``Box``.  A
    short name is shared by every instance of a template, so a hierarchy written
    out of them said two unrelated classes were one chain (round 240).
    """
    bases = {}
    for vftable_ea, path in paths.items():
        col = data[vftable_ea]
        name = col.name
        entry = bases.setdefault(name, set())
        for bcd in path:
            # the class itself is the first entry of its own vftable's path: the
            # entry that *is* the class is skipped, and a base is kept even when
            # its short name is the class's -- ``Box<char> : Box<int>`` is an
            # inheritance, and comparing the short names dropped it (round 237)
            if bcd.name != name:
                # the base's *whole* name: the short one is shared by every
                # instance of a template, so ``D : Box<int>`` and a witness that
                # also names ``Box<char>`` looked like one chain and the two
                # unrelated classes were said to be a hierarchy (round 240)
                entry.add(bcd.name)
    return bases


def vftable_owners(paths, data):
    """The classes whose vftables each function refers to.

    ``{funcea: {class name: (vftable_ea, is_lib)}}``.  The class of a vftable is
    the one its locator names (``col.name``): the last entry of the hierarchy
    path is the *subobject* for the second and further vftables of a class.

    A function can refer to more than one vftable without being anything
    unusual: the constructor of a derived class stores the vftable of *every*
    subobject it has (its own, then the one of each base), and its destructor
    does the same on the way out.  The class such a function belongs to is the
    most derived of the ones it writes, which is why the answers are collected
    before a name is written (round 233).
    """
    owners = {}
    for vftable_ea, path in paths.items():
        if not path:
            continue
        col = data[vftable_ea]
        # the class that owns the vftable, and a part of the standard library
        # classes such as STL and MFC
        entry = (vftable_ea, col.libflag == col.LIBLIB)
        for funcea in get_ref_funcs(data, vftable_ea):
            owners.setdefault(funcea, {}).setdefault(col.name, entry)
    return owners


def contested_names(data):
    """The short class names that two or more classes of the database share.

    A name is written ``class_name.split("<")[0] + "::"``, so the template
    arguments are dropped: ``Box<int>`` and ``Box<char>`` both become ``Box::``,
    and the questions a template instantiates separately are one prefix.  That
    is fine while one class carries the name -- and it is not fine for a
    template, where ``Box::possible_ctor_or_dtor`` is one address's name and the
    other instance's constructor has nowhere to go (round 236).  A name in this
    set belongs to no single class, so the renamers write the whole one.
    """
    short = {}
    for vftable_ea in data:
        name = data[vftable_ea].name
        short.setdefault(name.split("<")[0], set()).add(name)
    return {key for key, names in short.items() if len(names) > 1}


def class_prefix(class_name, contested):
    """``"Box::"``, or the whole ``"Box<int>::"`` when another class is ``Box``.

    The folder a class's methods are moved into has always been the whole name
    (`/classes/Box<int>/virtual methods/`), and the name written into the
    database was the short one: the same class under two names, and for a
    template instance a name that may belong to its sibling (round 236).
    """
    short = class_name.split("<")[0]
    return (class_name if short in contested else short) + "::"


def most_derived(candidates, bases):
    """The one class every other class of ``candidates`` derives from, or None.

    ``None`` is the answer for a function that refers to the vftables of two
    classes where neither is a base of the other -- the constructor of a class
    inlined into a method of another one, or a body two unrelated classes share.
    Naming it after one of the two would be a guess, and the caller leaves it
    alone instead (round 233).
    """
    if len(candidates) == 1:
        return next(iter(candidates))
    winners = [name for name in candidates
               if all(other in bases.get(name, ())
                      for other in candidates if other != name)]
    return winners[0] if len(winners) == 1 else None


def rename_vftable_ref_funcs(paths, data, counters=None):
    """Name the functions that write a vftable after the class that owns it.

    A class usually has more than one such function -- its constructor, its
    destructor, the deleting destructor, the vbase destructor -- and a name can
    only be on one address, so the first that takes it is the only one that has
    it.  The rest keep the names they had, which are counted in
    ``counters["ctors_kept"]`` and said once by the caller: the class folder and
    the function comment still list every candidate (round 234).
    """
    if counters is None:
        counters = {}
    bases = class_bases(paths, data)
    contested = contested_names(data)
    taken = {}
    for funcea, candidates in vftable_owners(paths, data).items():
        class_name = most_derived(candidates, bases)
        if class_name is None:
            # not this class's function: counted, and said once by the caller
            counters["ctors_ambiguous"] = counters.get("ctors_ambiguous", 0) + 1
            continue
        _vftable_ea, is_lib = candidates[class_name]
        prefix = class_prefix(class_name, contested)
        if taken.get(prefix) is not None:
            # this run already gave the class's name to another function: a name
            # is one address's, so this one keeps what it had (round 234).  The
            # key is the prefix, so a second *instance* of a template is a class
            # of its own and is not counted here (round 236).  The rename is not
            # attempted and the refusal it would draw is not counted: an answer
            # this file already knows is not a surprise to report (round 236)
            counters["ctors_kept"] = counters.get("ctors_kept", 0) + 1
            continue
        if rename_func(funcea, prefix, "possible_ctor_or_dtor", is_lib=is_lib,
                       counters=counters):
            counters["ctors"] = counters.get("ctors", 0) + 1
            taken[prefix] = funcea


def rename_funcs(func_eas, prefix="", is_lib=False, counters=None):
    renamed = 0
    for ea in func_eas:
        if rename_func(ea, prefix, is_lib=is_lib, counters=counters):
            renamed += 1
    return renamed


def rename_vfuncs(paths, data, counters=None):
    if counters is None:
        counters = {}
    contested = contested_names(data)
    for vftable_ea in paths:
        path = paths[vftable_ea]
        if not path:
            continue
        col = data[vftable_ea]

        # the class that owns the vftable is the one its locator names: the last
        # entry of the path is the base subobject for a secondary vftable, and a
        # method of that vftable is the derived class's method (round 233)
        class_name = col.name
        vfunc_eas = col.vfeas

        # check the class is a part of standard library classes such as STL and MFC
        is_lib = (col.libflag == col.LIBLIB)

        counters["vfuncs"] = counters.get("vfuncs", 0) + rename_funcs(
            vfunc_eas, class_prefix(class_name, contested), is_lib=is_lib,
            counters=counters)


def get_base_classes(data):
    paths = {}
    for vftable_ea in data:
        # get COL
        col = data[vftable_ea]

        # get relevant BCDs mainly for multiple inheritance
        base_classes = pci_utils.utils.get().get_col_bases(col, data)

        # reverse the path because the path is reverse ordered.
        base_classes.reverse()
        paths[vftable_ea] = base_classes

    # sort by the depth of the path first (a class before its bases), then by the
    # names of the path and finally by the address, so that the order of the tree
    # is the same on every run and does not depend on the order of the dictionary
    # (two vftables of one class can carry the same path)
    order = sorted(paths, key=lambda ea: (len(paths[ea]),
                                          [bcd.name for bcd in paths[ea]],
                                          ea))
    return {ea: paths[ea] for ea in order}


def method_classifier(data, config=None, icon=-1,
                      libcolor=get_func_colors.DEFAULT_LIB_COLOR,
                      defcolor=get_func_colors.DEFAULT_GEN_COLOR):
    if config is None:
        config = pci_config.pci_config()

    # check config values to execute or not
    if not config.exana and not config.mvvm and not config.mvcd and not config.rnvm and not config.rncd:
        return None

    # get base classes
    paths = get_base_classes(data)

    counters = {}
    # rename virtual methods in vftables
    if config.rnvm:
        rename_vfuncs(paths, data, counters)

    # rename functions that refer to vftables because they are constructors or destructors
    if config.rncd:
        rename_vftable_ref_funcs(paths, data, counters)

    tree = None
    moved_vfuncs = 0
    moved_ctors = 0
    if tree_categorize:
        # get dirtree and move vfuncs to their class directories
        for dirtype in [ida_dirtree.DIRTREE_FUNCS, ida_dirtree.DIRTREE_NAMES]:
            dirtree = ida_dirtree.get_std_dirtree(dirtype)
            if config.mvvm:
                moved_vfuncs += change_dir_of_vfuncs(paths, data, dirtree)
            if config.mvcd:
                moved_ctors += change_dir_of_ctors_dtors(paths, data, dirtree)

        # display dir tree
        if config.exana:
            tree = mc_tree.show_mc_tree_t(data, paths, icon=icon,
                                          libcolor=libcolor, defcolor=defcolor)
    else:
        print("[PyClassInformer] Warning: Your IDA does not have ida_dirtree or find_entry in dirtree_t. "
              "Skip creating dirs for classes and moving functions into them.")

    refused = counters.get("lib_refused", 0)
    if refused > MAX_WARNINGS:
        # the first MAX_WARNINGS have their own line; the rest is a count, the
        # way the port file's hierarchy warnings end
        print("[PyClassInformer] Warning: and {} more functions IDA would not "
              "mark as library.".format(refused - MAX_WARNINGS))
    names = counters.get("name_refused", 0)
    if names > MAX_WARNINGS:
        # the first MAX_WARNINGS names have their own lines; the rest is a count
        print("[PyClassInformer] Warning: and {} more names IDA "
              "refused.".format(names - MAX_WARNINGS))
    kept = counters.get("ctors_kept", 0)
    if kept:
        # a class has several constructor candidates and one name: the others
        # keep theirs, and the folder and the comment still list them
        print("[PyClassInformer] Warning: {} not renamed: "
              "\"possible_ctor_or_dtor\" is one name per class, and the comment "
              "and the folder still list every candidate.".format(
                  msvc_rtti.plural(kept, "function")))
    ambiguous = counters.get("ctors_ambiguous", 0)
    if ambiguous:
        # a name here would be a guess: the same function writes the vftables of
        # two classes and neither is a base of the other -- the constructor of
        # one class inlined into a method of the other one (round 233)
        print("[PyClassInformer] Warning: {} left unnamed: the name of a function "
              "that writes the vftables of two classes that are not in one chain "
              "would be a guess.".format(msvc_rtti.plural(ambiguous, "function")))
    message = done_message(counters.get("vfuncs", 0), counters.get("ctors", 0),
                           moved_vfuncs + moved_ctors)
    if message:
        print("[PyClassInformer] " + message + ".")

    return tree
