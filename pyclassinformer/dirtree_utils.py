"""Helpers around the folder tree (``ida_dirtree``) of IDA.

A dirtree holds the Functions, Names, Structures, Enums, ... folders.  The
cursor to an entry is opaque, so the address of an entry (its inode) is looked
up through :func:`get_cursor_by_inode`; an inode the tree does not know gives
``""`` instead of an exception, because the caller can do nothing with it.

Example::

    for path, de, cursor in get_full_paths(dirtree, recurse=True):
        print(path)
    print(get_abs_path_by_inode(dirtree, 0x401000))
"""

import ida_dirtree

import pyclassinformer.ida_compat as ida_compat

#: ``dterr_t``: the two answers that mean the folder is there (dirtree.hpp:214-215,
#: the enum is :212-225).  They are read from the module when the running IDA has
#: them and fall back to the documented values (the offline harness has no
#: ``dterr_t`` of its own).
DTE_OK = getattr(ida_dirtree, "DTE_OK", 0)
DTE_ALREADY_EXISTS = getattr(ida_dirtree, "DTE_ALREADY_EXISTS", 1)

#: the two answers that mean "the tree did what was asked": ``DTE_OK``, and
#: ``DTE_ALREADY_EXISTS`` for a folder or an entry that is there already
#: (dirtree.hpp:214-215)
DTE_FINE = (DTE_OK, DTE_ALREADY_EXISTS)

#: one sentence per answer and per database: a tree that cannot hold one folder
#: cannot hold the next one either, and the caller walks hundreds of them.  The
#: next database is a new tree and says its own (round 137)
_MKDIR_SAID = ida_compat.SaidOnce()


def dterr_name(answer):
    """The ``DTE_*`` name of a ``dterr_t`` answer, for a sentence.

    ``mkdir()``, ``chdir()`` and ``link()`` all answer one of these
    (dirtree.hpp:494, :336 and :514), so the helper is named for the enum and not
    for one call (round 138).
    """
    for name in sorted(dir(ida_dirtree)):
        if name.startswith("DTE_"):
            if getattr(ida_dirtree, name, None) == answer:
                return name
    return str(answer)


def _mkdir_failed(path, why):
    """Say a folder that is not there, once per answer, and go on with the rest.

    ``mkdir()`` is one call per level of one path; a tree that answers the same
    way for every class would otherwise print a line per class (round 135).
    """
    if why in _MKDIR_SAID:
        return
    _MKDIR_SAID.add(why)
    print("[PyClassInformer] Warning: the folder {} could not be made ({}), so the "
          "entries that belong in it are not in the tree.".format(path, why))


def get_full_paths(dirtree, recurse=False, search_path=""):
    """Yield ``(absolute path, direntry, cursor)`` for the entries of a tree.

    ``recurse`` walks into the directories.  An entry the tree cannot resolve
    (a cursor that points at something that was removed while we iterated) is
    skipped instead of aborting the walk.
    """
    iterator = ida_dirtree.dirtree_iterator_t()
    r = dirtree.findfirst(iterator, "{}/*".format(search_path))
    while r:
        de = dirtree.resolve_cursor(iterator.cursor)
        if de is None:
            r = dirtree.findnext(iterator)
            continue
        path = dirtree.get_abspath(iterator.cursor)
        if not de.isdir:
            yield path, de, iterator.cursor
        elif recurse:
            # if dir_entry is a directory, execute it recursively
            for rpath, rde, rcur in get_full_paths(dirtree, recurse, path):
                yield rpath, rde, rcur
        r = dirtree.findnext(iterator)


def ensure_dir(dirtree, path, created=None):
    """Create ``path`` and every parent folder, and return the dir path.

    ``dirtree_t.mkdir()`` creates a folder only when the path ends with a
    separator, and it answers a ``dterr_t`` (dirtree.hpp:494, the enum is
    :212-225).  ``DTE_OK`` and ``DTE_ALREADY_EXISTS`` both mean the folder is
    there -- IDA's own Python example compares the answer with exactly those two
    before it does anything else
    (``plugins/idapython/api-examples/func/classify_ntdll_func.py:36``) -- and
    every other answer is a tree the caller cannot fill.  This helper used to
    ignore the answer and say that ``mkdir()`` "does not tell a folder that
    already exists from a failure", which is the opposite of what the header
    says (round 135): a folder that is already there is fine, and a failure is
    said once per answer instead of once per class.  A ``mkdir()`` that raises is
    a failure too, not a traceback out of the menu entry.

    ``created`` is an optional set of paths already asked for, so that a caller
    walking many classes does not repeat a call.
    """
    path = str(path or "")
    parts = [part for part in path.split("/") if part]
    if not parts:
        return "/"
    cur = ""
    for part in parts:
        cur += "/" + part
        target = cur + "/"
        if created is not None:
            if target in created:
                continue
            created.add(target)
        try:
            answer = dirtree.mkdir(target)
        except Exception as e:
            _mkdir_failed(target, "IDA raised {}: {}".format(type(e).__name__, e))
            continue
        if answer in DTE_FINE:
            continue
        _mkdir_failed(target, dterr_name(answer))
    return "/" + "/".join(parts) + "/"


def get_cursor_by_inode(dirtree, inode):
    """The cursor of ``inode``, or a cursor IDA reports as invalid.

    Inodes of the standard trees are addresses, but an inode can also be a
    structure or an enum id; an inode the tree does not know must not raise.
    """
    de = ida_dirtree.direntry_t(inode)
    return dirtree.find_entry(de)


def get_abs_path_by_inode(dirtree, inode):
    """The absolute path of ``inode`` ("" when the tree does not know it)."""
    cursor = get_cursor_by_inode(dirtree, inode)
    return dirtree.get_abspath(cursor) if cursor is not None else ""


def get_parent_dir_by_inode(dirtree, inode):
    """The absolute path of the directory that holds ``inode``."""
    cursor = get_cursor_by_inode(dirtree, inode)
    if cursor is not None:
        cursor = dirtree.get_parent_cursor(cursor)
    return dirtree.get_abspath(cursor) if cursor is not None else ""
