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
    separator, and it does not tell a folder that already exists from a failure,
    so this helper asks for every level (``/classes``, ``/classes/Foo``,
    ``/classes/Foo/virtual methods``) and ignores the result: a folder that is
    already there simply stays.  ``created`` is an optional set of paths already
    asked for, so that a caller walking many classes does not repeat a call.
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
        dirtree.mkdir(target)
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
