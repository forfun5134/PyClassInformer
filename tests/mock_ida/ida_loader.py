"""Mock of ida_loader."""

#: path_type_t, in declaration order: loader.hpp:1059-1065
PATH_TYPE_CMD = 0
PATH_TYPE_IDB = 1
PATH_TYPE_ID0 = 2

#: "full path of IDB file" (loader.hpp:1064).  A test that moves the session to
#: another database sets this; the harness puts it back.
IDB_PATH = "/tmp/pyclassinformer-test.i64"


def get_path(pt):
    """Get the file path (loader.hpp:1069-1072); ``\\returns file path, never
    returns nullptr``, so the mock answers ``""`` and never ``None``."""
    if pt == PATH_TYPE_IDB:
        return IDB_PATH
    if pt == PATH_TYPE_CMD:
        return "/tmp/pyclassinformer-test.exe"
    return ""


def set_path(pt, path):
    """Set the file path, for the tests that move the session (loader.hpp:1074)."""
    global IDB_PATH
    if pt == PATH_TYPE_IDB:
        IDB_PATH = path or ""


def get_file_type_name():
    """The name IDA shows for the file type of the current database."""
    import image
    return getattr(image.IMAGE, "filetype_name", "Portable executable for 80386 (PE)")
