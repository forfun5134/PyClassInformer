"""Mock of ida_idaapi for offline tests (behaves like IDA 9.5)."""
import importlib
import sys

BADADDR = 0xFFFFFFFFFFFFFFFF

# loader.hpp:608-624 and the Python layer that re-states them
# (pywraps/py_idaapi.py:335-342).  The first version of this mock had
# PLUGIN_MULTI/FIX/PROC invented as 0x1/0x4/0x8.
PLUGIN_MOD = 0x0001
PLUGIN_DRAW = 0x0002
PLUGIN_SEG = 0x0004
PLUGIN_UNL = 0x0008
PLUGIN_HIDE = 0x0010
PLUGIN_DBG = 0x0020
PLUGIN_PROC = 0x0040
PLUGIN_FIX = 0x0080
PLUGIN_MULTI = 0x0100


class plugin_t(object):
    flags = 0
    comment = ""
    wanted_name = ""
    wanted_hotkey = ""
    help = ""

    def init(self):
        return 0

    def run(self, arg):
        return None

    def term(self):
        return None


class plugmod_t(object):
    def run(self, arg):
        return None


LOADED = []


def require(modulename, package=None):
    """Load, or *reload* a module, and expose it in the caller's namespace.

    "In case the module doesn't exist, it 'import's it, and if it does exist,
    'reload()'s it" (py_idaapi.py:60), and the importer has the module bound in
    its globals under the name it asked for (that is how
    `ida_idaapi.require("pkg.sub"); pkg.sub.foo()` works).

    The first version of this mock only imported -- and said it reloaded "when
    the file changed", which the SDK never says.  A plugin reload is what
    `_load_port_actions()` does, and the module state a reload re-creates was
    therefore never modelled (round 89).
    """
    if modulename in sys.modules:
        mod = importlib.reload(sys.modules[modulename])
    else:
        mod = importlib.import_module(modulename, package)
    top = modulename.split(".")[0]
    frame = sys._getframe(1)
    frame.f_globals[top] = sys.modules[top]
    LOADED.append(modulename)
    return mod
